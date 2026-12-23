//! Loop guard: watches the FDB of wanderlan's bridges and reports MAC
//! addresses that keep moving between ports of one bridge (tunnels, or a
//! tunnel and the trunk). A loop shuts a port down only while a storm of
//! broadcasts comes in there ([`LoopLimit`]); the port comes up again on
//! its own ([`Retries`]). The broadcasts are counted beside the watch
//! ([`storm_rate`]), which goes on meanwhile. It tells the lane relay of every
//! address learned behind a tunnel ([`crate::relay::Relay::learned`]), and
//! of those that moved or that the bridge forgot
//! ([`crate::relay::Relay::left`]).

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};
use tracing::{info, warn};
use wanderlan_core::api::BlockedRetry;
use wanderlan_core::config::{LoopLimit, LoopReturn};
use wanderlan_core::loopguard::{self, Finding, LoopGuard};
use wanderlan_core::sys::SysResult;
use wanderlan_core::sys::hook::Count;
use wanderlan_core::sys::linux::LinuxSystem;
use wanderlan_core::sys::observe::{FdbEvent, ObserveOps as _};
use wanderlan_core::sys::relay_hook::FdbKey;
use wanderlan_core::sys::storm::StormLimits;
use wanderlan_core::sys::tc::TcOps as _;

use crate::daemon::Input;
use crate::relay::Relay;

/// The bridges and their tunnel ports, by interface index.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PortMap {
    /// Indices of wanderlan's bridges (br0 and the bridges of further trunks).
    pub bridges: std::collections::BTreeSet<u32>,
    /// Tunnel ports: index → (name, isolated).
    pub tunnels: BTreeMap<u32, (String, bool)>,
    /// Further trunk ports (not the first of their list): index → name.
    pub trunks: BTreeMap<u32, String>,
    /// From how many broadcasts a second a port of a loop goes down.
    pub limit: LoopLimit,
    /// The limits of the broadcasts this box sends into its tunnels.
    pub storm: Option<StormLimits>,
}

impl PortMap {
    /// The broadcasts a second from which the port with `index` goes down
    /// for a loop in `vlan`; `None`: it never does ([`LoopLimit::threshold`]).
    fn threshold(&self, index: u32, vlan: Option<u16>) -> Option<u64> {
        // (What comes in through a trunk port went through no limit.)
        let storm = self
            .storm
            .as_ref()
            .filter(|_| self.tunnels.contains_key(&index));
        self.limit
            .threshold(vlan.and_then(|vlan| storm?.of_vlan(vlan)))
    }
}

/// A loop was detected, or an address that is most likely at two sites.
#[derive(Debug)]
pub struct LoopReport {
    /// A loop with a storm through the port: it is shut down. Else only a
    /// warning.
    pub block: bool,
    /// The port to shut down; of a suspect address the one that would be
    /// (it names the peer).
    pub port: String,
    /// The address.
    pub mac: [u8; 6],
    /// Its VLAN.
    pub vlan: Option<u16>,
    /// The address, its VLAN and the ports it moves between, for the
    /// status (a suspect address).
    pub hint: String,
    /// Description for the log.
    pub message: String,
    /// A loop was found (else an address most likely at two sites).
    pub loop_found: bool,
    /// Of a loop: the broadcast and multicast frames that came in through
    /// the port in a second ([`storm_rate`]; `None` where they could not be
    /// counted).
    pub storm: Option<u64>,
    /// Of a loop: from how many of them the port is shut down (`None`:
    /// never, the guard only warns).
    pub threshold: Option<u64>,
}

/// How long a port the loop guard shut down stays down the first time;
/// each time after twice as long, up to [`RETRY_MAX`].
pub const RETRY_FIRST: Duration = Duration::from_secs(60);
/// The longest a port stays down on its own.
pub const RETRY_MAX: Duration = Duration::from_secs(3600);
/// A port not shut down for this long starts at [`RETRY_FIRST`] again.
pub const RETRY_FORGET: Duration = Duration::from_secs(24 * 3600);

/// The ports the loop guard shut down, which come up again on their own:
/// after [`RETRY_FIRST`], then twice as long each time, up to
/// [`RETRY_MAX`], unless the box has it otherwise ([`LoopReturn`]). While
/// the loop is there the guard shuts the port down again, so a loop costs a
/// minute of it now and then, a false alarm no more than its time.
#[derive(Debug, Default)]
pub struct Retries {
    ports: BTreeMap<String, Retry>,
}

/// One port of [`Retries`].
#[derive(Debug, Clone, Copy)]
struct Retry {
    /// How often it was shut down (1 the first time).
    count: u32,
    /// When it was shut down last.
    at: Instant,
    /// When it comes up again (`None`: it did, or not on its own).
    until: Option<Instant>,
}

impl Retries {
    /// `port` is shut down at `now`: how long it stays down (`None`: until
    /// someone brings it up), and how often it was shut down with this time.
    pub fn block(&mut self, port: &str, now: Instant, back: LoopReturn) -> (Option<Duration>, u32) {
        let count = match self.ports.get(port) {
            Some(r) if now.duration_since(r.at) < RETRY_FORGET => r.count.saturating_add(1),
            _ => 1,
        };
        let after = match back {
            LoopReturn::Auto => Some(
                RETRY_FIRST
                    .saturating_mul(1 << (count - 1).min(16))
                    .min(RETRY_MAX),
            ),
            LoopReturn::Never => None,
            LoopReturn::After(time) => Some(time),
        };
        let retry = Retry {
            count,
            at: now,
            until: after.and_then(|a| now.checked_add(a)),
        };
        self.ports.insert(port.to_string(), retry);
        (after, count)
    }

    /// The ports due at `now`, with how often they were shut down: they
    /// come up (their count stays a day, for the next time).
    pub fn due(&mut self, now: Instant) -> Vec<(String, u32)> {
        self.ports
            .retain(|_, r| r.until.is_some() || now.duration_since(r.at) < RETRY_FORGET);
        let mut out = Vec::new();
        for (port, retry) in &mut self.ports {
            if retry.until.is_some_and(|u| u <= now) {
                retry.until = None;
                out.push((port.clone(), retry.count));
            }
        }
        out
    }

    /// The ports that wait to come up, for the status.
    pub fn waiting(&self, now: Instant) -> Vec<BlockedRetry> {
        self.ports
            .iter()
            .filter_map(|(port, r)| {
                Some(BlockedRetry {
                    port: port.clone(),
                    seconds: r.until?.saturating_duration_since(now).as_secs(),
                    count: r.count,
                })
            })
            .collect()
    }
}

/// How long the broadcasts through a port are counted for [`storm_rate`].
const STORM_SAMPLE: Duration = Duration::from_secs(1);

/// The broadcast and multicast frames that come in through the port with
/// `index` within [`STORM_SAMPLE`], as its program counts them
/// ([`Count::Flood`]); `None` where a read of the counters failed.
async fn storm_rate(sys: &LinuxSystem, index: u32) -> Option<u64> {
    let before = sys.hook_counts().await;
    tokio::time::sleep(STORM_SAMPLE).await;
    flood_between(index, before, sys.hook_counts().await)
}

/// The broadcasts counted for the port with `index` between the reads
/// `before` and `after` of the counters (no count yet: none came); `None`
/// where either failed, as the count is since the program was put in
/// place, not since the read before.
fn flood_between(
    index: u32,
    before: SysResult<BTreeMap<(u32, Count), u64>>,
    after: SysResult<BTreeMap<(u32, Count), u64>>,
) -> Option<u64> {
    let flood = |counts: &BTreeMap<(u32, Count), u64>| {
        counts.get(&(index, Count::Flood)).copied().unwrap_or(0)
    };
    Some(flood(&after.ok()?).saturating_sub(flood(&before.ok()?)))
}

/// How long the status names a suspect address after its last warning
/// (one a while after [`loopguard::SUSPECT_HOLD_OFF`]: one that still
/// moves stays named).
pub const SUSPECT_SHOWN: Duration = Duration::from_secs(900);

/// Delay before the FDB watch is set up again after it ended or failed.
const RESTART_DELAY: Duration = Duration::from_secs(1);

/// Starts watching the FDB. If the watch cannot be set up or ends, it is set
/// up again after a short delay, so the loop guard never stays silent. It
/// ends when the controller is gone (the watch of the ports closes).
pub fn spawn(
    sys: &LinuxSystem,
    ports: watch::Receiver<PortMap>,
    inputs: mpsc::Sender<Input>,
    relay: Option<Relay>,
) -> JoinHandle<()> {
    let sys = sys.clone();
    tokio::spawn(async move {
        // One guard per bridge: the same MAC in two segments is no loop.
        let mut guards: BTreeMap<u32, Watched> = BTreeMap::new();
        // The loops whose broadcasts are counted right now (one per bridge at
        // most: its guard is quiet meanwhile). Beside the events: the relay
        // waits for none of them.
        let mut counting: JoinSet<(Found, Option<u64>)> = JoinSet::new();
        let mut failing = false;
        let mut ports = ports;
        let mut map = ports.borrow_and_update().clone();
        loop {
            match sys.watch_fdb() {
                Ok(mut events) => {
                    if failing {
                        info!("Loop guard is watching the bridge again");
                        failing = false;
                    }
                    loop {
                        tokio::select! {
                            // The ports first: an event is judged with them.
                            biased;
                            changed = ports.changed() => {
                                if changed.is_err() {
                                    return;
                                }
                                map = ports.borrow_and_update().clone();
                                guards.retain(|b, _| map.bridges.contains(b));
                            }
                            Some(counted) = counting.join_next() => {
                                let Ok((found, storm)) = counted else { continue };
                                let report = found.judged(&mut guards, storm, Instant::now());
                                if !send(&inputs, report).await {
                                    return;
                                }
                            }
                            event = events.recv() => {
                                let Some(event) = event else { break };
                                if let Some(relay) = &relay {
                                    if let Some((key, at)) = tunnel_of(&event, &map) {
                                        relay.left(key, at);
                                    }
                                    if let Some(port) = learned_behind(&event, &map) {
                                        relay.learned(port);
                                    }
                                }
                                let Some(found) = look(&mut guards, event, &map, Instant::now())
                                else {
                                    continue;
                                };
                                if found.is_loop {
                                    let sys = sys.clone();
                                    counting.spawn(async move {
                                        let storm = storm_rate(&sys, found.index).await;
                                        (found, storm)
                                    });
                                } else if !send(&inputs, Some(found.suspect())).await {
                                    return;
                                }
                            }
                        }
                    }
                    warn!("The FDB watch of the loop guard ended; restarting it");
                }
                Err(e) => {
                    if !failing {
                        warn!("Loop guard cannot watch the bridge ({e}); retrying");
                        failing = true;
                    }
                }
            }
            guards.clear();
            tokio::select! {
                () = tokio::time::sleep(RESTART_DELAY) => {}
                changed = ports.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    map = ports.borrow_and_update().clone();
                }
            }
        }
    })
}

/// The tunnel port at which one of the bridges learned an address, where
/// `event` says so.
fn learned_behind(event: &FdbEvent, map: &PortMap) -> Option<u32> {
    let FdbEvent::Learned(entry) = event else {
        return None;
    };
    let ours = entry.bridge.is_some_and(|b| map.bridges.contains(&b));
    (ours && !entry.permanent && map.tunnels.contains_key(&entry.port)).then_some(entry.port)
}

/// The address `event` is about, in a bridge of ours, and the tunnel port it
/// is behind now (`None`: at a port of this box, or forgotten).
fn tunnel_of(event: &FdbEvent, map: &PortMap) -> Option<(FdbKey, Option<u32>)> {
    let (mac, vlan, bridge, at) = match event {
        FdbEvent::Learned(e) => (e.mac, e.vlan, e.bridge, Some(e.port)),
        FdbEvent::Removed { mac, vlan, bridge } => (*mac, *vlan, *bridge, None),
    };
    let net = bridge.filter(|b| map.bridges.contains(b))?;
    let at = at.filter(|port| map.tunnels.contains_key(port));
    vlan.map(|vlan| (FdbKey { net, vlan, mac }, at))
}

/// The guard of one bridge.
#[derive(Debug, Default)]
struct Watched {
    guard: LoopGuard,
    /// When a loop that did not shut its port down was reported last.
    warned: Option<Instant>,
}

/// Addresses that move between the ports of a bridge, as the guard found
/// them.
#[derive(Debug)]
struct Found {
    /// Many addresses, or very often: a loop, if a storm comes in through
    /// the port. Else one, most likely at two sites.
    is_loop: bool,
    /// The bridge.
    bridge: u32,
    /// The port to shut down.
    index: u32,
    /// Its name.
    port: String,
    /// From how many broadcasts a second on ([`PortMap::threshold`]).
    threshold: Option<u64>,
    /// The address.
    mac: [u8; 6],
    /// Its VLAN.
    vlan: Option<u16>,
    /// The address, its VLAN and the ports it moves between.
    hint: String,
    /// How often it moved.
    within: String,
    /// How many addresses moved, or how often all of them did.
    moved: String,
}

/// Takes in one FDB event, and what the guard of its bridge finds with it.
fn look(
    guards: &mut BTreeMap<u32, Watched>,
    event: FdbEvent,
    map: &PortMap,
    now: Instant,
) -> Option<Found> {
    let entry = match event {
        FdbEvent::Learned(entry) => entry,
        // Only in the bridge it was removed from.
        FdbEvent::Removed { mac, vlan, bridge } => {
            for (b, watched) in guards.iter_mut() {
                if bridge.is_none_or(|x| x == *b) {
                    watched.guard.forget(mac, vlan);
                }
            }
            return None;
        }
    };
    let bridge = entry.bridge.filter(|b| map.bridges.contains(b))?;
    if entry.permanent {
        return None;
    }
    let guard = &mut guards.entry(bridge).or_default().guard;
    // Moves count if a tunnel or a further trunk port takes part.
    let found = guard.learned(now, entry.mac, entry.vlan, entry.port, |p| {
        map.tunnels.contains_key(&p) || map.trunks.contains_key(&p)
    });
    let (is_loop, detected) = match found? {
        Finding::Loop(detected) => (true, detected),
        Finding::Suspect(detected) => (false, detected),
    };
    // A tunnel first; between trunk ports only, the further one (never
    // the main trunk port).
    let is_tunnel = |p: u32| map.tunnels.contains_key(&p);
    let name_of = |p: u32| {
        map.tunnels
            .get(&p)
            .map(|(n, _)| n.clone())
            .or_else(|| map.trunks.get(&p).cloned())
    };
    let index = loopguard::choose_port(&detected, is_tunnel)
        .or_else(|| loopguard::choose_port(&detected, |p| map.trunks.contains_key(&p)))?;
    let port = name_of(index)?;
    let mut involved: Vec<String> = detected
        .moves
        .iter()
        .flat_map(|m| [m.from, m.to])
        .map(|p| name_of(p).unwrap_or_else(|| "the trunk".to_string()))
        .collect();
    involved.sort();
    involved.dedup();
    let vlan = detected
        .vlan
        .map_or_else(String::new, |v| format!(" in VLAN {v}"));
    let window = loopguard::WINDOW.as_secs();
    Some(Found {
        is_loop,
        bridge,
        index,
        port,
        threshold: map.threshold(index, detected.vlan),
        mac: detected.mac,
        vlan: detected.vlan,
        hint: format!(
            "MAC {}{vlan} moves between {}",
            loopguard::format_mac(&detected.mac),
            involved.join(" and ")
        ),
        within: format!("{} times within {window} s", detected.moves.len()),
        moved: if detected.flapping >= loopguard::LOOP_MACS {
            format!("{} addresses move", detected.flapping)
        } else {
            format!("{} moves within {window} s", detected.total)
        },
    })
}

impl Found {
    /// The report of a single address that moves.
    fn suspect(self) -> LoopReport {
        let message = format!(
            "{} ({}), the other addresses stay put: the same MAC address at two sites? \
             If it is a loop, more addresses will follow and the port is blocked",
            self.hint, self.within
        );
        self.report(false, None, message)
    }

    /// The report of a loop with `storm` broadcasts a second through its
    /// port (`None`: they could not be counted). Below the threshold the
    /// port stays up, and the guard looks again soon; that is reported once
    /// per [`loopguard::HOLD_OFF`], not each time.
    fn judged(
        self,
        guards: &mut BTreeMap<u32, Watched>,
        storm: Option<u64>,
        now: Instant,
    ) -> Option<LoopReport> {
        let block = storm
            .zip(self.threshold)
            .is_some_and(|(rate, from)| rate >= from);
        // (Gone with its bridge meanwhile: nothing to shut down.)
        let watched = guards.get_mut(&self.bridge)?;
        if !block {
            if self.threshold.is_some() {
                watched.guard.look_again(now + loopguard::LOOK_AGAIN);
            }
            if watched
                .warned
                .is_some_and(|at| now.duration_since(at) < loopguard::HOLD_OFF)
            {
                return None;
            }
            watched.warned = Some(now);
        }
        let Self {
            port,
            hint,
            within,
            moved,
            ..
        } = &self;
        let seen = format!("{moved}, {hint} ({within})");
        let message = match (storm, self.threshold) {
            (None, _) => format!(
                "{seen}, but the broadcasts through {port} could not be counted: {port} stays up"
            ),
            (Some(rate), None) => format!(
                "Loop? {seen}, {rate} broadcast and multicast frames a second come in through {port}: {port} stays up, the loop guard only warns (loop_guard is off)"
            ),
            (Some(rate), Some(_)) if block => format!(
                "Loop detected: {seen}, {rate} broadcast and multicast frames a second come in through {port}; shutting down {port}"
            ),
            (Some(rate), Some(from)) => format!(
                "{seen}, but only {rate} broadcast and multicast frames a second come in through {port}: no storm (from {from} on), {port} stays up (forged addresses can move like this)"
            ),
        };
        Some(self.report(block, storm, message))
    }

    fn report(self, block: bool, storm: Option<u64>, message: String) -> LoopReport {
        LoopReport {
            block,
            port: self.port,
            mac: self.mac,
            vlan: self.vlan,
            hint: self.hint,
            message,
            loop_found: self.is_loop,
            storm,
            threshold: self.threshold,
        }
    }
}

/// Hands a report to the controller; false once it is gone.
async fn send(inputs: &mpsc::Sender<Input>, report: Option<LoopReport>) -> bool {
    match report {
        Some(report) => inputs.send(Input::Loop(report)).await.is_ok(),
        None => true,
    }
}

#[cfg(test)]
mod tests {
    use wanderlan_core::sys::SysError;
    use wanderlan_core::sys::observe::FdbEntry;

    use super::*;

    /// Three MACs that keep moving between `a` and `b` of bridge 1, with a
    /// storm through the port: the port shut down.
    fn moves(map: &PortMap, a: u32, b: u32) -> Option<String> {
        report(map, a, b, Some(5000))
            .filter(|r| r.block)
            .map(|r| r.port)
    }

    /// What the guard reports of three MACs that keep moving between `a`
    /// and `b` of bridge 1, with `storm` broadcasts a second through a
    /// port (`None`: they could not be counted).
    fn report(map: &PortMap, a: u32, b: u32, storm: Option<u64>) -> Option<LoopReport> {
        let mut guards = BTreeMap::new();
        let now = Instant::now();
        flap(&mut guards, map, (a, b), now)?.judged(&mut guards, storm, now)
    }

    /// Three MACs that move 10 times each between the ports, all at `now`:
    /// what the guard finds first.
    fn flap(
        guards: &mut BTreeMap<u32, Watched>,
        map: &PortMap,
        (a, b): (u32, u32),
        now: Instant,
    ) -> Option<Found> {
        let mut first = None;
        for mac in 1..=3 {
            for i in 0..10 {
                let entry = FdbEntry {
                    mac: [2, 0, 0, 0, 0, mac],
                    vlan: Some(20),
                    port: if i % 2 == 0 { a } else { b },
                    bridge: Some(1),
                    permanent: false,
                    updated_secs: None,
                };
                let found = look(guards, FdbEvent::Learned(entry), map, now);
                first = first.or(found);
            }
        }
        first.filter(|f| f.is_loop)
    }

    fn map() -> PortMap {
        PortMap {
            bridges: [1].into(),
            tunnels: [(10, ("vx-lab".to_string(), false))].into(),
            // 2 is the main trunk port ens19, 3 the further port ens20.
            trunks: [(3, "ens20".to_string())].into(),
            ..PortMap::default()
        }
    }

    #[test]
    fn only_an_address_learned_behind_a_tunnel_goes_to_the_relay() {
        let entry = |port, bridge, permanent| FdbEntry {
            mac: [2, 0, 0, 0, 0, 1],
            vlan: Some(20),
            port,
            bridge,
            permanent,
            updated_secs: None,
        };
        let learned = |e| learned_behind(&FdbEvent::Learned(e), &map());
        assert_eq!(learned(entry(10, Some(1), false)), Some(10));
        // At a trunk port, in another bridge, the port's own address.
        assert_eq!(learned(entry(3, Some(1), false)), None);
        assert_eq!(learned(entry(10, Some(2), false)), None);
        assert_eq!(learned(entry(10, None, false)), None);
        assert_eq!(learned(entry(10, Some(1), true)), None);
        let removed = FdbEvent::Removed {
            mac: [2, 0, 0, 0, 0, 1],
            vlan: Some(20),
            bridge: Some(1),
        };
        assert_eq!(learned_behind(&removed, &map()), None);
    }

    #[test]
    fn the_relay_hears_which_tunnel_an_address_is_behind_now() {
        let mac = [2, 0, 0, 0, 0, 1];
        let learned = |port, bridge, vlan| {
            FdbEvent::Learned(FdbEntry {
                mac,
                vlan,
                port,
                bridge,
                permanent: false,
                updated_secs: None,
            })
        };
        let removed = |bridge| FdbEvent::Removed {
            mac,
            vlan: Some(20),
            bridge,
        };
        let now = |e: FdbEvent| tunnel_of(&e, &map());
        let key = FdbKey {
            net: 1,
            vlan: 20,
            mac,
        };
        // At a trunk port, or nowhere any more.
        assert_eq!(now(learned(3, Some(1), Some(20))), Some((key, None)));
        assert_eq!(now(removed(Some(1))), Some((key, None)));
        // Behind a tunnel.
        assert_eq!(now(learned(10, Some(1), Some(20))), Some((key, Some(10))));
        // In another bridge, or without a VLAN.
        assert_eq!(now(learned(3, Some(2), Some(20))), None);
        assert_eq!(now(removed(Some(2))), None);
        assert_eq!(now(removed(None)), None);
        assert_eq!(now(learned(3, Some(1), None)), None);
    }

    #[test]
    fn a_loop_between_two_trunk_ports_shuts_the_further_one() {
        assert_eq!(moves(&map(), 2, 3).as_deref(), Some("ens20"));
    }

    #[test]
    fn a_tunnel_goes_before_a_trunk_port() {
        assert_eq!(moves(&map(), 3, 10).as_deref(), Some("vx-lab"));
        // Main trunk and tunnel: the tunnel, as always.
        assert_eq!(moves(&map(), 2, 10).as_deref(), Some("vx-lab"));
    }

    #[test]
    fn without_further_ports_the_trunk_is_never_shut() {
        let mut only_main = map();
        only_main.trunks.clear();
        assert_eq!(moves(&only_main, 2, 3), None);
    }

    #[test]
    fn addresses_that_move_without_a_storm_only_warn() {
        // A tunnel and a trunk port alike.
        for (a, b, port) in [(2, 10, "vx-lab"), (2, 3, "ens20")] {
            let quiet = report(&map(), a, b, Some(loopguard::STORM_RATE - 1)).unwrap();
            assert!(!quiet.block && quiet.port == port, "{quiet:?}");
            assert_eq!(quiet.storm, Some(loopguard::STORM_RATE - 1));
            assert!(quiet.message.contains("stays up"), "{}", quiet.message);
            let storm = report(&map(), a, b, Some(loopguard::STORM_RATE)).unwrap();
            assert!(storm.block && storm.port == port, "{storm:?}");
            assert!(storm.message.contains("shutting down"), "{}", storm.message);
        }
    }

    #[test]
    fn a_loop_whose_broadcasts_cannot_be_counted_only_warns() {
        let unknown = report(&map(), 2, 10, None).unwrap();
        assert!(!unknown.block && unknown.loop_found, "{unknown:?}");
        assert!(
            unknown.message.contains("could not be counted"),
            "{}",
            unknown.message
        );
    }

    /// Both ends limit what they send into the tunnel to 1000: a loop never
    /// brings 1000 a second in, and has to go down all the same.
    #[test]
    fn a_loop_held_down_by_the_storm_limit_shuts_the_tunnel() {
        use wanderlan_core::config::Storm;
        let mut limited = map();
        limited.storm = StormLimits::of(
            Storm::Limit(1000),
            &[(30, Storm::Limit(50)), (40, Storm::Off)].into(),
        );
        assert_eq!(limited.threshold(10, Some(20)), Some(500));
        assert_eq!(limited.threshold(10, Some(30)), Some(25));
        assert_eq!(limited.threshold(10, Some(40)), Some(1000));
        assert_eq!(limited.threshold(10, None), Some(1000));
        // The limit is on the way into the tunnels: not at a trunk port.
        assert_eq!(limited.threshold(3, Some(20)), Some(1000));
        assert!(report(&limited, 2, 10, Some(990)).unwrap().block);
        assert!(!report(&limited, 2, 10, Some(499)).unwrap().block);
        assert!(!report(&limited, 2, 3, Some(990)).unwrap().block);
    }

    #[test]
    fn a_loop_that_only_begins_is_looked_at_again_within_seconds() {
        let map = map();
        let mut guards = BTreeMap::new();
        let start = Instant::now();
        let at = |secs| start + Duration::from_secs(secs);
        let first = flap(&mut guards, &map, (2, 10), start).unwrap();
        // Nothing further while its broadcasts are counted.
        assert!(flap(&mut guards, &map, (2, 10), at(1)).is_none());
        let told = first.judged(&mut guards, Some(150), at(1)).unwrap();
        assert!(!told.block, "{told:?}");
        assert!(flap(&mut guards, &map, (2, 10), at(3)).is_none());
        // Again 3 s after it, without another warning.
        let second = flap(&mut guards, &map, (2, 10), at(4)).unwrap();
        assert!(second.judged(&mut guards, Some(600), at(5)).is_none());
        // Grown: the port goes down, however short the last warning is ago.
        let third = flap(&mut guards, &map, (2, 10), at(8)).unwrap();
        let down = third.judged(&mut guards, Some(2400), at(9)).unwrap();
        assert!(down.block && down.port == "vx-lab", "{down:?}");
        // Then quiet, for what is left of the loop.
        assert!(flap(&mut guards, &map, (2, 10), at(30)).is_none());
        assert!(flap(&mut guards, &map, (2, 10), at(39)).is_some());
    }

    #[test]
    fn a_warning_of_the_same_loop_comes_once_in_thirty_seconds() {
        let map = map();
        let mut guards = BTreeMap::new();
        let start = Instant::now();
        let mut warned = Vec::new();
        for secs in (0..=60).step_by(4) {
            let now = start + Duration::from_secs(secs);
            let found = flap(&mut guards, &map, (2, 10), now).unwrap();
            if found.judged(&mut guards, Some(40), now).is_some() {
                warned.push(secs);
            }
        }
        assert_eq!(warned, [0, 32]);
    }

    #[test]
    fn the_box_sets_from_when_on_a_port_goes_down() {
        let mut own = map();
        own.limit = LoopLimit::Rate(200);
        assert!(report(&own, 2, 10, Some(200)).unwrap().block);
        assert!(!report(&own, 2, 10, Some(199)).unwrap().block);
        // Off: it warns, whatever comes in.
        own.limit = LoopLimit::Off;
        let off = report(&own, 2, 10, Some(1_000_000)).unwrap();
        assert!(!off.block && off.loop_found, "{off:?}");
        assert!(off.message.contains("loop_guard is off"), "{}", off.message);
    }

    #[test]
    fn a_failed_read_of_the_counters_gives_no_rate() {
        let counts = |n: u64| -> SysResult<BTreeMap<(u32, Count), u64>> {
            Ok([((10, Count::Flood), n)].into())
        };
        let failed = || -> SysResult<BTreeMap<(u32, Count), u64>> {
            Err(SysError::new(
                "read the counters",
                "No such file or directory",
            ))
        };
        // (The count is since the program was put in place: a failed read
        // before would make all of it one second's.)
        assert_eq!(flood_between(10, failed(), counts(1_000_000)), None);
        assert_eq!(flood_between(10, counts(5), failed()), None);
        assert_eq!(flood_between(10, counts(5), counts(4005)), Some(4000));
        // No count yet: none came before.
        assert_eq!(flood_between(10, Ok(BTreeMap::new()), counts(30)), Some(30));
    }

    #[test]
    fn a_port_comes_up_again_after_one_two_four_up_to_sixty_minutes() {
        let start = Instant::now();
        let min = |m: u64| Duration::from_secs(60 * m);
        let mut retries = Retries::default();
        let mut now = start;
        let mut waited = Vec::new();
        for _ in 0..8 {
            let (after, count) = retries.block("vx-lab", now, LoopReturn::Auto);
            let after = after.unwrap();
            waited.push((after.as_secs() / 60, count));
            assert!(retries.due(now + after - Duration::from_secs(1)).is_empty());
            assert_eq!(
                retries.waiting(now)[0],
                BlockedRetry {
                    port: "vx-lab".into(),
                    seconds: after.as_secs(),
                    count,
                }
            );
            now += after;
            assert_eq!(retries.due(now), [("vx-lab".to_string(), count)]);
            assert!(retries.waiting(now).is_empty() && retries.due(now).is_empty());
        }
        assert_eq!(
            waited,
            [
                (1, 1),
                (2, 2),
                (4, 3),
                (8, 4),
                (16, 5),
                (32, 6),
                (60, 7),
                (60, 8)
            ]
        );
        // A day without one: the first time again.
        now += RETRY_FORGET;
        let auto = LoopReturn::Auto;
        assert_eq!(retries.block("vx-lab", now, auto), (Some(min(1)), 1));
        // Each port its own.
        assert_eq!(retries.block("ens20", now, auto), (Some(min(1)), 1));
        assert_eq!(retries.due(now + min(1)).len(), 2);
    }

    #[test]
    fn the_box_sets_when_a_port_comes_up_again() {
        let now = Instant::now();
        let mut retries = Retries::default();
        // Always the same time.
        let time = Duration::from_secs(300);
        for count in 1..=3 {
            let (after, n) = retries.block("vx-lab", now, LoopReturn::After(time));
            assert_eq!((after, n), (Some(time), count));
        }
        assert_eq!(retries.due(now + time), [("vx-lab".to_string(), 3)]);
        // Never on its own, and the status names no time.
        assert_eq!(retries.block("vx-lab", now, LoopReturn::Never), (None, 4));
        assert!(retries.waiting(now).is_empty());
        assert!(retries.due(now + RETRY_MAX * 24).is_empty());
    }
}
