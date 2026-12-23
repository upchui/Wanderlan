//! `lanes = auto` in the daemon: the law that finds the number of lanes of
//! each tunnel ([`crate::lanes::auto`]), fed once a second with what the
//! lane relay moved ([`crate::relay::Relay::lane_load`]), what WireGuard
//! sent and what the cores did, and what follows from it: the lanes this box
//! sends on, the lanes it wants to be there, what it says of both to the
//! other end ([`LaneNote`]). Each box finds its own number, for what it
//! sends.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};
use std::time::Duration;

use tokio::time::Instant;
use tracing::{debug, trace};
use wanderlan_core::api::{self, Level};
use wanderlan_core::config::{LaneKey, Shape};
use wanderlan_core::desired::WgSpec;
use wanderlan_core::identity::SiteId;
use wanderlan_core::lanes::{LANES_REST, LaneNote};
use wanderlan_core::sys::WgDevice;

use super::Controller;
use super::lanes::LaneDevices;
use crate::lanes::auto::{Change, FoundFile, Law, Limits, Needs, Second, Test, Why};
use crate::perf::CpuTimes;
use crate::relay::LaneLoad;

/// From this rate on (bytes per second, either way) the cores are watched.
const WATCHED: f64 = 250_000.0;
/// A send limit with a fixed rate is what holds the tunnel back from this
/// share of it on.
const SHAPED: f64 = 0.9;
/// How often the path to a peer is looked at for another address.
const LINE_EVERY: Duration = Duration::from_secs(10);

/// The law of a tunnel, and what it was fed last.
#[derive(Debug)]
pub(super) struct TunnelLaw {
    law: Law,
    /// Highest number requested in this auto session. A UDP flow can
    /// outlive any timer, and idle lanes still carry their pinned flows.
    /// The offer always clamps this to current hard limits.
    wants: u8,
    /// The path it goes by: from which address to which, and when that was
    /// looked at.
    line: (String, Instant),
    /// The last counts of the relay, and what WireGuard had sent then.
    last: Option<(LaneLoad, u64)>,
    /// What the file has of it.
    kept: Option<(u8, Instant)>,
}

impl TunnelLaw {
    /// What new flows take.
    pub(super) const fn active(&self) -> u8 {
        self.law.active()
    }

    /// What the subflows of the relay take now.
    pub(super) fn lanes(&self) -> u8 {
        self.law.lanes()
    }
}

/// What both ends of a tunnel can, from their notes: the lanes, the cores of
/// the one with fewer.
fn both(own: &LaneNote, peer: &LaneNote) -> (u8, u8) {
    let can = own.can.min(peer.can).min(own.legs).min(peer.legs);
    (can.max(1), own.cores.min(peer.cores))
}

/// The difference of two counts of the relay and of WireGuard (bytes sent),
/// as the law takes it; `None`: they do not follow each other (the legs are
/// new, or were not read in between).
fn between(
    (before, sent_before): &(LaneLoad, u64),
    (now, sent): &(LaneLoad, u64),
) -> Option<Second> {
    let span = now.at.checked_duration_since(before.at)?.as_secs_f64();
    let bytes = now.bytes.checked_sub(before.bytes)?;
    // (What it sent once more is its own too: on a line that drops much, the
    // tunnel sent half more than was acknowledged.)
    let moved = bytes.saturating_add(now.again.checked_sub(before.again)?);
    let waited = now
        .worked
        .backlog_ns
        .checked_sub(before.worked.backlog_ns)?;
    let sent = sent.checked_sub(*sent_before)?;
    #[allow(clippy::cast_precision_loss)]
    let (relayed, waited) = (moved as f64 / sent.max(1) as f64, waited as f64 / 1e9);
    (span > 0.0).then(|| Second {
        span,
        bytes,
        backlog: (waited / span).min(1.0),
        relayed: relayed.min(1.0),
        receiver: now.worked.held,
        memory_bound: now.worked.memory_bound,
        ping_us: now.worked.ping.and_then(|(at, rtt)| {
            // Count a reply only once, wholly inside this sample.
            let elapsed = at.checked_duration_since(before.at)?;
            (at <= now.at && elapsed >= rtt && !rtt.is_zero())
                .then(|| u32::try_from(rtt.as_micros()).unwrap_or(u32::MAX))
        }),
        aim_us: now.worked.aim_us,
        shaped: false,
        spread: now.spread,
        there: 1,
        full: false,
        room: true,
        free: !now.worked.beside,
        tries: now.worked.tries,
    })
}

/// From which address this box sends to `to` (nothing is sent for it), and
/// `to`: another one of either is another line.
fn line_to(to: IpAddr) -> String {
    let any: IpAddr = if to.is_ipv4() {
        Ipv4Addr::UNSPECIFIED.into()
    } else {
        Ipv6Addr::UNSPECIFIED.into()
    };
    let from = UdpSocket::bind((any, 0))
        .and_then(|s| s.connect((to, 9)).and_then(|()| s.local_addr()))
        .map(|a| a.ip().to_string())
        .unwrap_or_default();
    format!("{from} {to}")
}

impl Controller {
    /// The lanes that should be there for what this box sends to `peer`.
    pub(super) fn lanes_wanted(&self, peer: SiteId) -> u8 {
        self.lane_laws.get(&peer).map_or(LANES_REST, |l| l.wants)
    }

    /// Two numbers of lanes are compared on the tunnel to `peer` right now.
    pub(super) fn lane_trial(&self, peer: SiteId) -> bool {
        self.lane_laws
            .get(&peer)
            .is_some_and(|l| l.law.running() && !self.lane_force.contains_key(&peer))
    }

    /// What a test of the number of lanes to `peer` needs of the caps of the
    /// relay's connections and of the send limit now.
    pub(super) fn lane_needs(&self, peer: SiteId) -> Option<Needs> {
        let law = self.lane_laws.get(&peer);
        law.filter(|_| !self.lane_force.contains_key(&peer))?
            .law
            .needs()
    }

    /// The flags of this box's note to `peer`.
    pub(super) fn lane_flags(&self, peer: SiteId) -> u8 {
        let flag = |on: bool, flag: u8| if on { flag } else { 0 };
        let cores = &self.lane_cores;
        flag(self.runtime.lanes_rp_strict, LaneNote::STRICT)
            | flag(cores.full(), LaneNote::CORE_FULL)
            | flag(!cores.room(), LaneNote::NO_ROOM)
            | flag(self.lane_trial(peer), LaneNote::TRIAL)
    }

    /// Whether the number of lanes to `peer` is found here, and what both
    /// ends can (the lanes, the cores), else why not.
    pub(super) fn lane_auto_on(&self, peer: SiteId) -> Result<(u8, u8), String> {
        let notes = &self.runtime;
        if let Some(n) = self.lane_setting(peer) {
            return Err(format!("{n} is set here"));
        }
        let theirs = notes.peer_lane_notes.get(&peer);
        if let Some(note) = theirs.filter(|n| n.set > 0) {
            return Err(format!("{} is set at the other end", note.set));
        }
        self.relay_on(peer)?;
        let (Some(own), Some(theirs)) = (notes.lane_notes.get(&peer), theirs) else {
            return Err("the other end does not say what it can (1.5.0 or older?)".into());
        };
        if theirs.legs == 0 {
            return Err("the other end does not run the lane relay on the tunnel".into());
        }
        self.may_move(peer)?;
        Ok(both(own, theirs))
    }

    /// Who says how many lanes the tunnel to `peer` has
    /// ([`api::LanesStatus::decides`]).
    pub(super) fn lanes_decided(&self, peer: SiteId) -> &'static str {
        // (An end of 1.5.0 or older says a number that is set in its offer
        // only: it does not follow then.)
        let notes = self.runtime.peer_lane_notes.get(&peer);
        let theirs = notes.map_or_else(
            || {
                let offer = self.runtime.peer_lanes.get(&peer);
                offer.is_some_and(|o| !o.follow)
            },
            |n| n.set > 0,
        );
        match (self.lane_setting(peer).is_some(), theirs) {
            (true, true) => "both",
            (true, false) => "here",
            (false, true) => "peer",
            (false, false) if self.lane_laws.contains_key(&peer) => "auto",
            (false, false) => "rest",
        }
    }

    /// What `lanes = auto` does for the tunnel to `peer`, for the status.
    pub(super) fn lane_auto_status(&self, peer: SiteId) -> api::LanesAutoStatus {
        let settings = self.config.as_ref().map(|c| c.local.lane_auto(peer));
        let settings = settings.map(|auto| {
            let status = |key: LaneKey| api::LaneSettingStatus {
                value: auto.get(key),
                from: auto.from(key).as_str().to_string(),
            };
            let all = LaneKey::ALL.into_iter();
            all.map(|key| (key.key().to_string(), status(key)))
                .collect()
        });
        let settings = settings.unwrap_or_default();
        let note = self.runtime.peer_lane_notes.get(&peer);
        let cores = self.runtime.lane_notes.get(&peer).map_or(0, |own| {
            note.map_or(own.cores, |theirs| both(own, theirs).1)
        });
        let core_full = self.lane_cores.full() || note.is_some_and(|n| n.has(LaneNote::CORE_FULL));
        let core_busy = self.lane_cores.most();
        let Some(law) = self.lane_laws.get(&peer) else {
            return api::LanesAutoStatus {
                why_not: self.lane_auto_on(peer).err(),
                cores,
                core_full,
                core_busy,
                settings,
                ..api::LanesAutoStatus::default()
            };
        };
        let now = self.lane_clock(Instant::now());
        let last = law.law.last();
        let test = law.law.test(now);
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let secs = |s: f64| s.max(0.0) as u64;
        api::LanesAutoStatus {
            on: true,
            why_not: None,
            cores,
            core_full,
            core_busy,
            why: last.why.as_str().to_string(),
            why_text: law.law.why_text(),
            since_secs: secs(now - last.at),
            test: test.as_str().to_string(),
            test_of: match test {
                Test::Running { low, high, .. } => Some((low, high)),
                _ => None,
            },
            test_secs: match test {
                Test::Waiting(left) => Some(secs(left)),
                _ => None,
            },
            test_pairs: law.law.pairs().and_then(|n| u32::try_from(n).ok()),
            settings,
        }
    }

    /// What WireGuard sent to `peer` and got from it, over all lanes.
    fn wireguard_moved(
        spec: &WgSpec,
        base: Option<&WgDevice>,
        devices: &LaneDevices,
        peer: SiteId,
    ) -> (u64, u64) {
        let lane0 = spec.peer(peer).and_then(|p| base?.peer(&p.set.public_key));
        let lanes = spec.lanes.iter().filter_map(|l| {
            let key = l.peers.iter().find(|p| p.peer == peer)?.set.public_key;
            devices.get(&l.lane)?.1.peer(&key)
        });
        lane0
            .into_iter()
            .chain(lanes)
            .fold((0, 0), |(tx, rx), s| (tx + s.tx_bytes, rx + s.rx_bytes))
    }

    /// A second of the laws: whether what this box says of its lanes changed
    /// with it (its offers follow).
    pub(super) fn tick_lane_auto(
        &mut self,
        spec: &WgSpec,
        base: Option<&WgDevice>,
        devices: &LaneDevices,
        now: Instant,
    ) -> bool {
        let said = self.lane_says();
        self.follow_lane_auto(now);
        // The cores, while there is traffic they could be full with.
        let peers: Vec<SiteId> = self.lane_laws.keys().copied().collect();
        let moved = base
            .into_iter()
            .chain(devices.values().map(|(_, device)| device))
            .flat_map(|device| &device.peers)
            .fold(0_u64, |sum, p| {
                sum.saturating_add(p.tx_bytes).saturating_add(p.rx_bytes)
            });
        let busy = self
            .lane_moved
            .replace((now, moved))
            .is_some_and(|(at, before)| {
                let secs = now.saturating_duration_since(at).as_secs_f64();
                #[allow(clippy::cast_precision_loss)]
                let bytes = moved.saturating_sub(before) as f64;
                bytes >= WATCHED * secs && secs > 0.0
            });
        if busy {
            self.lane_cores.see(CpuTimes::now());
        } else {
            self.lane_cores.rest();
        }
        for peer in peers {
            let (tx, _) = Self::wireguard_moved(spec, base, devices, peer);
            self.tick_lane_law(spec, peer, tx, now);
        }
        self.lift_for_tests();
        said != self.lane_says()
    }

    /// What the notes of this box say of what is found here.
    fn lane_says(&self) -> BTreeMap<SiteId, (u8, u8, u8)> {
        let says = |(peer, law): (&SiteId, &TunnelLaw)| {
            let flags = self.lane_flags(*peer);
            (*peer, (law.active(), law.wants, flags))
        };
        self.lane_laws.iter().map(says).collect()
    }

    /// The laws are those of the tunnels whose number is found here, each
    /// with the settings and what both ends can now.
    fn follow_lane_auto(&mut self, now: Instant) {
        let on: BTreeMap<SiteId, (u8, u8)> = self
            .runtime
            .peer_lane_notes
            .keys()
            .filter_map(|peer| Some((*peer, self.lane_auto_on(*peer).ok()?)))
            .collect();
        let gone: BTreeSet<SiteId> = self
            .lane_laws
            .keys()
            .filter(|p| !on.contains_key(*p))
            .copied()
            .collect();
        for peer in gone {
            self.lane_laws.remove(&peer);
        }
        for (peer, (can, cores)) in on {
            let Some((auto, reach)) = self.config.as_ref().and_then(|cfg| {
                let site = cfg.network.site(peer)?;
                Some((cfg.local.lane_auto(peer), cfg.reach(site)))
            }) else {
                continue;
            };
            let at = self.lane_clock(now);
            let Some(law) = self.lane_laws.get_mut(&peer) else {
                let line = line_to(reach);
                let file = self.read_lanes_found();
                let kept = file.get(&peer.to_string(), &line, super::lanes::unix_now());
                let chance = crate::random::bytes().map_or(0, u64::from_ne_bytes);
                let law = Law::new(Limits::new(&auto, can, cores), kept, at, chance);
                debug!(
                    "WireGuard lanes to \"{}\": found here from now on, {} to start with ({})",
                    self.peer_label(peer),
                    law.active(),
                    law.last().why.as_str()
                );
                let wants = law.wants();
                let law = TunnelLaw {
                    law,
                    wants,
                    line: (line, now),
                    last: None,
                    kept: kept.map(|n| (n, now)),
                };
                self.lane_laws.insert(peer, law);
                continue;
            };
            let change = law.law.set_limits(at, Limits::new(&auto, can, cores));
            if now.saturating_duration_since(law.line.1) >= LINE_EVERY {
                let line = line_to(reach);
                if line != law.line.0 {
                    law.law.new_line(at);
                }
                law.line = (line, now);
            }
            let wants = law.law.wants();
            law.wants = law.wants.max(wants);
            if let Some(change) = change {
                self.tell_lane_change(peer, &change);
            }
        }
    }

    /// The seconds of the laws.
    pub(super) fn lane_clock(&self, now: Instant) -> f64 {
        now.saturating_duration_since(self.started).as_secs_f64()
    }

    /// Feeds the law of the tunnel to `peer`, to which WireGuard has sent `tx`
    /// bytes, where the relay has counted since.
    fn tick_lane_law(&mut self, spec: &WgSpec, peer: SiteId, tx: u64, now: Instant) {
        let Some(tunnel) = spec.lane_tunnels.iter().find(|t| t.peer == peer) else {
            return;
        };
        let counted = self
            .relay
            .as_ref()
            .and_then(|r| r.lane_load(tunnel.inner))
            .map(|load| (load, tx));
        let at = self.lane_clock(now);
        let other = self.lane_laws.keys().copied().find(|p| self.lane_trial(*p));
        let Some(law) = self.lane_laws.get_mut(&peer) else {
            return;
        };
        let Some(counted) = counted else {
            law.last = None;
            law.law.interrupt("the relay counted nothing");
            return;
        };
        if law.last.as_ref().is_some_and(|(l, _)| l.at == counted.0.at) {
            if counted.0.at.elapsed() > Duration::from_secs(2) {
                law.law.interrupt("the counts of the relay are old");
            }
            return;
        }
        let Some(mut s) = law
            .last
            .replace(counted)
            .and_then(|l| between(&l, &counted))
        else {
            law.law.interrupt("the counts of the relay began anew");
            return;
        };
        // (Lanes count from lane 0 on: one that does not run takes those
        // above it with it.)
        let live = (1..tunnel.lanes).take_while(|l| tunnel.live.contains(l));
        s.there = 1 + u8::try_from(live.count()).unwrap_or(0);
        let note = self.runtime.peer_lane_notes.get(&peer);
        let says = |flag: u8| note.is_some_and(|n| n.has(flag));
        s.full = self.lane_cores.full() || says(LaneNote::CORE_FULL);
        s.room = self.lane_cores.room() && !says(LaneNote::NO_ROOM);
        let cfg = self.config.as_ref();
        if let Some(Shape::Rate(bps)) = cfg.map(|c| c.local.shape_of(peer)) {
            #[allow(clippy::cast_precision_loss)]
            let (sent, most) = (s.bytes as f64 / s.relayed.max(0.01) * 8.0, bps as f64);
            s.shaped = sent >= most * SHAPED * s.span;
        }
        // Who goes first where both boxes compare at once: the one with the
        // smaller identity.
        let running = law.law.running();
        let first = cfg.is_some_and(|c| c.self_id() < peer);
        s.free = s.free
            && other.is_none_or(|p| p == peer)
            && (!says(LaneNote::TRIAL) || (running && first))
            && !self.lane_force.contains_key(&peer);
        // (Lifted while it runs.)
        s.tries |= !running && self.limits.tries(&self.network, peer);
        // RPS and CPU placement affect other tunnels on the same box too.
        let busy = self.lifts.holds(peer)
            || self
                .tuning
                .values()
                .any(|(t, _)| t.state == api::TuningState::Running);
        s.free &= !busy;
        let Some(law) = self.lane_laws.get_mut(&peer) else {
            return;
        };
        let change = law.law.tick(at, &s);
        let wants = law.law.wants();
        law.wants = law.wants.max(wants);
        let (told, lanes, test) = (law.law.told(), law.law.lanes(), law.law.test(at));
        let name = self.peer_label(peer);
        trace!("WireGuard lanes to \"{name}\": {lanes} now, test {test:?}, {s:?}");
        for what in told {
            debug!("WireGuard lanes to \"{name}\": the comparison {what}");
        }
        if let Some(change) = change {
            self.tell_lane_change(peer, &change);
        }
        self.keep_lanes_found(peer, now);
    }

    /// An event for a change of the number of lanes.
    fn tell_lane_change(&self, peer: SiteId, change: &Change) {
        if change.why == Why::Start {
            return;
        }
        let name = self.peer_label(peer);
        self.events.emit(
            Level::Info,
            Some(&name),
            format!("WireGuard lanes to \"{name}\": {}", change.text()),
        );
    }

    /// The send limits as the tests of now need them: whatever began or
    /// ended one (the law, another setting, a tunnel that is gone).
    fn lift_for_tests(&mut self) {
        let lifted: BTreeSet<SiteId> = self
            .lane_laws
            .keys()
            .copied()
            .filter(|p| match self.lane_needs(*p) {
                // (Before the test, so that the window of the caps finds the
                // line without it. Where it just went down for a loss it
                // looks first whether that is gone.)
                Some(Needs::Quiet) => {
                    self.lane_lifted.contains(p) || !self.limits.checks(&self.network, *p)
                }
                needs => needs.is_some(),
            })
            .collect();
        let before = std::mem::replace(&mut self.lane_lifted, lifted);
        for peer in before.symmetric_difference(&self.lane_lifted) {
            self.lift_for_test(*peer);
        }
    }

    /// The send limit of the tunnel to `peer` steps aside for a test, and
    /// comes back after it: what it learned with one number of lanes would
    /// hold the other one back too. One with a rate that is set stays.
    fn lift_for_test(&self, peer: SiteId) {
        let auto = self
            .config
            .as_ref()
            .is_some_and(|c| c.local.shape_of(peer) == Shape::Auto);
        if auto {
            let lifted = self.lane_lifted.contains(&peer) || self.runtime.unshaped.contains(&peer);
            self.limits.lift(&self.network, peer, lifted);
        }
    }

    fn read_lanes_found(&self) -> FoundFile {
        crate::files::read_optional(&self.paths.lanes_found())
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default()
    }

    /// Writes the number found for the tunnel to `peer` where it is another
    /// one than the file has, and once a day while tests confirm it.
    fn keep_lanes_found(&mut self, peer: SiteId, now: Instant) {
        const AGAIN: Duration = Duration::from_secs(24 * 60 * 60);
        let Some(law) = self.lane_laws.get_mut(&peer) else {
            return;
        };
        let n = law.active();
        let same = law
            .kept
            .is_some_and(|(kept, at)| kept == n && now.saturating_duration_since(at) < AGAIN);
        if same || !law.law.found() {
            return;
        }
        law.kept = Some((n, now));
        let line = law.line.0.clone();
        let mut file = self.read_lanes_found();
        file.put(&peer.to_string(), n, line, super::lanes::unix_now());
        if let Ok(text) = serde_json::to_string_pretty(&file)
            && let Err(e) = crate::files::write_atomic(&self.paths.lanes_found(), &text)
        {
            debug!("{e:#}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay::LaneLoad;

    #[test]
    fn what_both_ends_can_is_the_least_of_their_lanes_legs_and_cores() {
        let note = |can, legs, cores| LaneNote {
            can,
            legs,
            cores,
            ..LaneNote::default()
        };
        assert_eq!(both(&note(16, 16, 8), &note(16, 16, 4)), (16, 4));
        assert_eq!(both(&note(16, 8, 2), &note(12, 16, 255)), (8, 2));
        assert_eq!(both(&note(3, 16, 2), &note(16, 16, 1)), (3, 1));
    }

    #[test]
    fn a_second_is_the_difference_of_two_counts() {
        let start = std::time::Instant::now();
        let load = |ms: u64, bytes, waited_ms: u64| LaneLoad {
            at: start + Duration::from_millis(ms),
            bytes,
            again: 0,
            spread: 8,
            worked: crate::relay::Worked {
                backlog_ns: waited_ms * 1_000_000,
                ..crate::relay::Worked::default()
            },
        };
        let s = between(
            &(load(0, 1000, 50), 2000),
            &(load(1250, 9000, 1050), 12_000),
        )
        .unwrap();
        assert_eq!((s.bytes, s.spread, s.free), (8000, 8, true));
        assert!((s.span - 1.25).abs() < 1e-9 && (s.backlog - 0.8).abs() < 1e-9);
        assert!((s.relayed - 0.8).abs() < 1e-9);
        let mut now = load(1250, 9000, 1050);
        now.again = 1500;
        let s = between(&(load(0, 1000, 50), 2000), &(now, 12_000)).unwrap();
        assert!(s.bytes == 8000 && (s.relayed - 0.95).abs() < 1e-9);
        now.worked.memory_bound = true;
        let before = (load(0, 1000, 50), 2000);
        let sample = |ms| (start + Duration::from_millis(ms), Duration::from_millis(32));
        for (ms, expected) in [(0, None), (20, None), (1000, Some(32_000)), (1251, None)] {
            now.worked.ping = Some(sample(ms));
            let s = between(&before, &(now, 12_000)).unwrap();
            assert!(s.memory_bound);
            assert_eq!(s.ping_us, expected);
        }
        // Nothing is compared while the caps try something, and beside
        // another's upload.
        for (tries, beside) in [(true, false), (false, true)] {
            let mut now = load(1250, 9000, 1050);
            (now.worked.tries, now.worked.beside) = (tries, beside);
            let s = between(&(load(0, 1000, 50), 2000), &(now, 12_000)).unwrap();
            assert_eq!((s.tries, s.free), (tries, !beside));
        }
        // (The legs are new: their counts began again.)
        assert!(between(&(load(0, 1000, 50), 2000), &(load(1000, 10, 50), 3000)).is_none());
        assert!(between(&(load(0, 1, 0), 0), &(load(0, 1, 0), 0)).is_none());
    }

    #[test]
    fn a_line_is_the_address_here_and_the_one_there() {
        assert_eq!(line_to(Ipv4Addr::LOCALHOST.into()), "127.0.0.1 127.0.0.1");
    }
}
