//! The relay's interception (its second stage,
//! [`wanderlan_core::sys::relay_hook`]): the devices' new TCP connections
//! through a tunnel with lanes end in the relay's network namespace
//! ([`wanderlan_core::sys::relay_net`]) on this box.
//!
//! - At the start ([`Intercept::start`]): the namespace the daemon made at
//!   its very start, the ports of [`relay::PORTS_ENV`], the maps of a run
//!   that ended without its stop emptied (its programs may still be on the
//!   tunnels) and their pins removed, the maps, the programs of the veths
//!   (B3) and of the namespace (B4). Anything missing: no relay, with the
//!   reason in the log.
//! - Every tick ([`Intercept::tick`]): one veth pair, B3, B4 and a listener
//!   per network VLAN of the bridges of the tunnels with lanes (at most
//!   [`relay::VETHS_MAX`]); the peers that relay (they answered a hello
//!   with OK or busy, and are still there) get B1 and B2 into the programs
//!   of their tunnels ([`relay::set_hooked`], the reconcile puts them
//!   there and says where they are in place, [`relay::attached`]); the
//!   peers the splits serve ([`Shared::set_serving`], [`super::split`])
//!   and that are ready (blocks in place, a warm leg, no run of refusals)
//!   are ready in [`relay_hook::READY_MAP`] for [`READY_FOR`] (only then
//!   does B1 split a SYN), and those of them whose hello said they take
//!   IPv6 in [`relay_hook::READY6_MAP`] too, where this box splits IPv6
//!   (a listener of IPv6 per veth); the MACs the bridges have behind
//!   their tunnels now ([`behind`]) are mirrored into
//!   [`relay_hook::FDB_MAP`] (B1 splits no copy of a flood; also between
//!   two ticks, once a bridge learned a MAC there: [`Intercept::mirror`]).
//!   A flood reaches the ports of this box too, where a device may be that
//!   moved here: it would answer beside the relay. So the mirror has no MAC
//!   the bridge has not: those of a bridge go before the daemon flushes its
//!   FDB ([`Intercept::flushing`]; the devices are asked for right after
//!   it: [`super::again`]) or has it forget those that did not show
//!   ([`super::Relay::confirm`]), one goes before it ages out
//!   ([`AGE_MARGIN`]), and at once where the bridge says it is elsewhere or
//!   nowhere now ([`Left`]);
//!   entries of flows no split holds go after [`SWEEP_AGE`]; the
//!   counters go to the log when they changed. While a network has
//!   tunnels with lanes, the maps are pinned below
//!   `/sys/fs/bpf/wanderlan/relay/` (the cleanup after a killed run empties
//!   them there); once none has, the pins go ([`Intercept::withdraw`]).
//! - At the stop ([`Intercept::stop`]): nothing split any more, the veths
//!   and the pins gone; the cleanup after a run removes what is left
//!   ([`cleanup`]).

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::os::fd::{AsFd as _, OwnedFd};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::time::Instant;
use tracing::{debug, info, warn};
use wanderlan_core::relay::{self, LISTEN_PORT, VETHS_MAX};
use wanderlan_core::sys::SysResult;
use wanderlan_core::sys::clsact;
use wanderlan_core::sys::netlink::Netlink;
use wanderlan_core::sys::observe::{FdbEntry, ObserveOps as _};
use wanderlan_core::sys::relay_hook::{
    self, AnyFlow, Counter, FdbKey, InjKey, InjKey6, RelayMaps, VethKey, VethValue, now_ns,
};
use wanderlan_core::sys::relay_net::{self, RelayNs};

use super::NetInput;
use super::again::Again;
use crate::logging::log_change;

/// How long a peer stays ready for new splits after a tick saw it so (the
/// task ticks every second; a daemon that stalls stops splitting).
pub const READY_FOR: Duration = Duration::from_millis(2500);
/// How often the entries of the flows are swept and the counters logged.
const SWEEP_EVERY: Duration = Duration::from_secs(10);
/// The age from which an entry nobody holds goes.
const SWEEP_AGE: Duration = Duration::from_secs(30);
/// How long before the bridge forgets a silent MAC (its ageing) the mirror
/// has it no more, in seconds. A MAC in the mirror stays there until it is
/// read again: the next tick, at the latest [`READY_FOR`] after the last one
/// (then B1 splits nothing), and as long again where a dump fails; and the
/// age in the dump leaves out the part of a second.
const AGE_MARGIN: u64 = 6;
/// The ageing of a bridge that does not say its own (the kernel's default).
const AGEING: u64 = 300;
/// How long the veths are made at a stretch ([`Intercept::veths`]).
const VETHS_FOR: Duration = Duration::from_millis(100);
/// How long a network VLAN whose veth failed waits for the next try.
const RETRY: Duration = Duration::from_secs(60);
/// How long the blocks of a peer may take into the kernel before the log
/// warns (the kernel refused them, most likely).
const ATTACH_WARN: Duration = Duration::from_secs(30);

/// A network segment of the relay: a bridge (by index) with its MTU and
/// the network VLANs its tunnels with lanes carry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    pub mtu: u32,
    pub vlans: BTreeSet<u16>,
}

/// The veth of a network VLAN, with its listener.
#[derive(Debug, Clone)]
pub struct VethInfo {
    /// Its number (`wlr<k>`, `rv<k>`).
    pub k: u8,
    /// The index of `wlr<k>`.
    pub wlr: u32,
    /// The MAC of `rv<k>`.
    pub rv_mac: [u8; 6],
    /// The listener in the relay's namespace, bound to `rv<k>`.
    pub listener: Arc<OwnedFd>,
    /// That of IPv6, where this box splits IPv6.
    pub listener6: Option<Arc<OwnedFd>>,
}

/// The veths by (bridge, network VLAN).
pub type Listeners = BTreeMap<(u32, u16), VethInfo>;

/// What the splits ([`super::split`]) share with the interception.
#[derive(Debug, Default)]
pub struct Shared {
    /// The peers whose splits it serves.
    serving: Mutex<BTreeSet<Ipv4Addr>>,
    /// The flows the splits hold (either way, with how many hold each):
    /// their entries stay.
    held: Mutex<BTreeMap<AnyFlow, u32>>,
    /// The veths by (bridge, network VLAN).
    listeners: Mutex<Listeners>,
    /// The devices they went to, asked for again after a flush of the
    /// bridges.
    pub again: Again,
}

impl Shared {
    /// The peers whose splits are served (B1 splits a SYN to a peer only
    /// while it is among them and its legs are ready).
    pub fn set_serving(&self, peers: BTreeSet<Ipv4Addr>) {
        *self.serving.lock().unwrap_or_else(PoisonError::into_inner) = peers;
    }

    /// A flow a split relays (its entries stay until [`Self::release`]).
    pub fn hold(&self, flow: AnyFlow) {
        *self
            .held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(flow)
            .or_default() += 1;
    }

    /// A split of the flow ended: whether none holds it any more.
    pub fn release(&self, flow: &AnyFlow) -> bool {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        match held.get_mut(flow) {
            Some(n) if *n > 1 => {
                *n -= 1;
                false
            }
            _ => {
                held.remove(flow);
                true
            }
        }
    }

    /// The veths now: (bridge, network VLAN) → veth and listener.
    pub fn listeners(&self) -> Listeners {
        self.listeners
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The veth of a network VLAN of a bridge.
    pub fn veth(&self, bridge: u32, vlan: u16) -> Option<VethInfo> {
        self.listeners
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(bridge, vlan))
            .cloned()
    }

    fn serving(&self) -> BTreeSet<Ipv4Addr> {
        self.serving
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn held(&self, flow: &AnyFlow) -> bool {
        self.held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(flow)
    }
}

/// A veth pair of the relay with its programs and listener.
struct VethPair {
    veth: relay_net::Veth,
    mtu: u32,
    /// The TCX links of B3 and B4 (they go with the pair).
    _links: [OwnedFd; 2],
}

/// Where the mirror of the FDBs goes: [`relay_hook::FDB_MAP`].
pub trait FdbMap {
    /// The VXLAN port it has a MAC behind, where it has it.
    fn get(&self, key: FdbKey) -> Option<u32>;
    /// Puts a MAC in, behind the VXLAN port `vx`.
    fn set(&self, key: FdbKey, vx: u32) -> Result<(), String>;
    /// Takes a MAC out, where it is there.
    fn remove(&self, key: FdbKey) -> Result<(), String>;
}

impl FdbMap for RelayMaps {
    fn get(&self, key: FdbKey) -> Option<u32> {
        // (Not known: behind no port there is, so it goes.)
        self.fdb_of(key).unwrap_or(Some(0))
    }

    fn set(&self, key: FdbKey, vx: u32) -> Result<(), String> {
        self.set_fdb(key, vx)
    }

    fn remove(&self, key: FdbKey) -> Result<(), String> {
        self.remove_fdb(key)
    }
}

/// The MACs that left their tunnels as the bridges say it, between two
/// readings of the FDBs: they go from the mirror at once.
#[derive(Debug, Default)]
pub struct Left(Mutex<LeftNow>);

#[derive(Debug, Default)]
struct LeftNow {
    /// The FDBs are being read: what they say may be older.
    reading: bool,
    /// Those that went since the last reading was written.
    macs: BTreeSet<FdbKey>,
}

impl Left {
    fn now(&self) -> std::sync::MutexGuard<'_, LeftNow> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The bridge has the MAC of `key` behind the tunnel `at` now, or
    /// (`None`) at a port of this box or nowhere: where `map` has it behind
    /// another one it goes, and a reading that runs does not put it back.
    pub fn left(&self, key: FdbKey, at: Option<u32>, map: &impl FdbMap) {
        let mut now = self.now();
        let stays = match map.get(key) {
            Some(vx) => at == Some(vx),
            None => at.is_some() || !now.reading,
        };
        if stays {
            return;
        }
        if let Err(e) = map.remove(key) {
            debug!("Lane relay: a MAC that moved is still mirrored: {e}");
        }
        now.macs.insert(key);
    }
}

/// The mirror of the bridges' FDBs: the MACs behind the tunnels of the
/// peers with B1.
struct Mirror {
    /// As written ([`FdbMap`]), but for those of `left`.
    fdb: BTreeMap<FdbKey, u32>,
    left: Arc<Left>,
    /// When the FDBs were last read.
    read_at: Instant,
    /// Why they are not read (logged once).
    told: Option<String>,
    /// The log said the mirror is full.
    full: bool,
}

impl Mirror {
    fn new() -> Self {
        Self {
            fdb: BTreeMap::new(),
            left: Arc::default(),
            read_at: Instant::now(),
            told: None,
            full: false,
        }
    }

    /// What is mirrored of the `bridges`, but for what left meanwhile.
    fn of(&self, bridges: impl Fn(u32) -> bool) -> BTreeMap<FdbKey, u32> {
        let left = self.left.now();
        let of = |k: &FdbKey| bridges(k.net) && !left.macs.contains(k);
        let of = self.fdb.iter().filter(|(k, _)| of(k));
        of.map(|(k, vx)| (*k, *vx)).collect()
    }

    /// Nothing of the `bridges` is mirrored any more (new connections pass
    /// unsplit) until their FDBs are read again.
    fn clear(&mut self, bridges: impl Fn(u32) -> bool, map: &impl FdbMap) {
        let rest = self.fdb.iter().filter(|(k, _)| !bridges(k.net));
        let rest = rest.map(|(k, vx)| (*k, *vx)).collect();
        if let (_, _, Some(e)) = self.write(rest, map) {
            warn!("Lane relay: the mirror of the bridges' FDBs is not empty: {e}");
        }
    }

    /// Reads the bridges' FDBs (`dump`) and writes what changed behind
    /// `tunnels` (peer → VXLAN port and bridge) into `map`. `ageing`: that
    /// of the bridges, in seconds.
    async fn read(
        &mut self,
        dump: impl Future<Output = SysResult<Vec<FdbEntry>>>,
        tunnels: &BTreeMap<Ipv4Addr, (u32, u32)>,
        ageing: &BTreeMap<u32, u64>,
        map: &impl FdbMap,
    ) {
        let began = Instant::now();
        let ports: BTreeMap<u32, u32> = tunnels.values().copied().collect();
        let max = usize::try_from(relay_hook::FDB_MAX).unwrap_or(usize::MAX);
        let mut want = BTreeMap::new();
        if !ports.is_empty() {
            self.reading();
            match dump.await {
                Ok(entries) => {
                    if self.told.take().is_some() {
                        info!("Lane relay: the bridges' FDBs are read again");
                    }
                    want = behind(&entries, &ports, ageing);
                }
                Err(e) => {
                    let why = e.to_string();
                    if self.told.as_ref() != Some(&why) {
                        warn!("Lane relay: the bridges' FDBs are not read: {why}");
                        self.told = Some(why);
                    }
                    // (What is mirrored stays, but not for long.)
                    let long = began.saturating_duration_since(self.read_at) >= READY_FOR;
                    self.clear(|_| long, map);
                    return;
                }
            }
        }
        self.read_at = began;
        let live = want.len();
        if live > max && !std::mem::replace(&mut self.full, true) {
            warn!(
                "Lane relay: {live} MACs behind its tunnels, {max} are mirrored; SYNs to the others are not split"
            );
        }
        let want = want.into_iter().take(max).collect();
        let (added, removed, failed) = self.write(want, map);
        if added + removed > 0 || failed.is_some() {
            debug!(
                "Lane relay: {} MACs behind its tunnels, {added} new, {removed} gone (read in {:.1} ms){}",
                self.fdb.len(),
                began.elapsed().as_secs_f64() * 1e3,
                failed.map_or_else(String::new, |e| format!("; not all written: {e}"))
            );
        }
    }

    /// A reading begins: a MAC that leaves from here on may still be in it.
    fn reading(&mut self) {
        let mut left = self.left.now();
        left.reading = true;
        for k in std::mem::take(&mut left.macs) {
            self.fdb.remove(&k);
        }
    }

    /// Makes `map` have `want` but for what left meanwhile: how many are
    /// new, how many went, and an error of what was not written (tried again
    /// the next time).
    fn write(
        &mut self,
        mut want: BTreeMap<FdbKey, u32>,
        map: &impl FdbMap,
    ) -> (usize, usize, Option<String>) {
        let (mut added, mut removed, mut failed) = (0, 0, None);
        // (Held to the end: what leaves now is taken out after it.)
        let mut left = self.left.now();
        left.reading = false;
        for k in std::mem::take(&mut left.macs) {
            want.remove(&k);
            // (Tried again where it did not go.)
            if map.get(k).is_none() {
                removed += usize::from(self.fdb.remove(&k).is_some());
            }
        }
        self.fdb.retain(|k, _| {
            if want.contains_key(k) {
                return true;
            }
            match map.remove(*k) {
                Ok(()) => {
                    removed += 1;
                    false
                }
                Err(e) => {
                    failed = Some(e);
                    true
                }
            }
        });
        for (k, vx) in want {
            if self.fdb.get(&k) == Some(&vx) {
                continue;
            }
            match map.set(k, vx) {
                Ok(()) => {
                    self.fdb.insert(k, vx);
                    added += 1;
                }
                Err(e) => failed = Some(e),
            }
        }
        (added, removed, failed)
    }
}

/// The interception of a run.
pub struct Intercept {
    ns: &'static RelayNs,
    /// The netlink connection in the namespace.
    inner: Netlink,
    maps: Arc<RelayMaps>,
    inject: OwnedFd,
    assign: OwnedFd,
    veths: BTreeMap<(u32, u16), VethPair>,
    /// Network VLANs without a veth: more than [`VETHS_MAX`] (told once,
    /// tried again when a veth goes), or it failed (when: tried again
    /// after [`RETRY`]).
    told: BTreeMap<(u32, u16), Option<Instant>>,
    /// The peers with B1 (their legs were ready once).
    hooked: BTreeSet<Ipv4Addr>,
    /// The peers ready for new splits at the last tick, and of IPv6.
    ready: BTreeSet<Ipv4Addr>,
    ready6: BTreeSet<Ipv4Addr>,
    /// This box splits the devices' connections of IPv6 (a listener of
    /// IPv6 per veth, the rules and routes of IPv6 in the namespace).
    ipv6: bool,
    /// The mirror of the bridges' FDBs.
    mirror: Mirror,
    /// The numbers of veths taken by interfaces of someone else.
    foreign: BTreeSet<u8>,
    /// The peers with B1 whose blocks are not in the kernel yet: since
    /// when, and whether the log said so.
    pending: BTreeMap<Ipv4Addr, (Instant, bool)>,
    shared: Arc<Shared>,
    swept: Instant,
    counters: Vec<u64>,
    /// The maps are pinned ([`relay_hook::pin_dir`]), and why they are not
    /// (logged once).
    pinned: bool,
    pin_told: Option<String>,
}

impl Intercept {
    /// The interception, or why there is none (`net` the box's netlink;
    /// `ipv6`: the devices' connections of IPv6 too, where the namespace
    /// has IPv6).
    pub async fn start(net: &Netlink, ipv6: bool) -> Result<Self, String> {
        let ns = match relay_net::started() {
            Some(Ok(ns)) => ns,
            Some(Err(e)) => return Err(format!("its network namespace: {e}")),
            None => return Err("its network namespace was not made at the start".into()),
        };
        for note in ns.notes() {
            info!("Lane relay: a setting of its namespace is not there: {note}");
        }
        let ports = relay::ports(std::env::var(relay::PORTS_ENV).ok().as_deref())?;
        relay::set_ports(ports.clone());
        // (Those of a run without its stop or cleanup: its programs may
        // still be on the tunnels until the reconcile.)
        let left = relay_hook::clear_pinned(&relay_hook::pin_dir());
        if left > 0 {
            info!("Lane relay: emptied {left} entries of the maps of an earlier run");
        }
        relay_hook::remove_pins(&relay_hook::pin_dir());
        let maps = relay_hook::kernel_maps().map_err(|e| format!("its maps: {e}"))?;
        let inject = relay_hook::load_inject(&maps)
            .map_err(|e| format!("its program of the veths: {}", e.message))?;
        let assign = relay_hook::load_assign(&maps, LISTEN_PORT)
            .map_err(|e| format!("its program of the namespace: {}", e.message))?;
        let ipv6 = ipv6 && ns.ipv6();
        let inner = ns.netlink(tokio::runtime::Handle::current())?;
        relay_net::prepare(&inner, ipv6).await?;
        // (Veths of a run without its stop or cleanup.)
        let left = relay_net::remove_all(net).await;
        if left > 0 {
            log_change!("Lane relay: removed {left} veths of an earlier run");
        }
        info!(
            "Lane relay: intercepts the new TCP connections {} of the trunk ports {} where the relay serves (listeners at port {LISTEN_PORT} in its namespace)",
            if ipv6 { "of IPv4 and IPv6" } else { "of IPv4" },
            match &ports {
                None => "to every port".to_string(),
                Some(p) => format!(
                    "to ports {}",
                    p.iter().map(u16::to_string).collect::<Vec<_>>().join(",")
                ),
            }
        );
        Ok(Self {
            ns,
            inner,
            maps,
            inject,
            assign,
            veths: BTreeMap::new(),
            told: BTreeMap::new(),
            hooked: BTreeSet::new(),
            ready: BTreeSet::new(),
            ready6: BTreeSet::new(),
            ipv6,
            mirror: Mirror::new(),
            foreign: BTreeSet::new(),
            pending: BTreeMap::new(),
            shared: Arc::default(),
            swept: Instant::now(),
            counters: vec![0; Counter::ALL.len()],
            pinned: false,
            pin_told: None,
        })
    }

    /// The maps pinned ([`relay_hook::pin_dir`]) while the relay has a
    /// network: what a killed run left, the cleanup empties there.
    fn pin(&mut self) {
        if self.pinned {
            return;
        }
        match self.maps.pin(&relay_hook::pin_dir()) {
            Ok(()) => {
                self.pinned = true;
                self.pin_told = None;
            }
            Err(e) => {
                if self.pin_told.as_ref() != Some(&e) {
                    warn!("Lane relay: its maps are not pinned: {e}");
                    self.pin_told = Some(e);
                }
            }
        }
    }

    /// No network has tunnels with lanes any more, and no leg is left (a
    /// reset, the last tunnel gone): the pins go.
    pub fn withdraw(&mut self) {
        if std::mem::take(&mut self.pinned) {
            relay_hook::remove_pins(&relay_hook::pin_dir());
        }
    }

    /// The peers whose tunnels' programs split into the relay, and those
    /// of them ready for new splits (as the last tick left them).
    pub fn peers(&self) -> (BTreeSet<Ipv4Addr>, BTreeSet<Ipv4Addr>) {
        (self.hooked.clone(), self.ready.clone())
    }

    /// What the splits share with it.
    pub fn shared(&self) -> Arc<Shared> {
        self.shared.clone()
    }

    /// Its namespace (the onward sockets of the splits) and maps.
    pub fn kernel(&self) -> (&'static RelayNs, Arc<RelayMaps>) {
        (self.ns, self.maps.clone())
    }

    /// One tick (see the module), once every veth is there
    /// ([`Self::veths`]): whether the peers with B1 changed.
    /// `capable`: the peer relays (its tunnel gets B1 and B2); `ready`: it
    /// takes new splits now (where the splits serve it); `ipv6`: those of
    /// IPv6 too (its hello said so).
    pub async fn tick(
        &mut self,
        net: &Netlink,
        input: Option<&NetInput>,
        capable: impl Fn(Ipv4Addr) -> bool,
        ready: impl Fn(Ipv4Addr) -> bool,
        ipv6: impl Fn(Ipv4Addr) -> bool,
    ) -> bool {
        let changed = self.hook(input, capable, false);
        self.watch_attach();
        self.mirror(net, input).await;
        self.readiness(&ready, &ipv6);
        if self.swept.elapsed() >= SWEEP_EVERY {
            self.swept = Instant::now();
            self.sweep();
            self.log_counters();
        }
        changed
    }

    /// The tunnels of the peers that relay get B1 and B2 (`capable`):
    /// whether they changed. `coming`: the veths are being made still, and
    /// their programs go into the kernel meanwhile (nothing is split before
    /// a peer is ready, which [`Self::tick`] says, and the peers hear busy
    /// before, [`super::leg::Legs::made`]).
    pub fn hook(
        &mut self,
        input: Option<&NetInput>,
        capable: impl Fn(Ipv4Addr) -> bool,
        coming: bool,
    ) -> bool {
        let peers: BTreeSet<Ipv4Addr> = input
            .map(|i| i.peers.iter().map(|p| p.inner).collect())
            .unwrap_or_default();
        self.hooked.retain(|p| peers.contains(p));
        self.hooked
            .extend(peers.iter().copied().filter(|p| capable(*p)));
        if self.veths.is_empty() && !coming {
            self.hooked.clear();
        }
        let changed = relay::set_hooked(Some(self.hooked.clone()));
        if changed {
            info!(
                "Lane relay: the tunnels to {} split the devices' new TCP connections where the relay serves",
                if self.hooked.is_empty() {
                    "no peer".to_string()
                } else {
                    self.hooked
                        .iter()
                        .map(Ipv4Addr::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                }
            );
        }
        changed
    }

    /// Warns (once) of a peer whose blocks are not in the kernel
    /// [`ATTACH_WARN`] after they were asked for: nothing is split to it.
    fn watch_attach(&mut self) {
        let attached = relay::attached();
        let hooked = &self.hooked;
        self.pending
            .retain(|p, _| hooked.contains(p) && !attached.contains(p));
        for peer in hooked.iter().filter(|p| !attached.contains(*p)) {
            let (since, told) = self
                .pending
                .entry(*peer)
                .or_insert_with(|| (Instant::now(), false));
            if !*told && since.elapsed() >= ATTACH_WARN {
                *told = true;
                warn!(
                    "Lane relay: the programs of the tunnel to {peer} do not carry its blocks after {} s (the kernel refused them? see above): nothing is split to it, and its splits are refused here",
                    ATTACH_WARN.as_secs()
                );
            }
        }
    }

    /// The MACs that left their tunnels, for the bridges' events
    /// ([`super::Relay::left`]).
    pub fn left(&self) -> Arc<Left> {
        self.mirror.left.clone()
    }

    /// The MACs behind the tunnels of the peers with B1, as the bridges'
    /// FDBs have them, into [`relay_hook::FDB_MAP`]: at every tick, and
    /// between two of them where a bridge learned one there
    /// ([`super::Relay::learned`]), with the `input` of the last tick.
    /// Nothing else of a tick: who is ready for new splits, and until when,
    /// is up to [`Self::tick`] alone.
    pub async fn mirror(&mut self, net: &Netlink, input: Option<&NetInput>) {
        // The tunnels of the peers with B1: their VXLAN ports and bridges.
        let tunnels: BTreeMap<Ipv4Addr, (u32, u32)> = input
            .map(|i| {
                i.peers
                    .iter()
                    .filter(|p| self.hooked.contains(&p.inner))
                    .filter_map(|p| p.tunnel.as_ref().map(|t| (p.inner, (t.vx, t.bridge))))
                    .collect()
            })
            .unwrap_or_default();
        let ageing = tunnels
            .values()
            .map(|(_, bridge)| (*bridge, ageing_of(*bridge)))
            .collect();
        self.mirror
            .read(net.fdb(), &tunnels, &ageing, &*self.maps)
            .await;
    }

    /// All that is mirrored, with the tunnels.
    pub fn all_mirrored(&self) -> BTreeMap<FdbKey, u32> {
        self.mirror.of(|_| true)
    }

    /// What is mirrored of `bridges`, with the tunnels.
    pub fn mirrored(&self, bridges: &[u32]) -> BTreeMap<FdbKey, u32> {
        self.mirror.of(|b| bridges.contains(&b))
    }

    /// Before the FDBs of `bridges` are flushed: nothing of them is
    /// mirrored, so B1 splits no SYN they then flood. (No reading runs until
    /// the flush is done: [`super::Relay::flushing`].) What was mirrored of
    /// them until now, with the tunnels.
    pub fn flushing(&mut self, bridges: &[u32]) -> BTreeMap<FdbKey, u32> {
        let mirrored = self.mirrored(bridges);
        self.mirror.clear(|b| bridges.contains(&b), &*self.maps);
        mirrored
    }

    /// The veths as the segments of `input` want them, for [`VETHS_FOR`]:
    /// true where some are still to be made. (Each takes the kernel tens of
    /// milliseconds, all of a box with many VLANs seconds, and the daemon
    /// waits for the relay's lock where it flushes a bridge: a tunnel that
    /// comes up goes in between.)
    pub async fn veths(&mut self, net: &Netlink, input: Option<&NetInput>) -> bool {
        if input.is_some() {
            self.pin();
        }
        let (began, mut made) = (Instant::now(), false);
        let want: BTreeMap<(u32, u16), u32> = input
            .map(|i| {
                i.segments
                    .iter()
                    .flat_map(|(bridge, s)| s.vlans.iter().map(move |v| ((*bridge, *v), s.mtu)))
                    .collect()
            })
            .unwrap_or_default();
        // Those of a bridge whose MTU changed take it: their splits go on.
        // (One that cannot is made anew.)
        for (key, pair) in &mut self.veths {
            let Some(mtu) = want.get(key).filter(|mtu| **mtu != pair.mtu) else {
                continue;
            };
            match relay_net::set_veth_mtu(net, &self.inner, &pair.veth, *mtu).await {
                Ok(()) => {
                    log_change!("Lane relay: {} (MTU {mtu})", relay::wlr_name(pair.veth.k));
                    pair.mtu = *mtu;
                }
                Err(e) => debug!("Lane relay: {e}"),
            }
        }
        let gone: Vec<(u32, u16)> = self
            .veths
            .iter()
            .filter(|(key, pair)| want.get(key) != Some(&pair.mtu))
            .map(|(key, _)| *key)
            .collect();
        still_told(&mut self.told, &want, !gone.is_empty());
        for key in gone {
            if let Some(pair) = self.veths.remove(&key) {
                self.remove(net, key, pair).await;
            }
        }
        for (key, mtu) in want {
            if self.veths.contains_key(&key) || self.told.contains_key(&key) {
                continue;
            }
            if made && began.elapsed() >= VETHS_FOR {
                return true;
            }
            made = true;
            let taken: BTreeSet<u8> = self.veths.values().map(|p| p.veth.k).collect();
            let free = (0..VETHS_MAX).find(|k| !taken.contains(k) && !self.foreign.contains(k));
            let free = match free {
                // (An interface of that name that is not the relay's stays,
                // and the next number is taken.)
                Some(k) => match relay_net::foreign_name(net, k).await {
                    Ok(Some(name)) => {
                        warn!("Lane relay: {name} is not its interface: it takes another number");
                        self.foreign.insert(k);
                        (0..VETHS_MAX).find(|k| !taken.contains(k) && !self.foreign.contains(k))
                    }
                    _ => Some(k),
                },
                None => None,
            };
            let Some(k) = free else {
                warn!(
                    "Lane relay: VLAN {} of bridge #{} gets no veth (it has {VETHS_MAX} already); its connections are not split",
                    key.1, key.0
                );
                self.told.insert(key, None);
                continue;
            };
            match self.add(net, key, mtu, k).await {
                Ok(pair) => {
                    self.veths.insert(key, pair);
                }
                Err(e) => {
                    warn!(
                        "Lane relay: no veth for VLAN {} of bridge #{}: {e}; its connections are not split",
                        key.1, key.0
                    );
                    self.told.insert(key, Some(Instant::now()));
                }
            }
        }
        false
    }

    /// Makes the veth pair `k` of the network VLAN `key`: B3, B4, the
    /// listener, its entry in the map of the veths.
    async fn add(
        &self,
        net: &Netlink,
        key: (u32, u16),
        mtu: u32,
        k: u8,
    ) -> Result<VethPair, String> {
        let veth = relay_net::add_veth(net, &self.inner, self.ns, k, mtu).await?;
        let made = (|| {
            let b3 = relay_net::attach_inject(veth.wlr, self.inject.as_fd())?;
            let b4 = relay_net::attach_assign(self.ns, veth.rv, &self.assign)?;
            let listener = relay_net::listen(self.ns, k)?;
            let listener6 = if self.ipv6 {
                Some(relay_net::listen6(self.ns, k)?)
            } else {
                None
            };
            self.maps.set_veth(
                VethKey {
                    net: key.0,
                    vlan: key.1,
                },
                VethValue {
                    wlr: veth.wlr,
                    rv_mac: veth.rv_mac,
                },
            )?;
            Ok::<_, String>((b3, b4, listener, listener6))
        })();
        match made {
            Ok((b3, b4, listener, listener6)) => {
                self.shared
                    .listeners
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(
                        key,
                        VethInfo {
                            k,
                            wlr: veth.wlr,
                            rv_mac: veth.rv_mac,
                            listener: Arc::new(listener),
                            listener6: listener6.map(Arc::new),
                        },
                    );
                log_change!(
                    "Lane relay: {} for VLAN {} of bridge #{} (MTU {mtu})",
                    relay::wlr_name(k),
                    key.1,
                    key.0
                );
                Ok(VethPair {
                    veth,
                    mtu,
                    _links: [b3, b4],
                })
            }
            Err(e) => {
                relay_net::remove_veth(net, veth.wlr, Some(&self.inner), k).await;
                Err(e)
            }
        }
    }

    /// Removes the veth pair of `key` with its entries and listener.
    async fn remove(&self, net: &Netlink, key: (u32, u16), pair: VethPair) {
        let _ = self.maps.remove_veth(VethKey {
            net: key.0,
            vlan: key.1,
        });
        self.shared
            .listeners
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&key);
        self.forget_flows(|wlr| wlr == pair.veth.wlr);
        let (wlr, k) = (pair.veth.wlr, pair.veth.k);
        drop(pair);
        relay_net::remove_veth(net, wlr, Some(&self.inner), k).await;
        log_change!("Lane relay: {} removed", relay::wlr_name(k));
    }

    /// Removes the entries of the flows through the veths `of`.
    fn forget_flows(&self, of: impl Fn(u32) -> bool) {
        for (k, v) in self.maps.flows().unwrap_or_default() {
            if of(v.wlr) {
                let inj = InjKey {
                    wlr: v.wlr,
                    flow: k.flow.reversed(),
                };
                self.maps.remove_flow(&k, &inj);
            }
        }
        for (k, _) in self.maps.replies().unwrap_or_default() {
            if of(k.wlr) {
                self.maps.remove_reply(&k);
            }
        }
        for (k, v) in self.maps.flows6().unwrap_or_default() {
            if of(v.wlr) {
                let inj = InjKey6 {
                    wlr: v.wlr,
                    flow: k.flow.reversed(),
                };
                self.maps.remove_flow6(&k, &inj);
            }
        }
        for (k, _) in self.maps.replies6().unwrap_or_default() {
            if of(k.wlr) {
                self.maps.remove_reply6(&k);
            }
        }
    }

    /// The peers ready for new splits: those with B1 that the splits
    /// serve and whose legs are ready, for [`READY_FOR`]; the others not.
    /// Of IPv6: those of them that take it (`ipv6`), where this box splits
    /// IPv6.
    fn readiness(&mut self, ready: &impl Fn(Ipv4Addr) -> bool, ipv6: &impl Fn(Ipv4Addr) -> bool) {
        let serving = self.shared.serving();
        let now: BTreeSet<Ipv4Addr> = self
            .hooked
            .iter()
            .copied()
            .filter(|p| serving.contains(p) && ready(*p))
            .collect();
        let until = now_ns() + u64::try_from(READY_FOR.as_nanos()).unwrap_or(u64::MAX);
        for peer in &now {
            if let Err(e) = self.maps.set_ready(*peer, until) {
                warn!("Lane relay: {peer} not ready for splits: {e}");
            }
        }
        for (peer, _) in self.maps.ready_peers().unwrap_or_default() {
            if !now.contains(&peer) {
                let _ = self.maps.clear_ready(peer);
            }
        }
        let now6: BTreeSet<Ipv4Addr> = now
            .iter()
            .copied()
            .filter(|p| self.ipv6 && ipv6(*p))
            .collect();
        for peer in &now6 {
            if let Err(e) = self.maps.set_ready6(*peer, until) {
                warn!("Lane relay: {peer} not ready for splits of IPv6: {e}");
            }
        }
        for (peer, _) in self.maps.ready6_peers().unwrap_or_default() {
            if !now6.contains(&peer) {
                let _ = self.maps.clear_ready6(peer);
            }
        }
        self.ready = now;
        self.ready6 = now6;
    }

    /// The entries older than [`SWEEP_AGE`] whose flows nobody holds go.
    fn sweep(&self) {
        let age = u64::try_from(SWEEP_AGE.as_nanos()).unwrap_or(u64::MAX);
        let before = now_ns().saturating_sub(age);
        match self.maps.sweep(before, |f| self.shared.held(f)) {
            Ok(0) => {}
            Ok(n) => info!("Lane relay: {n} entries of flows nobody relays removed"),
            Err(e) => warn!("Lane relay: the entries of its flows not swept: {e}"),
        }
        if let Err(e) = self.maps.sweep_past(now_ns()) {
            debug!("Lane relay: the devices past it not swept: {e}");
        }
    }

    /// The counters, where they changed since they were logged.
    fn log_counters(&mut self) {
        let Ok(now) = self.maps.counters() else {
            return;
        };
        if now == self.counters {
            return;
        }
        let text: Vec<String> = Counter::ALL
            .iter()
            .zip(&now)
            .filter(|(_, n)| **n > 0)
            .map(|(c, n)| format!("{} {n}", c.name()))
            .collect();
        info!("Lane relay: interception {}", text.join(", "));
        self.counters = now;
    }

    /// At the stop: nothing split any more, the veths, their entries and
    /// the pins gone.
    pub async fn stop(&mut self, net: &Netlink) {
        relay::set_hooked(None);
        self.hooked.clear();
        self.ready.clear();
        self.ready6.clear();
        for (peer, _) in self.maps.ready_peers().unwrap_or_default() {
            let _ = self.maps.clear_ready(peer);
        }
        for (peer, _) in self.maps.ready6_peers().unwrap_or_default() {
            let _ = self.maps.clear_ready6(peer);
        }
        for k in std::mem::take(&mut self.mirror.fdb).into_keys() {
            let _ = self.maps.remove_fdb(k);
        }
        let _ = self.maps.sweep_past(u64::MAX);
        self.forget_flows(|_| true);
        self.shared
            .listeners
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        for ((net, vlan), pair) in std::mem::take(&mut self.veths) {
            let _ = self.maps.remove_veth(VethKey { net, vlan });
            // The programs of the pair: the kernel waits for each. (The
            // limit of the stop ends it between two pairs.)
            drop(pair);
            tokio::task::yield_now().await;
        }
        // The pairs in one step; the rules and routes in the relay's
        // namespace go with it, at the end of the process.
        let n = relay_net::remove_all(net).await;
        if n > 0 {
            log_change!("Lane relay: {n} veths removed");
        }
        relay_hook::remove_pins(&relay_hook::pin_dir());
    }
}

/// The network VLANs of `told` that go on without a veth: those of `want`
/// whose veth failed less than [`RETRY`] ago, and those that found no
/// number free until one goes free (`freed`).
fn still_told(
    told: &mut BTreeMap<(u32, u16), Option<Instant>>,
    want: &BTreeMap<(u32, u16), u32>,
    freed: bool,
) {
    told.retain(|key, failed| {
        want.contains_key(key) && failed.map_or(!freed, |at| at.elapsed() < RETRY)
    });
}

/// The cleanup after a run (also without the switch: a run that had it):
/// the relay's veths left in the box's namespace (their alias) and the
/// pins of its maps. (Its namespace went with the process.)
pub async fn cleanup(net: &Netlink) {
    // (First: the programs of that run may still be on the tunnels.)
    let n = relay_hook::clear_pinned(&relay_hook::pin_dir());
    if n > 0 {
        log_change!("Cleanup: emptied {n} entries of the lane relay's maps");
    }
    let n = relay_net::remove_all(net).await;
    if n > 0 {
        log_change!("Cleanup: removed {n} veths of the lane relay");
    }
    if relay_hook::remove_pins(&relay_hook::pin_dir()) {
        log_change!("Cleanup: removed the pins of the lane relay's maps");
    }
}

/// The ageing of `bridge` in seconds.
fn ageing_of(bridge: u32) -> u64 {
    clsact::name_of(bridge)
        .and_then(|name| {
            std::fs::read_to_string(format!("/sys/class/net/{name}/bridge/ageing_time")).ok()
        })
        .and_then(|centis| centis.trim().parse::<u64>().ok())
        .map_or(AGEING, |centis| centis / 100)
}

/// The MACs B1 may split toward (key → the VXLAN port): those `entries` (the
/// bridges' FDBs) has behind the VXLAN ports of `ports` (port → bridge) and
/// the bridge does not forget within [`AGE_MARGIN`] (`ageing`: that of the
/// bridges, in seconds). None the bridge has forgotten: it would flood a SYN
/// there, and a device that moved to a port of this box and has not sent
/// since would answer it as well as the relay.
fn behind(
    entries: &[FdbEntry],
    ports: &BTreeMap<u32, u32>,
    ageing: &BTreeMap<u32, u64>,
) -> BTreeMap<FdbKey, u32> {
    entries
        .iter()
        .filter_map(|e| {
            let (bridge, vlan) = (*ports.get(&e.port)?, e.vlan?);
            let ageing = ageing.get(&bridge).copied().unwrap_or(AGEING);
            let stays = e.permanent || e.age_secs().unwrap_or(0) + AGE_MARGIN <= ageing;
            (stays && e.bridge.is_none_or(|b| b == bridge)).then_some((
                FdbKey {
                    net: bridge,
                    vlan,
                    mac: e.mac,
                },
                e.port,
            ))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(mac: u8, vlan: Option<u16>, port: u32, bridge: Option<u32>) -> FdbEntry {
        FdbEntry {
            mac: [2, 0, 0, 0, 0, mac],
            vlan,
            port,
            bridge,
            permanent: false,
            updated: Some(Duration::ZERO),
        }
    }

    fn key(mac: u8, vlan: u16) -> FdbKey {
        FdbKey {
            net: 10,
            vlan,
            mac: [2, 0, 0, 0, 0, mac],
        }
    }

    #[test]
    fn a_vlan_beyond_the_most_veths_waits_until_a_veth_goes() {
        let failed = Some(Instant::now());
        let told: BTreeMap<_, _> = [((10, 70), None), ((10, 71), failed)].into();
        let want: BTreeMap<_, _> = [((10, 70), 1500), ((10, 71), 1500)].into();
        let mut now = told.clone();
        still_told(&mut now, &want, false);
        assert_eq!(now, told);
        // A veth went: the VLAN that found none takes its number, one
        // that failed waits on.
        still_told(&mut now, &want, true);
        assert_eq!(now, [((10, 71), failed)].into());
        // One the tunnels carry no more is forgotten.
        still_told(&mut now, &BTreeMap::new(), false);
        assert!(now.is_empty());
    }

    #[test]
    fn only_what_the_bridge_has_behind_a_tunnel_and_does_not_forget_soon_is_split_to() {
        // Bridge 10 with the VXLAN port 11 of a hooked tunnel and the trunk 3.
        let ports: BTreeMap<u32, u32> = [(11, 10)].into();
        let ageing = [(10, 300)].into();
        let aged = |mac, secs| FdbEntry {
            updated: Option::map(secs, Duration::from_secs),
            ..entry(mac, Some(14), 11, Some(10))
        };
        let fdb = [
            entry(1, Some(14), 11, Some(10)),
            entry(3, Some(14), 3, Some(10)),
            // Another bridge's tunnel, an entry without a VLAN there, and one
            // of another bridge.
            entry(4, Some(14), 21, Some(20)),
            entry(5, None, 11, Some(10)),
            entry(6, Some(14), 11, Some(20)),
            // A silent one: until AGE_MARGIN before the bridge forgets it.
            aged(7, Some(300 - AGE_MARGIN)),
            aged(8, Some(300 - AGE_MARGIN + 1)),
            aged(9, None),
        ];
        let there = |macs: &[u8]| -> BTreeMap<FdbKey, u32> {
            macs.iter().map(|m| (key(*m, 14), 11)).collect()
        };
        assert_eq!(behind(&fdb, &ports, &ageing), there(&[1, 7, 9]));
        // A bridge with an ageing of its own, and one that did not say.
        assert_eq!(
            behind(&fdb, &ports, &[(10, 900)].into()),
            there(&[1, 7, 8, 9])
        );
        assert_eq!(behind(&fdb, &ports, &BTreeMap::new()), there(&[1, 7, 9]));
        // One that forgets at once (a hub).
        assert_eq!(behind(&fdb, &ports, &[(10, 0)].into()), there(&[]));
    }

    /// The map of the mirror without a kernel; it takes nothing new while
    /// it is `full`.
    #[derive(Default)]
    struct Map {
        macs: Mutex<BTreeMap<FdbKey, u32>>,
        full: std::sync::atomic::AtomicBool,
    }

    impl FdbMap for Map {
        fn get(&self, key: FdbKey) -> Option<u32> {
            self.macs.lock().unwrap().get(&key).copied()
        }

        fn set(&self, key: FdbKey, vx: u32) -> Result<(), String> {
            if self.full.load(std::sync::atomic::Ordering::Relaxed) {
                return Err("full".into());
            }
            self.macs.lock().unwrap().insert(key, vx);
            Ok(())
        }

        fn remove(&self, key: FdbKey) -> Result<(), String> {
            self.macs.lock().unwrap().remove(&key);
            Ok(())
        }
    }

    /// The mirror of bridge 10 with the VXLAN port 11 of a peer's tunnel,
    /// and what it writes into.
    struct Bench {
        mirror: Mirror,
        map: Map,
    }

    impl Bench {
        fn new() -> Self {
            Self {
                mirror: Mirror::new(),
                map: Map::default(),
            }
        }

        /// A reading that finds `fdb`, whether at a tick or for a learned
        /// MAC: the MACs in the map after it.
        async fn read(&mut self, fdb: SysResult<&[FdbEntry]>) -> BTreeMap<FdbKey, u32> {
            let tunnels = [(Ipv4Addr::new(242, 0, 0, 1), (11, 10))].into();
            let fdb = fdb.map(<[FdbEntry]>::to_vec);
            self.mirror
                .read(async { fdb }, &tunnels, &BTreeMap::new(), &self.map)
                .await;
            self.macs()
        }

        fn macs(&self) -> BTreeMap<FdbKey, u32> {
            self.map.macs.lock().unwrap().clone()
        }
    }

    #[tokio::test]
    async fn a_flush_empties_the_mirror_first_and_a_mac_is_back_once_it_is_learned_again() {
        let mut bench = Bench::new();
        let fdb = [entry(1, Some(14), 11, Some(10))];
        let there: BTreeMap<_, _> = [(key(1, 14), 11)].into();
        assert_eq!(bench.read(Ok(&fdb)).await, there);
        // Before the daemon flushes the bridge: a SYN to it is a flood from
        // here on, wherever the device is. (Not of another bridge.)
        assert!(bench.mirror.of(|b| b == 20).is_empty());
        bench.mirror.clear(|b| b == 20, &bench.map);
        assert_eq!(bench.macs(), there);
        // (What it had is known before it, to ask for it.)
        assert_eq!(bench.mirror.of(|b| b == 10), there);
        bench.mirror.clear(|b| b == 10, &bench.map);
        assert!(bench.macs().is_empty());
        assert!(bench.read(Ok(&[])).await.is_empty());
        // Learned again behind the tunnel, or at a port of this box.
        assert_eq!(bench.read(Ok(&fdb)).await, there);
        bench.mirror.clear(|_| true, &bench.map);
        let local = [entry(1, Some(14), 3, Some(10))];
        assert!(bench.read(Ok(&local)).await.is_empty());
    }

    #[tokio::test]
    async fn a_mac_that_left_its_tunnel_goes_at_once_and_no_older_reading_puts_it_back() {
        let mut bench = Bench::new();
        let left = bench.mirror.left.clone();
        let fdb = [
            entry(1, Some(14), 11, Some(10)),
            entry(2, Some(14), 11, Some(10)),
        ];
        let rest: BTreeMap<_, _> = [(key(2, 14), 11)].into();
        assert_eq!(bench.read(Ok(&fdb)).await.len(), 2);
        // Without a reading; one that is not mirrored changes nothing.
        left.left(key(1, 14), None, &bench.map);
        left.left(key(3, 14), None, &bench.map);
        assert_eq!(bench.macs(), rest);
        assert_eq!(left.now().macs, [key(1, 14)].into());
        // Learned behind the tunnel it is mirrored behind, and behind
        // another one.
        left.left(key(2, 14), Some(11), &bench.map);
        assert_eq!(bench.macs(), rest);
        left.left(key(2, 14), Some(12), &bench.map);
        assert!(bench.macs().is_empty());
        // Behind the tunnel again: the next reading has it.
        assert_eq!(bench.read(Ok(&fdb)).await.len(), 2);
        assert!(left.now().macs.is_empty());
        // It leaves while the FDBs are read, which still have it there; so
        // does one that was not mirrored yet.
        let tunnels = [(Ipv4Addr::new(242, 0, 0, 1), (11, 10))].into();
        let (mirror, map) = (&mut bench.mirror, &bench.map);
        let dump = async {
            let mut fdb = fdb.to_vec();
            fdb.push(entry(3, Some(14), 11, Some(10)));
            left.left(key(1, 14), None, map);
            left.left(key(3, 14), None, map);
            Ok(fdb)
        };
        let ageing = BTreeMap::new();
        mirror.read(dump, &tunnels, &ageing, map).await;
        assert_eq!(bench.macs(), rest);
        assert_eq!(bench.read(Ok(&fdb)).await.len(), 2);
        // The same where the reading fails, and before a flush.
        let failed = || wanderlan_core::sys::SysError::new("list bridge FDB", "interrupted");
        let (mirror, map) = (&mut bench.mirror, &bench.map);
        let dump = async {
            left.left(key(1, 14), None, map);
            Err(failed())
        };
        mirror.read(dump, &tunnels, &ageing, map).await;
        assert_eq!(bench.macs(), rest);
        assert_eq!(bench.read(Ok(&fdb)).await.len(), 2);
        left.left(key(1, 14), None, &bench.map);
        bench.mirror.clear(|b| b == 20, &bench.map);
        assert_eq!(bench.macs(), rest);
        assert_eq!(bench.read(Ok(&fdb)).await.len(), 2);
    }

    #[tokio::test]
    async fn a_mac_that_moved_leaves_the_mirror_with_the_next_reading_the_others_stay() {
        let mut bench = Bench::new();
        let fdb = [
            entry(1, Some(14), 11, Some(10)),
            entry(2, Some(14), 11, Some(10)),
        ];
        assert_eq!(bench.read(Ok(&fdb)).await.len(), 2);
        let moved = [entry(1, Some(14), 3, Some(10)), fdb[1].clone()];
        let rest: BTreeMap<_, _> = [(key(2, 14), 11)].into();
        assert_eq!(bench.read(Ok(&moved)).await, rest);
        // The bridge forgot it before the mirror was read: gone as well.
        assert_eq!(bench.read(Ok(&fdb)).await.len(), 2);
        assert_eq!(bench.read(Ok(&fdb[1..])).await, rest);
        // Back behind the tunnel.
        assert_eq!(bench.read(Ok(&fdb)).await.len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_reading_that_fails_changes_nothing_for_a_while_and_the_next_one_makes_up_for_it() {
        let mut bench = Bench::new();
        let one = [entry(1, Some(14), 11, Some(10))];
        let two = [one[0].clone(), entry(2, Some(14), 11, Some(10))];
        let failed = || wanderlan_core::sys::SysError::new("list bridge FDB", "interrupted");
        let there = bench.read(Ok(&one)).await;
        assert_eq!(bench.read(Err(failed())).await, there);
        // The map did not take the second one.
        bench
            .map
            .full
            .store(true, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(bench.read(Ok(&two)).await, there);
        bench
            .map
            .full
            .store(false, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(bench.read(Ok(&two)).await.len(), 2);
        // It fails on: nobody knows what the bridge has by now.
        tokio::time::advance(READY_FOR - Duration::from_millis(1)).await;
        assert_eq!(bench.read(Err(failed())).await.len(), 2);
        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(bench.read(Err(failed())).await.is_empty());
        assert_eq!(bench.read(Ok(&two)).await.len(), 2);
    }

    /// The maps of the kernel: `cargo test -- --ignored in_kernel` as root.
    mod in_kernel {
        use super::*;

        #[tokio::test]
        #[ignore = "needs CAP_BPF"]
        async fn a_reading_leaves_who_is_ready_and_until_when() {
            let maps = RelayMaps::create().unwrap();
            let peer = Ipv4Addr::new(242, 0, 0, 1);
            let until = now_ns() + 1_000_000_000;
            maps.set_ready(peer, until).unwrap();
            let mut mirror = Mirror::new();
            let (ageing, tunnels) = (BTreeMap::new(), [(peer, (11, 10))].into());
            for n in 1..=50 {
                let fdb = (1..=n)
                    .map(|m| entry(m, Some(14), 11, Some(10)))
                    .collect::<Vec<_>>();
                mirror
                    .read(async { Ok(fdb) }, &tunnels, &ageing, &maps)
                    .await;
                assert_eq!(maps.fdb().unwrap().len(), usize::from(n));
            }
            // One that left goes without a reading, the rest with a flush.
            assert_eq!(maps.fdb_of(key(1, 14)), Ok(Some(11)));
            mirror.left.left(key(1, 14), None, &maps);
            mirror.left.left(key(2, 14), Some(11), &maps);
            assert_eq!(maps.fdb_of(key(1, 14)), Ok(None));
            assert_eq!(maps.fdb().unwrap().len(), 49);
            mirror.clear(|_| true, &maps);
            assert!(maps.fdb().unwrap().is_empty());
            assert_eq!(maps.ready_peers().unwrap(), [(peer, until)]);
        }
    }
}
