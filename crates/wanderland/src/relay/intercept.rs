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
//!   (a listener of IPv6 per veth); the MACs behind their tunnels (the bridges'
//!   FDBs, and for [`REMEMBER`] the destinations of splits the bridge
//!   forgot that no other port has: [`behind`]) are mirrored into
//!   [`relay_hook::FDB_MAP`] (B1 splits no copy of a flood; also between
//!   two ticks, once a bridge learned a MAC there: [`Intercept::mirror`]);
//!   entries of flows no split holds go after [`SWEEP_AGE`]; the
//!   counters go to the log when they changed. While a network has
//!   tunnels with lanes, the maps are pinned below
//!   `/sys/fs/bpf/wanderlan/relay/` (the cleanup after a killed run empties
//!   them there); once none has, the pins and the file of the MACs splits
//!   went to go ([`Intercept::withdraw`]).
//! - At the stop ([`Intercept::stop`]): nothing split any more, the veths
//!   and the pins gone; the cleanup after a run removes what is left
//!   ([`cleanup`]).

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::os::fd::{AsFd as _, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::time::Instant;
use tracing::{debug, info, warn};
use wanderlan_core::relay::{self, LISTEN_PORT, VETHS_MAX};
use wanderlan_core::sys::SysResult;
use wanderlan_core::sys::netlink::Netlink;
use wanderlan_core::sys::observe::{FdbEntry, ObserveOps as _};
use wanderlan_core::sys::relay_hook::{
    self, AnyFlow, Counter, FdbKey, InjKey, InjKey6, RelayMaps, VethKey, VethValue, now_ns,
};
use wanderlan_core::sys::relay_net::{self, RelayNs};

use super::NetInput;
use crate::logging::log_change;

/// How long a peer stays ready for new splits after a tick saw it so (the
/// task ticks every second; a daemon that stalls stops splitting).
pub const READY_FOR: Duration = Duration::from_millis(2500);
/// How often the entries of the flows are swept and the counters logged.
const SWEEP_EVERY: Duration = Duration::from_secs(10);
/// The age from which an entry nobody holds goes.
const SWEEP_AGE: Duration = Duration::from_secs(30);
/// How long the mirror keeps the MAC a split went to (the far router or
/// server) after the bridge forgot it (its ageing, 300 s by default).
/// Otherwise the first SYN after a quiet while (the router's MAC aged out)
/// is a flood to B1, and so are the connections right behind it until the
/// mirror is read again: an iperf3 run's two, a browser's burst. Only such
/// MACs: a device that moved to a local port and has not sent since would
/// get the relay's answer to a SYN as well as its own.
const REMEMBER: Duration = Duration::from_secs(24 * 3600);
/// The remembered MACs at most (the oldest go first).
const REMEMBER_MAX: usize = 4096;
/// How often the remembered MACs are saved while none came or went (their
/// times only changed).
const SAVE_EVERY: Duration = Duration::from_secs(600);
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
    /// The MACs splits went to since the mirror last read the FDBs (the
    /// bridge, the network VLAN, the destination MAC of the SYN), each
    /// with the VXLAN port of the tunnel it was behind.
    split_to: Mutex<BTreeMap<FdbKey, u32>>,
}

impl Shared {
    /// A split of this box (A) went to `key`'s MAC, behind the tunnel of
    /// the VXLAN port `vx` ([`REMEMBER`]).
    pub fn split_to(&self, key: FdbKey, vx: u32) {
        self.split_to
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key, vx);
    }

    fn take_split_to(&self) -> BTreeMap<FdbKey, u32> {
        std::mem::take(&mut *self.split_to.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Take the destinations only after a successful dump. A split can
    /// arrive while the dump waits, just as a flush removes its MAC from
    /// the bridge. On error the next dump still needs those destinations.
    async fn fdb_with_splits(
        &self,
        read: impl Future<Output = SysResult<Vec<FdbEntry>>>,
    ) -> SysResult<(Vec<FdbEntry>, BTreeMap<FdbKey, u32>)> {
        let entries = read.await?;
        Ok((entries, self.take_split_to()))
    }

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
trait FdbMap {
    fn set(&self, key: FdbKey, vx: u32) -> Result<(), String>;
    fn remove(&self, key: FdbKey) -> Result<(), String>;
}

impl FdbMap for RelayMaps {
    fn set(&self, key: FdbKey, vx: u32) -> Result<(), String> {
        self.set_fdb(key, vx)
    }

    fn remove(&self, key: FdbKey) -> Result<(), String> {
        self.remove_fdb(key)
    }
}

/// The mirror of the bridges' FDBs: the MACs behind the tunnels of the
/// peers with B1.
struct Mirror {
    /// As written ([`FdbMap`]).
    fdb: BTreeMap<FdbKey, u32>,
    /// The MACs splits went to that the bridges had behind the tunnels of
    /// the peers with B1: the VXLAN port and when last ([`behind`]).
    seen: BTreeMap<FdbKey, (u32, Instant)>,
    /// Where they are kept over a restart ([`super::DESTINATIONS`]), those
    /// read back there that wait for their peer's tunnel, the MACs last
    /// saved there, and when.
    seen_path: PathBuf,
    restored: Vec<Restored>,
    saved: BTreeSet<FdbKey>,
    saved_at: Instant,
    /// Why the FDBs are not read (logged once).
    told: Option<String>,
    /// The log said the mirror is full.
    full: bool,
}

impl Mirror {
    /// None yet, with what a run before kept at `seen_path`.
    fn new(seen_path: &Path) -> Self {
        Self {
            fdb: BTreeMap::new(),
            seen: BTreeMap::new(),
            seen_path: seen_path.to_path_buf(),
            restored: load_seen(seen_path, Instant::now()),
            saved: BTreeSet::new(),
            saved_at: Instant::now(),
            told: None,
            full: false,
        }
    }

    /// The MACs splits went to and their file go.
    fn forget(&mut self) {
        self.seen.clear();
        self.restored.clear();
        self.saved.clear();
        match std::fs::remove_file(&self.seen_path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => warn!("Lane relay: {}: {e}", self.seen_path.display()),
        }
    }

    /// Reads the bridges' FDBs (`dump`) and writes what changed behind
    /// `tunnels` (peer → VXLAN port and bridge) into `map`.
    async fn read(
        &mut self,
        dump: impl Future<Output = SysResult<Vec<FdbEntry>>>,
        tunnels: &BTreeMap<Ipv4Addr, (u32, u32)>,
        shared: &Shared,
        map: &impl FdbMap,
    ) {
        let began = Instant::now();
        let ports: BTreeMap<u32, u32> = tunnels.values().copied().collect();
        let max = usize::try_from(relay_hook::FDB_MAX).unwrap_or(usize::MAX);
        let mut want = BTreeMap::new();
        let mut live = 0;
        if ports.is_empty() {
            shared.take_split_to();
            self.seen.clear();
        } else {
            match shared.fdb_with_splits(dump).await {
                Ok((entries, split_to)) => {
                    if self.told.take().is_some() {
                        info!("Lane relay: the bridges' FDBs are read again");
                    }
                    let now = Instant::now();
                    restore(&mut self.restored, tunnels, &mut self.seen, now);
                    (want, live) = behind(&entries, &ports, &split_to, &mut self.seen, now, max);
                    let peer_of: BTreeMap<u32, Ipv4Addr> =
                        tunnels.iter().map(|(peer, (vx, _))| (*vx, *peer)).collect();
                    self.save(&peer_of);
                }
                Err(e) => {
                    // (What is mirrored stays.)
                    let why = e.to_string();
                    if self.told.as_ref() != Some(&why) {
                        warn!("Lane relay: the bridges' FDBs are not read: {why}");
                        self.told = Some(why);
                    }
                    return;
                }
            }
        }
        if live > max && !std::mem::replace(&mut self.full, true) {
            warn!(
                "Lane relay: {live} MACs behind its tunnels, {max} are mirrored; SYNs to the others are not split"
            );
        }
        let gone: Vec<FdbKey> = self
            .fdb
            .keys()
            .filter(|k| !want.contains_key(*k))
            .copied()
            .collect();
        let (mut added, mut removed, mut failed) = (0_usize, 0_usize, None);
        for k in gone {
            match map.remove(k) {
                Ok(()) => {
                    self.fdb.remove(&k);
                    removed += 1;
                }
                Err(e) => failed = Some(e),
            }
        }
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
        if added + removed > 0 || failed.is_some() {
            debug!(
                "Lane relay: {} MACs behind its tunnels, {added} new, {removed} gone (read in {:.1} ms){}",
                self.fdb.len(),
                began.elapsed().as_secs_f64() * 1e3,
                failed.map_or_else(String::new, |e| format!("; not all written: {e}"))
            );
        }
    }

    /// The remembered MACs into their file, when some came or went, or
    /// after [`SAVE_EVERY`] (their times).
    fn save(&mut self, peer_of: &BTreeMap<u32, Ipv4Addr>) {
        let keys: BTreeSet<FdbKey> = self.seen.keys().copied().collect();
        if keys == self.saved && (keys.is_empty() || self.saved_at.elapsed() < SAVE_EVERY) {
            return;
        }
        let now = Instant::now();
        let saved = saved_seen(&self.seen, peer_of, &self.restored, now, unix_now());
        let text = serde_json::to_string(&saved).unwrap_or_default();
        if let Err(e) = crate::files::write_atomic(&self.seen_path, &text) {
            warn!("Lane relay: {e:#}");
        }
        self.saved = keys;
        self.saved_at = now;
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
    /// `seen_path` where the MACs splits went to are kept over a restart;
    /// `ipv6`: the devices' connections of IPv6 too, where the namespace
    /// has IPv6).
    pub async fn start(net: &Netlink, seen_path: &Path, ipv6: bool) -> Result<Self, String> {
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
            mirror: Mirror::new(seen_path),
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
    /// reset, the last tunnel gone): the pins and the file of the MACs the
    /// splits went to go, and what of them it holds.
    pub fn withdraw(&mut self) {
        if std::mem::take(&mut self.pinned) {
            relay_hook::remove_pins(&relay_hook::pin_dir());
        }
        self.mirror.forget();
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

    /// One tick (see the module): whether the peers with B1 changed.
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
        if input.is_some() {
            self.pin();
        }
        self.veths(net, input).await;
        let peers: BTreeSet<Ipv4Addr> = input
            .map(|i| i.peers.iter().map(|p| p.inner).collect())
            .unwrap_or_default();
        self.hooked.retain(|p| peers.contains(p));
        self.hooked
            .extend(peers.iter().copied().filter(|p| capable(*p)));
        if self.veths.is_empty() {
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
        self.mirror
            .read(net.fdb(), &tunnels, &self.shared, &*self.maps)
            .await;
    }

    /// The veths as the segments of `input` want them.
    async fn veths(&mut self, net: &Netlink, input: Option<&NetInput>) {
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
        self.forget_flows(|_| true);
        let veths = std::mem::take(&mut self.veths);
        for (key, pair) in veths {
            self.remove(net, key, pair).await;
        }
        relay_net::remove_all(net).await;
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

/// A remembered MAC as saved: the peer whose tunnel it is behind (its
/// inner address: the bridge and the VXLAN port get new indexes when the
/// daemon starts again), the network VLAN, the MAC, when last (UNIX
/// seconds).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Saved {
    peer: Ipv4Addr,
    vlan: u16,
    mac: [u8; 6],
    at: u64,
}

/// A remembered MAC read back that waits for its peer's tunnel: the peer,
/// the network VLAN, the MAC, when last.
type Restored = (Ipv4Addr, u16, [u8; 6], Instant);

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// What to save (`now` and `wall` the same moment): `seen`, by the peers
/// of the VXLAN ports (`peer_of`), and those of `restored` that still wait.
fn saved_seen(
    seen: &BTreeMap<FdbKey, (u32, Instant)>,
    peer_of: &BTreeMap<u32, Ipv4Addr>,
    restored: &[Restored],
    now: Instant,
    wall: u64,
) -> Vec<Saved> {
    let at = |t: Instant| wall.saturating_sub(now.saturating_duration_since(t).as_secs());
    seen.iter()
        .filter_map(|(k, (vx, t))| {
            peer_of.get(vx).map(|peer| Saved {
                peer: *peer,
                vlan: k.vlan,
                mac: k.mac,
                at: at(*t),
            })
        })
        .chain(restored.iter().map(|(peer, vlan, mac, t)| Saved {
            peer: *peer,
            vlan: *vlan,
            mac: *mac,
            at: at(*t),
        }))
        .collect()
}

/// What `saved` gives back at `now` (the same moment as `wall`): those
/// younger than [`REMEMBER`], at most [`REMEMBER_MAX`].
fn restored_of(saved: Vec<Saved>, now: Instant, wall: u64) -> Vec<Restored> {
    saved
        .into_iter()
        .filter_map(|s| {
            let age = Duration::from_secs(wall.saturating_sub(s.at));
            (age < REMEMBER).then(|| (s.peer, s.vlan, s.mac, now.checked_sub(age).unwrap_or(now)))
        })
        .take(REMEMBER_MAX)
        .collect()
}

/// Those of `restored` whose peer has its tunnel now (`tunnels`: the peer →
/// the VXLAN port and the bridge) into `seen` (where it has none of its
/// own); those older than [`REMEMBER`] go.
fn restore(
    restored: &mut Vec<Restored>,
    tunnels: &BTreeMap<Ipv4Addr, (u32, u32)>,
    seen: &mut BTreeMap<FdbKey, (u32, Instant)>,
    now: Instant,
) {
    restored.retain(|(peer, vlan, mac, at)| {
        if now.saturating_duration_since(*at) >= REMEMBER {
            return false;
        }
        let Some((vx, bridge)) = tunnels.get(peer) else {
            return true;
        };
        let key = FdbKey {
            net: *bridge,
            vlan: *vlan,
            mac: *mac,
        };
        seen.entry(key).or_insert((*vx, *at));
        false
    });
}

/// The remembered MACs of the file at `path` (none where it is missing or
/// unreadable).
fn load_seen(path: &Path, now: Instant) -> Vec<Restored> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    match serde_json::from_str(&text) {
        Ok(saved) => {
            let restored = restored_of(saved, now, unix_now());
            if !restored.is_empty() {
                info!(
                    "Lane relay: {} MACs splits went to are remembered from the last run",
                    restored.len()
                );
            }
            restored
        }
        Err(e) => {
            warn!("Lane relay: {}: {e}", path.display());
            Vec::new()
        }
    }
}

/// The MACs B1 may split toward (key → the VXLAN port, at most `max`),
/// and how many the bridges have there now: those `entries` (the bridges'
/// FDBs) has behind the VXLAN ports of `ports` (port → bridge) first, then
/// those `seen` had there within [`REMEMBER`] that no other port of their
/// bridge has now (where the bridge of an entry is unknown, none of them),
/// the latest first. `seen` takes the MACs of `split_to`, behind the tunnel
/// they were split at (or that where the bridge has them now). The bridge
/// may have forgotten them since: the daemon flushes its FDB at a change of
/// the topology, and up to 30 s later.
fn behind(
    entries: &[FdbEntry],
    ports: &BTreeMap<u32, u32>,
    split_to: &BTreeMap<FdbKey, u32>,
    seen: &mut BTreeMap<FdbKey, (u32, Instant)>,
    now: Instant,
    max: usize,
) -> (BTreeMap<FdbKey, u32>, usize) {
    let bridges: BTreeSet<u32> = ports.values().copied().collect();
    let mut live = BTreeMap::new();
    // Elsewhere: (bridge, VLAN, MAC), or (bridge, MAC) for every VLAN.
    let mut elsewhere = BTreeSet::new();
    let mut elsewhere_any = BTreeSet::new();
    for e in entries {
        if let Some(bridge) = ports.get(&e.port) {
            let Some(vlan) = e.vlan else {
                continue;
            };
            if e.bridge.is_some_and(|b| b != *bridge) {
                continue;
            }
            let key = FdbKey {
                net: *bridge,
                vlan,
                mac: e.mac,
            };
            live.insert(key, e.port);
            continue;
        }
        let on: Vec<u32> = match e.bridge {
            Some(b) if bridges.contains(&b) => vec![b],
            Some(_) => continue,
            None => bridges.iter().copied().collect(),
        };
        for net in on {
            match e.vlan {
                Some(vlan) => {
                    elsewhere.insert(FdbKey {
                        net,
                        vlan,
                        mac: e.mac,
                    });
                }
                None => {
                    elsewhere_any.insert((net, e.mac));
                }
            }
        }
    }
    for (k, vx) in split_to {
        seen.insert(*k, (*vx, now));
    }
    for (k, vx) in &live {
        if let Some(of) = seen.get_mut(k) {
            *of = (*vx, now);
        }
    }
    seen.retain(|k, (vx, at)| {
        ports.get(vx) == Some(&k.net)
            && !elsewhere.contains(k)
            && !elsewhere_any.contains(&(k.net, k.mac))
            && now.saturating_duration_since(*at) < REMEMBER
    });
    let mut latest: Vec<(FdbKey, u32, Instant)> =
        seen.iter().map(|(k, (vx, at))| (*k, *vx, *at)).collect();
    latest.sort_by_key(|a| std::cmp::Reverse(a.2));
    for (k, _, _) in latest.iter().skip(REMEMBER_MAX) {
        seen.remove(k);
    }
    let n = live.len();
    let mut want: BTreeMap<FdbKey, u32> = live.into_iter().take(max).collect();
    for (k, vx, _) in latest.into_iter().take(REMEMBER_MAX) {
        if want.len() >= max {
            break;
        }
        want.entry(k).or_insert(vx);
    }
    (want, n)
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
            updated_secs: Some(0),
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
    fn a_destination_the_bridge_forgot_stays_behind_its_tunnel_until_another_port_has_it_or_a_day_passed()
     {
        // Bridge 10 with the VXLAN port 11 of a hooked tunnel and the trunk 3.
        let ports: BTreeMap<u32, u32> = [(11, 10)].into();
        let mut seen = BTreeMap::new();
        let none = BTreeMap::new();
        let to = |keys: &[FdbKey]| keys.iter().map(|k| (*k, 11)).collect::<BTreeMap<_, _>>();
        let t0 = Instant::now();
        let fdb = [
            entry(1, Some(14), 11, Some(10)),
            entry(2, Some(14), 11, Some(10)),
            entry(3, Some(14), 3, Some(10)),
            // Another bridge's tunnel, and an entry without a VLAN there.
            entry(4, Some(14), 21, Some(20)),
            entry(5, None, 11, Some(10)),
        ];
        let (want, live) = behind(&fdb, &ports, &to(&[key(1, 14)]), &mut seen, t0, 100);
        assert_eq!(want, [(key(1, 14), 11), (key(2, 14), 11)].into());
        assert_eq!(live, 2);
        // Both aged out of the bridge: only MAC 1, a split's destination,
        // stays behind the tunnel.
        let t1 = t0 + Duration::from_secs(600);
        let (want, _) = behind(&fdb[2..], &ports, &none, &mut seen, t1, 100);
        assert_eq!(want, [(key(1, 14), 11)].into());
        // It shows up on a local port with its VLAN (a vid-0 entry of
        // the bridge does the same): no longer behind the tunnel.
        let moved = [entry(1, Some(14), 3, Some(10))];
        assert!(
            behind(&moved, &ports, &none, &mut seen, t1, 100)
                .0
                .is_empty()
        );
        assert!(seen.is_empty());
        behind(&fdb[..1], &ports, &to(&[key(1, 14)]), &mut seen, t1, 100);
        let local = [entry(1, None, 3, Some(10))];
        assert!(
            behind(&local, &ports, &none, &mut seen, t1, 100)
                .0
                .is_empty()
        );
        // Learned again, then forgotten for a day; another split through
        // the remembered MAC keeps it.
        behind(&fdb[..1], &ports, &to(&[key(1, 14)]), &mut seen, t1, 100);
        let late = t1 + REMEMBER;
        let (want, _) = behind(
            &[],
            &ports,
            &to(&[key(1, 14)]),
            &mut seen,
            late - Duration::from_secs(1),
            100,
        );
        assert!(want.contains_key(&key(1, 14)));
        assert!(
            behind(&[], &ports, &none, &mut seen, late, 100)
                .0
                .contains_key(&key(1, 14))
        );
        let gone = late + REMEMBER;
        assert!(
            behind(&[], &ports, &none, &mut seen, gone, 100)
                .0
                .is_empty()
        );
        // A MAC in another VLAN elsewhere does not count; one whose tunnel
        // lost B1, or moved to another bridge, goes.
        behind(&fdb[..1], &ports, &to(&[key(1, 14)]), &mut seen, t1, 100);
        let other_vlan = [entry(1, Some(15), 3, Some(10))];
        assert!(
            behind(&other_vlan, &ports, &none, &mut seen, t1, 100)
                .0
                .contains_key(&key(1, 14))
        );
        assert!(
            behind(&[], &BTreeMap::from([(11, 30)]), &none, &mut seen, t1, 100)
                .0
                .is_empty()
        );
        // Live entries first, then the latest remembered, up to `max`.
        behind(
            &fdb[..2],
            &ports,
            &to(&[key(1, 14), key(2, 14)]),
            &mut seen,
            t1,
            100,
        );
        behind(
            &fdb[1..2],
            &ports,
            &none,
            &mut seen,
            t1 + Duration::from_secs(5),
            100,
        );
        let fdb9 = [entry(9, Some(14), 11, Some(10))];
        let (want, live) = behind(
            &fdb9,
            &ports,
            &none,
            &mut seen,
            t1 + Duration::from_secs(9),
            2,
        );
        assert_eq!(live, 1);
        assert_eq!(want, [(key(9, 14), 11), (key(2, 14), 11)].into());
    }

    /// The map of the mirror without a kernel; it takes nothing new while
    /// it is `full`.
    #[derive(Default)]
    struct Map {
        macs: Mutex<BTreeMap<FdbKey, u32>>,
        full: std::sync::atomic::AtomicBool,
    }

    impl FdbMap for Map {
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
        shared: Shared,
        map: Map,
    }

    impl Bench {
        fn new() -> Self {
            Self {
                mirror: Mirror::new(Path::new("/nonexistent/wl/relay-destinations.json")),
                shared: Shared::default(),
                map: Map::default(),
            }
        }

        /// A reading that finds `fdb`, whether at a tick or for a learned
        /// MAC: the MACs in the map after it.
        async fn read(&mut self, fdb: SysResult<&[FdbEntry]>) -> BTreeMap<FdbKey, u32> {
            let tunnels = [(Ipv4Addr::new(242, 0, 0, 1), (11, 10))].into();
            let fdb = fdb.map(<[FdbEntry]>::to_vec);
            self.mirror
                .read(async { fdb }, &tunnels, &self.shared, &self.map)
                .await;
            self.map.macs.lock().unwrap().clone()
        }
    }

    #[tokio::test]
    async fn a_mac_learned_again_after_a_flush_is_mirrored_by_the_next_reading_and_not_remembered()
    {
        let mut bench = Bench::new();
        let fdb = [entry(1, Some(14), 11, Some(10))];
        let there: BTreeMap<_, _> = [(key(1, 14), 11)].into();
        assert_eq!(bench.read(Ok(&fdb)).await, there);
        // The bridge was flushed: the tick finds nothing.
        assert!(bench.read(Ok(&[])).await.is_empty());
        // Learned again: there with the reading that asks for, but no split
        // went there, so the next flush takes it out again.
        assert_eq!(bench.read(Ok(&fdb)).await, there);
        assert!(bench.mirror.seen.is_empty());
        assert!(bench.read(Ok(&[])).await.is_empty());
        // After a split it stays.
        assert_eq!(bench.read(Ok(&fdb)).await, there);
        bench.shared.split_to(key(1, 14), 11);
        assert_eq!(bench.read(Ok(&[])).await, there);
    }

    #[tokio::test]
    async fn a_reading_for_a_learned_mac_takes_what_the_bridge_has_then() {
        let mut bench = Bench::new();
        // By the time it reads, the MAC is at the trunk 3: not mirrored.
        let local = [entry(1, Some(14), 3, Some(10))];
        assert!(bench.read(Ok(&local)).await.is_empty());
        // One that was mirrored goes, a split's destination too.
        let fdb = [
            entry(1, Some(14), 11, Some(10)),
            entry(2, Some(14), 11, Some(10)),
        ];
        bench.shared.split_to(key(2, 14), 11);
        assert_eq!(bench.read(Ok(&fdb)).await.len(), 2);
        let moved = [
            entry(1, Some(14), 3, Some(10)),
            entry(2, Some(14), 3, Some(10)),
        ];
        assert!(bench.read(Ok(&moved)).await.is_empty());
        assert!(bench.read(Ok(&[])).await.is_empty());
    }

    #[tokio::test]
    async fn a_reading_that_fails_changes_nothing_and_the_next_one_makes_up_for_it() {
        let mut bench = Bench::new();
        let one = [entry(1, Some(14), 11, Some(10))];
        let two = [one[0].clone(), entry(2, Some(14), 11, Some(10))];
        let there = bench.read(Ok(&one)).await;
        let failed = wanderlan_core::sys::SysError::new("list bridge FDB", "interrupted");
        assert_eq!(bench.read(Err(failed)).await, there);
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
            let mut mirror = Mirror::new(Path::new("/nonexistent/wl/relay-destinations.json"));
            let (shared, tunnels) = (Shared::default(), [(peer, (11, 10))].into());
            for n in 1..=50 {
                let fdb = (1..=n)
                    .map(|m| entry(m, Some(14), 11, Some(10)))
                    .collect::<Vec<_>>();
                mirror
                    .read(async { Ok(fdb) }, &tunnels, &shared, &maps)
                    .await;
                assert_eq!(maps.fdb().unwrap().len(), usize::from(n));
            }
            mirror
                .read(async { Ok(vec![]) }, &tunnels, &shared, &maps)
                .await;
            assert!(maps.fdb().unwrap().is_empty());
            assert_eq!(maps.ready_peers().unwrap(), [(peer, until)]);
        }
    }

    #[tokio::test]
    async fn a_split_during_the_fdb_dump_counts_even_if_the_bridge_was_flushed() {
        let shared = Shared::default();
        let ports = [(11, 10)].into();
        let mut seen = BTreeMap::new();
        let start = Instant::now();
        let fdb = [
            entry(1, Some(14), 11, Some(10)),
            entry(2, Some(14), 11, Some(10)),
        ];
        let (live, _) = behind(&fdb, &ports, &BTreeMap::new(), &mut seen, start, 100);
        assert_eq!(live.len(), 2);

        // A split to MAC 1 is accepted while the mirror waits for the
        // dump. MAC 2 was learned too, but no split went there.
        let (entries, split_to) = shared
            .fdb_with_splits(async {
                shared.split_to(key(1, 14), 11);
                Ok(vec![])
            })
            .await
            .unwrap();
        let expected = [(key(1, 14), 11)].into();
        assert_eq!(
            behind(&entries, &ports, &split_to, &mut seen, start, 100).0,
            expected
        );
        // The follow-up flushes bring no further splits or live entries.
        for seconds in [10, 30] {
            let now = start + Duration::from_secs(seconds);
            assert_eq!(
                behind(&[], &ports, &BTreeMap::new(), &mut seen, now, 100).0,
                expected
            );
        }
    }

    #[tokio::test]
    async fn a_failed_fdb_dump_does_not_forget_a_split_before_a_flush() {
        let shared = Shared::default();
        shared.split_to(key(1, 14), 11);
        let failed = wanderlan_core::sys::SysError::new("list bridge FDB", "interrupted");
        assert!(shared.fdb_with_splits(async { Err(failed) }).await.is_err());
        let (entries, split_to) = shared.fdb_with_splits(async { Ok(vec![]) }).await.unwrap();
        let ports = [(11, 10)].into();
        let mut seen = BTreeMap::new();
        let (want, _) = behind(&entries, &ports, &split_to, &mut seen, Instant::now(), 100);
        assert_eq!(want, [(key(1, 14), 11)].into());
        assert!(shared.take_split_to().is_empty());
    }

    #[test]
    fn a_destination_the_bridge_forgot_right_after_the_split_stays_behind_its_tunnel() {
        // (The daemon flushed the FDB between the split and the next look.)
        let ports: BTreeMap<u32, u32> = [(11, 10), (12, 10)].into();
        let t = Instant::now();
        let split = [(key(1, 14), 11)].into();
        let none = BTreeMap::new();
        let mut seen = BTreeMap::new();
        let want = |fdb: &[FdbEntry], ports, split, seen: &mut BTreeMap<_, _>| {
            behind(fdb, ports, split, seen, t, 100).0
        };
        let there: BTreeMap<_, _> = [(key(1, 14), 11)].into();
        assert_eq!(want(&[], &ports, &split, &mut seen), there);
        assert_eq!(want(&[], &ports, &none, &mut seen), there);
        // Not where another port has it by now, or its tunnel lost B1.
        let local = [entry(1, Some(14), 3, Some(10))];
        assert!(want(&local, &ports, &split, &mut BTreeMap::new()).is_empty());
        let gone = [(12, 10)].into();
        assert!(want(&[], &gone, &split, &mut BTreeMap::new()).is_empty());
        // Behind the tunnel where the bridge has it by now.
        let other = [entry(1, Some(14), 12, Some(10))];
        let there = [(key(1, 14), 12)].into();
        assert_eq!(want(&other, &ports, &split, &mut seen), there);
        assert_eq!(want(&[], &ports, &none, &mut seen), there);
    }

    #[test]
    fn the_remembered_macs_come_back_after_a_restart_by_their_peer_with_their_age() {
        let t = Instant::now() + Duration::from_secs(3 * 24 * 3600);
        let wall = 1_800_000_000;
        let peer = Ipv4Addr::new(242, 0, 0, 1);
        let other = Ipv4Addr::new(243, 0, 0, 2);
        // Behind vx 11 of bridge 10 (the peer's), and one of a vx no peer
        // has now (not saved); one read back earlier still waits (`other`).
        let seen: BTreeMap<FdbKey, (u32, Instant)> = [
            (key(1, 14), (11, t - Duration::from_secs(100))),
            (key(2, 14), (11, t - REMEMBER - Duration::from_secs(1))),
            (key(3, 14), (12, t - Duration::from_secs(100))),
        ]
        .into();
        let waiting = [(other, 15, [2, 0, 0, 0, 0, 4], t - Duration::from_secs(50))];
        let peer_of = BTreeMap::from([(11, peer)]);
        let text = serde_json::to_string(&saved_seen(&seen, &peer_of, &waiting, t, wall)).unwrap();
        let saved: Vec<Saved> = serde_json::from_str(&text).unwrap();
        assert_eq!(saved.len(), 3);
        // Read back an hour later: the young ones, an hour older.
        let later = t + Duration::from_secs(5);
        let mut restored = restored_of(saved, later, wall + 3600);
        assert_eq!(restored.len(), 2);
        // The daemon made the bridge and the vx anew (20, 21): only the
        // peer with its tunnel comes into the mirror's memory; the other
        // waits.
        let mut back = BTreeMap::new();
        restore(
            &mut restored,
            &BTreeMap::from([(peer, (21, 20))]),
            &mut back,
            later,
        );
        let k = FdbKey {
            net: 20,
            vlan: 14,
            mac: [2, 0, 0, 0, 0, 1],
        };
        let (vx, at) = back[&k];
        assert_eq!((back.len(), vx), (1, 21));
        assert_eq!(
            later.saturating_duration_since(at),
            Duration::from_secs(3700)
        );
        assert_eq!(restored.len(), 1);
        restore(&mut restored, &BTreeMap::new(), &mut back, later + REMEMBER);
        assert!(restored.is_empty());
    }
}
