//! The splits of the relay (its third stage): a device's TCP connection
//! through a tunnel with lanes, taken in the relay's namespace on its box
//! (A), rides one leg to the other box (B), which connects on to the
//! server as the device. The payload goes through [`super::splice`] only.
//!
//! - **A** ([`Splitter::begin_a`]): the listener of a network VLAN accepts
//!   the device's connection (B1 wrote its entries at the SYN and handed
//!   it over; the device has its SYN-ACK of this box). Its local address
//!   is the server's; the entries name the peer, the VLAN and both MACs.
//!   A warm leg to the peer, or a new one; the split header on it; the
//!   splicing from the device to the leg starts at once, the other way
//!   after the reply (exactly its 8 bytes). A reply but OK, or none: the
//!   device's connection is reset (what it sent meanwhile is dropped).
//! - **B** ([`Splitter::begin_b`], from a leg the peer opened that brought
//!   a split header): the peer's tunnel carries the VLAN, B1 and B2 are in
//!   its programs in the kernel ([`relay::attached`]), the VLAN has a veth;
//!   the entries of the flow (the server's frames into the relay, the
//!   relay's to the server through the peer's tunnel as if they came from
//!   the device); a socket in the relay's namespace bound to the device's
//!   address and port connects to the server (3 s); the outcome is the
//!   reply; on OK the splicing both ways. B does not ask whether the next
//!   hop is local (v0): what the header names is connected, a server behind
//!   another tunnel takes that tunnel unsplit. The server's answer counts
//!   only where it goes to the MAC the device's SYN came from
//!   ([`DivValue::check`]): else the split is refused
//!   ([`Status::OtherMac`]), and A leaves the connections of that MAC alone
//!   for [`PAST_FOR`] ([`Splitter::go_past`]). So a device gets nothing here
//!   under the address of another one that it would not get without the
//!   relay. (A router with a shared address, or a host that sends from
//!   another port than it receives at, loses one connection that way, and
//!   the relay's speed.)
//! - The end: the entries of a flow stay [`LINGER`] after its end (late
//!   segments), [`FAIL_LINGER`] after a split that failed before its
//!   splicing (the reset of its socket goes out through them) or that was
//!   reset on B ([`linger`]), then go
//!   where no other split holds them and nobody wrote them anew; the end
//!   goes to the log at debug, one line per split.
//! - A peer that refuses [`TRIP_AFTER`] splits in a row (busy, policy, no
//!   reply: not the server's answers) takes no new splits for [`TRIP_FOR`],
//!   or until it answers hellos again after it did not (it started anew;
//!   where it refused one itself, once it was seen to have started again;
//!   [`Splitter::tripped`]): the devices' connections pass unsplit.
//! - A peer the relay no longer relays with: its splits are reset first
//!   ([`Splitter::prune`]), before its routes go.
//! - The status ([`Splitter::count`]): per peer the splits that run, those
//!   since the start and those that failed, and the bytes each way.
//! - The send caps of the legs ([`super::cap`], [`Splitter::steer`]): per
//!   peer at every tick, a new split's at its start.
//! - Descriptors: a box near its limit (6 per split, 1 per leg that waits)
//!   or out of them (an accept that failed for it within [`FD_HOLD`]) is
//!   ready for no peer ([`Splitter::short_of_fds`]): new connections pass
//!   unsplit; the log says so once a minute at most.
//! - Each peer has a share of the descriptors ([`limits`]): so many splits
//!   (of devices here and there), [`SHARE_MIN`] at least. Each box tells its
//!   share in the OK to a hello ([`relay::Takes::share`]), and at the lower
//!   of the two a peer is not ready ([`Splitter::full`]), from the split on
//!   that reaches it: new connections to it pass unsplit. What the kernel
//!   accepted by then still becomes a split, and the warm legs stay: the
//!   peer may have [`BEYOND_MIN`] splits and legs here beyond the share at
//!   least ([`Splitter::leg_cap`]). A leg it opens beyond those is reset at
//!   once ([`leg`]).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV6};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use tokio::io::AsyncWriteExt as _;
use tokio::io::unix::AsyncFd;
use tokio::net::{TcpSocket, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout};
use tracing::{debug, info, warn};
use wanderlan_core::breakout::mac_text;
use wanderlan_core::relay::{
    self, Header, Reply, SplitSocket, Status, Syn, network_id, split_id, split_opts,
};
use wanderlan_core::sys::relay_hook::{
    AnyFlow, DivKey, DivKey6, DivValue, FdbKey, Flow, Flow6, FlowKeys, InjKey, InjKey6, InjValue,
    RelayMaps, now_ns,
};
use wanderlan_core::sys::relay_net::{self, RelayNs};

use super::cap::{self, Caps};
use super::intercept::{Intercept, Shared};
use super::leg::{self, Legs};
use super::memory;
use super::resume::{self, Answer, Lanes, Outages, Paths, Tried};
use super::splice::{Counts, End, Engine, How, Job};
use super::trips::Trips;
use super::{NetInput, Settings, TunnelPorts, sock};
use crate::probe::RoundTrips;

/// How long B tries to reach the server. The device's connection is
/// already accepted (A answered its SYN at once), so the device does not
/// resend its SYN: B's resends must do. Linux resends a SYN after 1, 3 and
/// 7 s; with 3 s, one lost SYN (or a server that answers late) reset a
/// connection the device thought open. 10 s covers three resends, as a
/// device's own connect would wait at least as long.
pub const CONNECT_WAIT: Duration = Duration::from_secs(10);
// (A waits for B's reply longer than B tries to reach the server.)
const _: () = assert!(CONNECT_WAIT.as_secs() < super::splice::REPLY_WAIT.as_secs());
/// How long the entries of a flow stay after the end of its split.
pub const LINGER: Duration = Duration::from_secs(60);
/// How long they stay after a split that failed before its splicing, or
/// that was reset at the server's side ([`linger`]).
pub const FAIL_LINGER: Duration = Duration::from_secs(5);
/// The refusals in a row after which a peer takes no new splits, and for
/// how long.
pub const TRIP_AFTER: u32 = 3;
pub const TRIP_FOR: Duration = Duration::from_secs(30);
/// How long the connections of a device a server answered at another MAC go
/// past the relay ([`Splitter::go_past`]).
const PAST_FOR: Duration = Duration::from_secs(24 * 3600);
/// The first and the longest wait between two looks at whether the server
/// answered to another MAC ([`Splitter::other_mac`]).
const LOOK: (Duration, Duration) = (Duration::from_millis(2), Duration::from_millis(200));
/// How often the shares of the legs that began together are looked at again
/// until the next tick ([`cap::Caps::share_again`]): less than the round trip
/// in which one that begins to send late gets no further than its first
/// packets.
const SHARE_LOOK: Duration = Duration::from_millis(20);
/// How long a prune waits for the workers to reset the splits.
const PRUNE_WAIT: Duration = Duration::from_secs(2);
/// How long a leg that answered a header with a refusal stays open (the
/// other box closes it first).
const REFUSED_HOLD: Duration = Duration::from_secs(5);
/// The splice workers at most (one per core below that).
const WORKERS_MAX: usize = 8;
/// The descriptors of a split (its two sockets, two pipes).
const FDS_PER_SPLIT: u64 = 6;
/// The descriptors kept free for the rest of the daemon: a box with fewer
/// left takes no new splits.
const FDS_SPARE: u64 = 256;
/// The splits each peer may have with this box at least, however many peers
/// share its descriptors ([`limits`]).
pub const SHARE_MIN: usize = 64;
/// The splits and legs a peer may have here beyond its share at least, a
/// quarter of it where that is more: the warm legs of both boxes
/// ([`relay::POOL_MAX`] each), and the connections the kernel accepted
/// before the interception knew that the share is reached.
pub const BEYOND_MIN: usize = 64;
const _: () = assert!(BEYOND_MIN >= 4 * relay::POOL_MAX);
/// How long a box whose accept ran out of descriptors takes no new splits.
const FD_HOLD: Duration = Duration::from_secs(10);
/// How often the log says that an accept fails (at most).
const ACCEPT_TELL: Duration = Duration::from_secs(60);
/// How long an accept that failed (no descriptors, no memory) waits before
/// it tries the same queue again.
const ACCEPT_RETRY: Duration = Duration::from_millis(100);

/// Which side of a split this box is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Side {
    /// A: the device's.
    Device,
    /// B: the server's.
    Server,
}

/// A split while it runs: what its end needs.
#[derive(Debug, Clone)]
struct Ctx {
    side: Side,
    /// The id the log shows (A's).
    shown: u64,
    peer: Ipv4Addr,
    vlan: u16,
    device: SocketAddr,
    server: SocketAddr,
    /// The MAC the device's SYN came from (a router's, where it is behind
    /// one).
    mac: [u8; 6],
    /// The flow into the relay (held), its entries, and their times.
    keys: FlowKeys,
    div_t: u64,
    inj_t: u64,
    began: Instant,
    /// What it moved so far (its worker counts).
    counts: Arc<Counts>,
}

/// The splits with each peer, from their start to their end.
type Loads = Arc<Mutex<BTreeMap<Ipv4Addr, usize>>>;

/// One of them: it counts until this drops.
#[derive(Debug)]
struct Load {
    loads: Loads,
    peer: Ipv4Addr,
}

impl Load {
    fn new(loads: &Loads, peer: Ipv4Addr) -> Self {
        *lock(loads).entry(peer).or_default() += 1;
        Self {
            loads: loads.clone(),
            peer,
        }
    }
}

impl Drop for Load {
    fn drop(&mut self) {
        let mut loads = lock(&self.loads);
        if let Some(n) = loads.get_mut(&self.peer) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                loads.remove(&self.peer);
            }
        }
    }
}

/// A split the workers have.
#[derive(Debug)]
struct Running {
    ctx: Ctx,
    /// (Counts it for its peer as long as it is here.)
    _load: Load,
}

/// How many splits a peer may have ([`limits`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Limits {
    /// The splits at which new connections pass unsplit.
    share: usize,
    /// The splits and legs beyond which its legs are reset.
    legs: usize,
}

impl Ctx {
    fn flow(&self) -> AnyFlow {
        self.keys.flow()
    }

    /// The split as the log names it.
    fn name(&self) -> String {
        let (word, peer) = match self.side {
            Side::Device => ("over", self.peer),
            Side::Server => ("for", self.peer),
        };
        format!(
            "split {:x} {} → {} (VLAN {}) {word} {peer}",
            self.shown, self.device, self.server, self.vlan
        )
    }
}

/// The buffers of a new split ([`Splitter::buffers`]).
struct Buffers {
    share: memory::Share,
    /// The leg's receive buffer now, and what it takes once its first data
    /// came (told to the peer; [`super::splice`]).
    receive: u32,
    limit: u32,
    lan: u32,
    send: u32,
}

/// What the splits of one peer did since the start (the status).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Count {
    /// The splits that run now.
    pub active: u64,
    /// Those begun since the start, and those of them that failed.
    pub begun: u64,
    pub failed: u64,
    /// Those begun of IPv6 (of `begun`).
    pub v6: u64,
    /// The bytes from this box's LAN into the legs, and back.
    pub out: u64,
    pub back: u64,
}

/// What the splits of each peer did since the start, beyond those that
/// run.
#[derive(Debug, Default)]
struct Counted {
    peers: BTreeMap<Ipv4Addr, Count>,
}

/// What the splits know of the network the relay serves.
#[derive(Debug, Default)]
struct View {
    own: Option<Ipv4Addr>,
    /// The splits each peer may have, where the box sets it
    /// (`relay_share`).
    share: Option<u32>,
    tunnels: BTreeMap<Ipv4Addr, Option<TunnelPorts>>,
    /// The server's answers are not looked at ([`NetInput::mac_check`]).
    unchecked: bool,
    /// The congestion control of the legs is left alone
    /// ([`NetInput::fresh_start`]).
    left: bool,
}

/// A listener of the interception: its network VLAN (bridge, VLAN) and
/// whether it is that of IPv6.
type ListenerKey = ((u32, u16), bool);

/// The accept of a listener: its task ends when this goes.
#[derive(Debug)]
struct Accept {
    listener: Arc<OwnedFd>,
    task: JoinHandle<()>,
}

impl Drop for Accept {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The splits of a run.
#[derive(Debug)]
pub struct Splitter {
    ns: &'static RelayNs,
    maps: Arc<RelayMaps>,
    shared: Arc<Shared>,
    legs: Arc<Legs>,
    settings: Settings,
    engine: Engine,
    view: Mutex<View>,
    splits: Mutex<HashMap<u64, Running>>,
    /// How many splits begin or run with each peer.
    loads: Loads,
    /// Per peer: the splits begun and failed, the bytes of those ended.
    /// Locked before [`Self::splits`] where both are (an ended split
    /// moves its bytes from the one to the other at once).
    counted: Mutex<Counted>,
    /// Per network VLAN (bridge, VLAN) and family (of IPv6 or not).
    accepts: Mutex<BTreeMap<ListenerKey, Accept>>,
    /// What each peer refused lately.
    refusals: Mutex<BTreeMap<Ipv4Addr, Refusals>>,
    generation: u32,
    count: AtomicU32,
    /// The send caps of the legs.
    caps: Mutex<Caps>,
    /// The round trip floor of each peer's lanes (µs) at the last tick, for
    /// what new legs need ([`super::splice::Counts::floor_us`]).
    floors: Mutex<BTreeMap<Ipv4Addr, u32>>,
    /// The round trip of the path to each peer lately, for what the legs
    /// need too.
    trips: Mutex<Trips>,
    /// What measures the round trip to each peer ([`Self::sample`]).
    round_trips: Mutex<BTreeMap<Ipv4Addr, RoundTrips>>,
    /// What those probes tell of the paths, and what makes the subflows go
    /// on once one is back ([`resume`]; `None`: off, or the kernel refuses).
    paths: Mutex<Paths>,
    /// The lanes that are gone while the path is not; what the kernel had
    /// taken before the last try there ([`Self::lanes`]).
    lanes: Mutex<(Lanes, Option<u64>)>,
    resume: Option<wanderlan_core::sys::resume::Resume>,
    /// Per peer: the outages after which its subflows went on at once; and
    /// whether the log said that the box drops the messages for that.
    outages: Mutex<BTreeMap<Ipv4Addr, Outages>>,
    dropped_told: AtomicBool,
    /// The descriptors the process may open.
    nofile: u64,
    /// When an accept failed for lack of descriptors last; when the log
    /// said an accept's failure last, and those since.
    fds_out: Mutex<Option<Instant>>,
    accept_told: Mutex<(Option<Instant>, u64)>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What makes waiting subflows try again; `None` where the kernel refuses
/// it (they then wait for their timers, as before).
fn resume_kernel() -> Option<wanderlan_core::sys::resume::Resume> {
    wanderlan_core::sys::resume::Resume::new()
        .inspect_err(|e| {
            info!("Lane relay: after an outage its subflows wait for their timers: {e}");
        })
        .ok()
}

impl Splitter {
    /// The splits over the interception `intercept` and the legs `legs`,
    /// or why there are none.
    pub fn start(
        intercept: &Intercept,
        legs: Arc<Legs>,
        settings: Settings,
        kept: PathBuf,
    ) -> Result<Arc<Self>, String> {
        let (ns, maps) = intercept.kernel();
        let nofile = raise_nofile();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<End>();
        let workers = std::thread::available_parallelism()
            .map_or(1, std::num::NonZero::get)
            .min(WORKERS_MAX);
        let engine = Engine::start(
            workers,
            settings.pipe,
            Arc::new(move |end| {
                let _ = tx.send(end);
            }),
        )
        .map_err(|e| format!("its splice workers: {e}"))?;
        let generation = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| (d.as_secs() & 0xffff_ffff) as u32);
        let s = Arc::new(Self {
            ns,
            maps,
            shared: intercept.shared(),
            legs,
            settings,
            engine,
            view: Mutex::default(),
            splits: Mutex::default(),
            loads: Loads::default(),
            counted: Mutex::default(),
            accepts: Mutex::default(),
            refusals: Mutex::default(),
            generation,
            count: AtomicU32::new(0),
            caps: Mutex::new({
                let mut caps = Caps::new(settings.queue_ms, relay::leg_buffers().0);
                caps.keep_in(kept);
                caps
            }),
            floors: Mutex::default(),
            trips: Mutex::default(),
            round_trips: Mutex::default(),
            paths: Mutex::default(),
            lanes: Mutex::default(),
            resume: settings.resume.then(resume_kernel).flatten(),
            outages: Mutex::default(),
            dropped_told: AtomicBool::new(false),
            nofile,
            fds_out: Mutex::default(),
            accept_told: Mutex::default(),
        });
        let weak = Arc::downgrade(&s);
        tokio::spawn(async move {
            while let Some(end) = rx.recv().await {
                let Some(s) = weak.upgrade() else {
                    return;
                };
                s.ended(end);
            }
        });
        s.legs.set_splitter(Arc::downgrade(&s));
        info!(
            "Lane relay: splits a device's connection into one leg ({workers} splice workers, pipes of {} bytes)",
            settings.pipe
        );
        Ok(s)
    }

    /// One tick of the relay: what the network is, the peers served, a
    /// task that accepts for every listener of the interception.
    pub fn tick(self: &Arc<Self>, input: Option<&NetInput>) {
        {
            let mut v = lock(&self.view);
            v.own = input.map(|i| i.own);
            v.share = input.and_then(|i| i.share);
            v.unchecked = input.is_some_and(|i| !i.mac_check);
            v.left = input.is_some_and(|i| !i.fresh_start);
            v.tunnels = input
                .map(|i| {
                    i.peers
                        .iter()
                        .map(|p| (p.inner, p.tunnel.clone()))
                        .collect()
                })
                .unwrap_or_default();
            self.shared
                .set_serving(v.tunnels.keys().copied().collect::<BTreeSet<_>>());
        }
        // The queues the tunnels set for their legs (the others the box's),
        // and the daemon's probes of the peers.
        {
            let peers = input.map(|i| i.peers.as_slice()).unwrap_or_default();
            let mut caps = lock(&self.caps);
            caps.set_queues(
                peers
                    .iter()
                    .filter_map(|p| Some((p.inner, p.queue_ms?)))
                    .collect(),
            );
            let lanes = peers.iter().map(|p| (p.inner, (p.active, p.test)));
            caps.set_lanes(&lanes.collect());
            caps.set_limits(
                peers
                    .iter()
                    .filter_map(|p| Some((p.inner, p.limit?.0)))
                    .collect(),
            );
            caps.let_out(
                peers
                    .iter()
                    .filter_map(|p| Some((p.inner, p.limit?.1)))
                    .collect(),
            );
            caps.probed(
                &peers
                    .iter()
                    .filter_map(|p| Some((p.inner, p.probed?)))
                    .collect(),
            );
            {
                let mut trips = lock(&self.trips);
                trips.keep(&peers.iter().map(|p| p.inner).collect());
                for p in peers {
                    if let Some((at, rtt)) = p.probed {
                        trips.answered(p.inner, at, rtt);
                    }
                }
            }
            *lock(&self.round_trips) = peers
                .iter()
                .filter_map(|p| Some((p.inner, p.round_trips.clone()?)))
                .collect();
        }
        // (Those of IPv4, and of IPv6 where this box splits it.)
        let listeners: BTreeMap<ListenerKey, Arc<OwnedFd>> = self
            .shared
            .listeners()
            .into_iter()
            .flat_map(|(key, v)| {
                std::iter::once(((key, false), v.listener))
                    .chain(v.listener6.map(|l| ((key, true), l)))
            })
            .collect();
        let mut accepts = lock(&self.accepts);
        accepts.retain(|key, a| {
            listeners
                .get(key)
                .is_some_and(|l| Arc::ptr_eq(l, &a.listener))
        });
        for ((key, v6), listener) in listeners {
            if accepts.contains_key(&(key, v6)) {
                continue;
            }
            match watch(listener.clone()) {
                Ok(fd) => {
                    let task = tokio::spawn(Self::accept(Arc::downgrade(self), fd, key));
                    accepts.insert((key, v6), Accept { listener, task });
                }
                Err(e) => warn!(
                    "Lane relay: the listener{} of VLAN {} of bridge #{} is not watched: {e}",
                    if v6 { " of IPv6" } else { "" },
                    key.1,
                    key.0
                ),
            }
        }
    }

    /// Before anything of the peers goes (their routes, their legs): the
    /// splits of every peer `input` no longer has (all of them without
    /// it, or where the inner address changed) reset, waited for (at most
    /// [`PRUNE_WAIT`]).
    pub async fn prune(&self, input: Option<&NetInput>) {
        let own = lock(&self.view).own;
        let keep: BTreeSet<Ipv4Addr> = match input {
            Some(i) if own.is_none_or(|o| o == i.own) => i.peers.iter().map(|p| p.inner).collect(),
            _ => BTreeSet::new(),
        };
        let gone: BTreeSet<u64> = lock(&self.splits)
            .iter()
            .filter(|(_, r)| !keep.contains(&r.ctx.peer))
            .map(|(id, _)| *id)
            .collect();
        if gone.is_empty() {
            return;
        }
        info!(
            "Lane relay: {} splits reset (their peers are no longer relayed with)",
            gone.len()
        );
        let waits = self.engine.reset(&gone);
        let _ = timeout(PRUNE_WAIT, async {
            for w in waits {
                let _ = w.await;
            }
        })
        .await;
    }

    /// The send caps of the legs after a tick: the round trip floors of the
    /// subflows now (per peer and lane, µs; [`super::subflows::floors`]),
    /// the smoothed round trips of those that send
    /// ([`super::subflows::sending`]), what they carried per peer since the
    /// last tick ([`super::subflows::Carried`]; none where not read), the
    /// peers with a subflow that waits with a doubled timer
    /// ([`resume::waiting`]).
    pub fn steer(
        &self,
        floors: &BTreeMap<(Ipv4Addr, u8), u32>,
        rtts: &super::subflows::Rtts,
        carried: Option<BTreeMap<Ipv4Addr, [u64; 2]>>,
        waiting: BTreeSet<Ipv4Addr>,
    ) {
        let legs = self.running();
        let left = lock(&self.view).left;
        // (The floor of each peer's lanes, for what its legs need.)
        let mut floor: BTreeMap<Ipv4Addr, u32> = BTreeMap::new();
        for ((peer, _), us) in floors {
            let f = floor.entry(*peer).or_insert(*us);
            *f = (*f).min(*us);
        }
        {
            let mut trips = lock(&self.trips);
            trips.tick(legs.iter().map(|(id, peer, c)| {
                let moved = |n: &AtomicU64| n.load(Ordering::Relaxed);
                (*id, *peer, moved(&c.out) + moved(&c.back))
            }));
            for (_, peer, c) in &legs {
                c.path(floor.get(peer).copied(), trips.mean(*peer));
                c.left.store(left, Ordering::Relaxed);
            }
        }
        *lock(&self.floors) = floor;
        if self.resume.is_some() {
            lock(&self.paths).tick(
                legs.iter()
                    .map(|(id, peer, c)| (*id, *peer, c.backlog_ns.load(Ordering::Relaxed))),
                waiting,
            );
        }
        let mut caps = lock(&self.caps);
        caps.carried(carried);
        caps.tick(std::time::Instant::now(), floors, rtts, &legs);
    }

    /// The splits that run, for the caps.
    fn running(&self) -> Vec<cap::Leg> {
        lock(&self.splits)
            .iter()
            .map(|(id, r)| (*id, r.ctx.peer, r.ctx.counts.clone()))
            .collect()
    }

    /// Whether the caps want the round trip to a peer between the ticks, a
    /// path is watched, or the legs to a peer move much ([`Self::sample`]).
    pub fn samples(&self) -> bool {
        lock(&self.caps).wanted().next().is_some()
            || lock(&self.paths).watched().next().is_some()
            || lock(&self.trips).busy()
            || self.legs.any_lost()
    }

    /// Measures the round trip to every peer where the caps want it (they
    /// hear of each answer once it is there), whose path is watched (where
    /// it is back after an outage its subflows go on, [`resume`]), whose
    /// legs move much (once a second, for what they need: [`super::trips`]),
    /// or whose legs all ended at once ([`Legs::lost`]).
    pub fn sample(self: &Arc<Self>) {
        let wanted: BTreeSet<Ipv4Addr> = lock(&self.caps).wanted().collect();
        let sent = std::time::Instant::now();
        let round_trips = lock(&self.round_trips);
        let mut peers = wanted.clone();
        if self.resume.is_some() {
            let mut paths = lock(&self.paths);
            peers.extend(paths.watched());
            peers.retain(|p| round_trips.contains_key(p));
            paths.asked(sent, &peers);
        }
        {
            let lost = self.legs.lost();
            let mut trips = lock(&self.trips);
            peers.extend(trips.wanted(sent).collect::<Vec<_>>());
            peers.extend(lost);
            for peer in &peers {
                trips.asked(*peer, sent);
            }
        }
        for peer in peers {
            let Some(to) = round_trips.get(&peer).cloned() else {
                continue;
            };
            let capped = wanted.contains(&peer);
            let splitter = Arc::downgrade(self);
            tokio::spawn(async move {
                let Some(rtt) = to.measure().await else {
                    return;
                };
                let Some(s) = splitter.upgrade() else {
                    return;
                };
                lock(&s.trips).answered(peer, std::time::Instant::now(), rtt);
                let tried = s.path_answered(peer, sent);
                if capped {
                    let legs = s.running();
                    lock(&s.caps).answered(std::time::Instant::now(), peer, rtt, &legs);
                }
                if let Some(tried) = tried {
                    tokio::time::sleep(resume::HEARD_AFTER).await;
                    s.path_back(&tried);
                }
            });
        }
    }

    /// The probe of `peer` sent at `sent` was answered: where that says that
    /// the path is back, the subflows to it that wait try again. What was
    /// tried at the first answer ([`Self::path_back`]).
    fn path_answered(&self, peer: Ipv4Addr, sent: std::time::Instant) -> Option<Tried> {
        let kernel = self.resume.as_ref()?;
        let answer = lock(&self.paths).answered(std::time::Instant::now(), peer, sent);
        if answer == Answer::Goes {
            return None;
        }
        let own = lock(&self.view).own?;
        let before = match answer {
            Answer::Back(_) => wanderlan_core::sys::resume::taken(),
            _ => None,
        };
        let resumed = super::subflows::dump(own)
            .and_then(|sample| resume::resume(kernel, own, peer, &sample));
        match (answer, resumed) {
            (Answer::Back(gone), Ok(0)) => debug!(
                "Lane relay: {peer} answers again after {:.1} s: no subflow waited",
                gone.as_secs_f64()
            ),
            (Answer::Back(gone), Ok(subflows)) => {
                return Some(Tried {
                    peer,
                    gone,
                    subflows,
                    before,
                });
            }
            (_, Ok(0)) => {}
            (_, Ok(n)) => debug!("Lane relay: {n} waiting subflows to {peer} try once more"),
            (_, Err(e)) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                self.not_resumed("the send is refused");
            }
            (_, Err(e)) => debug!("Lane relay: the subflows to {peer} wait on: {e}"),
        }
        None
    }

    /// A moment after the subflows were made to try again ([`Tried`]): the
    /// kernel heard it, and the log and the status say that they went on;
    /// or a firewall of the box dropped it.
    fn path_back(&self, tried: &Tried) {
        if !tried.heard(wanderlan_core::sys::resume::taken()) {
            self.not_resumed("the kernel got none of them");
            return;
        }
        let said = format!(
            "Lane relay: the path to {} is back after {:.1} s: {} waiting subflow{} went on at once",
            tried.peer,
            tried.gone.as_secs_f64(),
            tried.subflows,
            if tried.subflows == 1 { "" } else { "s" }
        );
        let tell = lock(&self.outages)
            .entry(tried.peer)
            .or_default()
            .over(std::time::Instant::now(), tried.gone);
        if tell {
            info!("{said}");
        } else {
            debug!("{said}");
        }
    }

    /// After a tick with the subflows `sample` of this box (`own`): on a lane
    /// that is gone while the others are not one that waits tries again, all
    /// of them once it is back ([`Lanes`]).
    pub fn lanes(&self, own: Ipv4Addr, sample: &[super::subflows::Subflow]) {
        let Some(kernel) = self.resume.as_ref() else {
            return;
        };
        let mut lanes = lock(&self.lanes);
        let retries = lanes.0.tick(std::time::Instant::now(), sample);
        if retries.is_empty() {
            lanes.1 = None;
            return;
        }
        let taken = wanderlan_core::sys::resume::taken();
        if let (Some(before), Some(now)) = (lanes.1, taken)
            && now == before
        {
            self.not_resumed("the kernel got none of them");
        }
        lanes.1 = None;
        for r in retries {
            let lane = wanderlan_core::lanes::number(r.lane);
            match resume::resume(kernel, own, r.peer, &r.subflows) {
                Ok(n) => {
                    if n > 0 {
                        lanes.1 = taken;
                    }
                    if let Some(gone) = r.back {
                        info!(
                            "Lane relay: lane {lane} to {} carries again after {:.0} s: {n} more waiting subflow{} went on at once",
                            r.peer,
                            gone.as_secs_f64(),
                            if n == 1 { "" } else { "s" }
                        );
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    self.not_resumed("the send is refused");
                }
                Err(e) => debug!(
                    "Lane relay: the subflows on lane {lane} to {} wait on: {e}",
                    r.peer
                ),
            }
        }
    }

    /// The messages that make waiting subflows try again did not reach the
    /// kernel, for `why`: said once (they wait for their timers then, as
    /// without this).
    fn not_resumed(&self, why: &str) {
        if self.dropped_told.swap(true, Ordering::Relaxed) {
            debug!("Lane relay: the waiting subflows wait on: {why}");
            return;
        }
        warn!(
            "Lane relay: after an outage its subflows wait for their timers, up to some seconds, \
             up to two minutes after one of a single lane: \
             this box drops the ICMP messages \"destination unreachable\" it sends itself for them \
             ({why}); a firewall on it should let ICMP on lo through"
        );
    }

    /// The outages of the path to `peer` after which its subflows went on
    /// at once, since the start.
    pub fn outages(&self, peer: Ipv4Addr) -> Outages {
        lock(&self.outages).get(&peer).copied().unwrap_or_default()
    }

    /// What the status shows of the caps of the legs to `peer`.
    pub fn caps(&self, peer: Ipv4Addr) -> Option<cap::View> {
        lock(&self.caps).view(peer)
    }

    /// What the legs to `peer` did up to the last tick of the caps.
    pub fn worked(&self, peer: Ipv4Addr) -> cap::Worked {
        let mut worked = lock(&self.caps).worked(std::time::Instant::now(), peer);
        worked.ping = lock(&self.trips).last(peer);
        worked
    }

    /// The queue allowance of the legs to `peer` (ms; 0: no cap), and
    /// whether its tunnel set it.
    pub fn queue(&self, peer: Ipv4Addr) -> (u32, bool) {
        lock(&self.caps).queue(peer)
    }

    /// The box is near its limit of descriptors (its splits, and the legs
    /// that wait), or an accept ran out of them lately: no peer is ready
    /// for new splits.
    pub fn short_of_fds(&self) -> bool {
        let used = u64::try_from(lock(&self.splits).len())
            .unwrap_or(u64::MAX)
            .saturating_mul(FDS_PER_SPLIT)
            .saturating_add(u64::try_from(self.legs.held()).unwrap_or(u64::MAX));
        used.saturating_add(FDS_SPARE) >= self.nofile
            || lock(&self.fds_out).is_some_and(|at| at.elapsed() < FD_HOLD)
    }

    /// What each peer may have with this box ([`limits`] of the peers it
    /// serves now).
    fn limits(&self) -> Limits {
        let view = lock(&self.view);
        limits(self.nofile, view.tunnels.len(), view.share)
    }

    /// The splits and legs each peer may have with this box: its legs beyond
    /// them are reset.
    pub fn leg_cap(&self) -> usize {
        self.limits().legs
    }

    /// What the path to `peer` takes now: the round trip of the last probe
    /// that it answered, of the prober or of [`Self::sample`], where that was
    /// within `lately`.
    pub fn path(&self, peer: Ipv4Addr, lately: Duration) -> Option<Duration> {
        let prober = lock(&self.round_trips)
            .get(&peer)
            .and_then(RoundTrips::last);
        let sampled = lock(&self.trips).last(peer);
        super::trips::newest(prober, sampled, lately)
    }

    /// The splits each peer may have with this box, as the OK to a hello
    /// tells it ([`relay::Takes::share`]).
    pub fn share(&self) -> u32 {
        u32::try_from(self.limits().share).unwrap_or(u32::MAX)
    }

    /// The splits with `peer` that run now or begin (of devices here and
    /// there).
    pub fn splits_with(&self, peer: Ipv4Addr) -> usize {
        lock(&self.loads).get(&peer).copied().unwrap_or(0)
    }

    /// `peer` has as many splits with this box as it may, here or there
    /// ([`Self::share`], what the peer told): it is not ready, new
    /// connections to it pass unsplit.
    pub fn full(&self, peer: Ipv4Addr) -> bool {
        let there = self
            .legs
            .share(peer)
            .map_or(usize::MAX, |n| usize::try_from(n).unwrap_or(usize::MAX));
        self.splits_with(peer) >= self.limits().share.min(there)
    }

    /// Where `peer` is [`Self::full`] now: the interception lets new
    /// connections to it pass at once, not only from the next tick on (which
    /// makes it ready again once a split ended).
    fn stop_where_full(&self, peer: Ipv4Addr) {
        if self.full(peer) {
            let _ = self.maps.clear_ready(peer);
            let _ = self.maps.clear_ready6(peer);
        }
    }

    /// An accept on the listener of VLAN `vlan` failed with `e`: said once
    /// a minute at most (with how many failed since).
    fn accept_failed(&self, vlan: u16, e: &std::io::Error) {
        let out = matches!(e.raw_os_error(), Some(libc::EMFILE | libc::ENFILE));
        if out {
            *lock(&self.fds_out) = Some(Instant::now());
        }
        let mut told = lock(&self.accept_told);
        if told.0.is_some_and(|at| at.elapsed() < ACCEPT_TELL) {
            told.1 += 1;
            return;
        }
        let since = std::mem::take(&mut told.1);
        told.0 = Some(Instant::now());
        drop(told);
        let more = if since > 0 {
            format!(" ({since} more since the last such line)")
        } else {
            String::new()
        };
        if out {
            warn!(
                "Lane relay: accept on VLAN {vlan}: {e}{more}; new connections pass unsplit until descriptors are free"
            );
        } else {
            warn!("Lane relay: accept on VLAN {vlan}: {e}{more}");
        }
    }

    /// The peer refused too many splits in a row lately: it takes no new
    /// ones for now.
    pub fn tripped(&self, peer: Ipv4Addr) -> bool {
        let until = lock(&self.refusals).get(&peer).and_then(|r| r.until);
        let Some((until, answered)) = until else {
            return false;
        };
        trips(until, self.legs.back_at(peer, answered), Instant::now())
    }

    /// What became of a split of `peer` from this box's devices.
    fn refused(&self, peer: Ipv4Addr, went: Went) {
        if lock(&self.refusals)
            .entry(peer)
            .or_default()
            .add(went, Instant::now())
        {
            info!(
                "Lane relay: {peer} refused {TRIP_AFTER} splits in a row: no new splits to it for {} s",
                TRIP_FOR.as_secs()
            );
            // (B1 splits to it until the relay's task looks: now.)
            self.legs.stir().now();
        }
    }

    /// At the stop: nothing accepted any more, every split reset.
    pub fn stop(&self) {
        lock(&self.accepts).clear();
        self.engine.stop();
    }

    /// What the splits of `peer` did: those ended and those that run. (A
    /// split that ends moves its bytes under the same locks: they never
    /// drop out of the sum in between, nor count twice.)
    pub fn count(&self, peer: Ipv4Addr) -> Count {
        let counted = lock(&self.counted);
        let mut c = counted.peers.get(&peer).copied().unwrap_or_default();
        let splits = lock(&self.splits);
        for ctx in splits.values().map(|r| &r.ctx).filter(|c| c.peer == peer) {
            c.active += 1;
            c.out += ctx.counts.out.load(Ordering::Relaxed);
            c.back += ctx.counts.back.load(Ordering::Relaxed);
        }
        c
    }

    /// Counts for `peer`.
    fn counted(&self, peer: Ipv4Addr, f: impl FnOnce(&mut Count)) {
        f(lock(&self.counted).peers.entry(peer).or_default());
    }

    fn next_id(&self) -> u64 {
        split_id(
            self.generation,
            self.count.fetch_add(1, Ordering::Relaxed).wrapping_add(1),
        )
    }

    /// The listener of the network VLAN `key` (bridge, VLAN): every
    /// connection it accepts begins a split, while the splits are there.
    async fn accept(splitter: Weak<Self>, fd: AsyncFd<Arc<OwnedFd>>, key: (u32, u16)) {
        let e = accept_all(
            &fd,
            accept4,
            |conn| match splitter.upgrade() {
                Some(s) => {
                    tokio::spawn(s.begin_a(conn, key));
                }
                None => reset(std::net::TcpStream::from(conn)),
            },
            |e| {
                if let Some(s) = splitter.upgrade() {
                    s.accept_failed(key.1, e);
                }
            },
        )
        .await;
        warn!(
            "Lane relay: the listener of VLAN {} of bridge #{} accepts no more: {e}",
            key.1, key.0
        );
    }

    /// The entries B1 wrote at the SYN of a device's connection from
    /// `device` to `server` on the network VLAN (`bridge`, `vlan`), of
    /// either family.
    fn entries_of(
        &self,
        (bridge, vlan): (u32, u16),
        device: SocketAddr,
        server: SocketAddr,
    ) -> Option<(FlowKeys, DivValue, InjValue)> {
        match (device, server) {
            (SocketAddr::V4(d), SocketAddr::V4(s)) => {
                let flow = Flow {
                    saddr: *d.ip(),
                    daddr: *s.ip(),
                    sport: d.port(),
                    dport: s.port(),
                };
                let div_key = DivKey {
                    net: bridge,
                    vlan,
                    flow,
                };
                let div = self.maps.div_of(&div_key).ok().flatten()?;
                let inj_key = InjKey {
                    wlr: div.wlr,
                    flow: flow.reversed(),
                };
                let inj = self.maps.inj_of(&inj_key).ok().flatten()?;
                Some((FlowKeys::V4(div_key, inj_key), div, inj))
            }
            (SocketAddr::V6(d), SocketAddr::V6(s)) => {
                let flow = Flow6 {
                    saddr: *d.ip(),
                    daddr: *s.ip(),
                    sport: d.port(),
                    dport: s.port(),
                };
                let div_key = DivKey6 {
                    net: bridge,
                    vlan,
                    flow,
                };
                let div = self.maps.div6_of(&div_key).ok().flatten()?;
                let inj_key = InjKey6 {
                    wlr: div.wlr,
                    flow: flow.reversed(),
                };
                let inj = self.maps.inj6_of(&inj_key).ok().flatten()?;
                Some((FlowKeys::V6(div_key, inj_key), div, inj))
            }
            _ => None,
        }
    }

    /// A split goes to `address` behind the tunnel of `inj`, whose frames
    /// have the source MAC there ([`super::again`]).
    fn behind(&self, bridge: u32, inj: &InjValue, address: SocketAddr) {
        let device = FdbKey {
            net: bridge,
            vlan: inj.vlan,
            mac: inj.src,
        };
        self.shared.again.spoke(device, address.ip());
    }

    /// A: the device's connection `conn` of the network VLAN `key`.
    async fn begin_a(self: Arc<Self>, conn: OwnedFd, (bridge, vlan): (u32, u16)) {
        let conn = std::net::TcpStream::from(conn);
        let (Ok(server), Ok(device)) = (conn.local_addr(), conn.peer_addr()) else {
            reset(conn);
            return;
        };
        // (Of IPv6 without the scope or flow label the socket names.)
        let (device, server) = (plain(device), plain(server));
        let Some((keys, div, inj)) = self.entries_of((bridge, vlan), device, server) else {
            debug!("Lane relay: {device} → {server} (VLAN {vlan}) came without its entries: reset");
            reset(conn);
            return;
        };
        self.shared.hold(keys.flow());
        self.behind(bridge, &inj, server);
        let ctx = Ctx {
            side: Side::Device,
            shown: self.next_id(),
            peer: inj.peer,
            vlan,
            device,
            server,
            mac: inj.dst,
            keys,
            div_t: div.t,
            inj_t: inj.t,
            began: Instant::now(),
            counts: Arc::default(),
        };
        let load = Load::new(&self.loads, ctx.peer);
        self.stop_where_full(ctx.peer);
        self.counted(ctx.peer, |c| {
            c.begun += 1;
            c.v6 += u64::from(device.is_ipv6());
        });
        let id = ctx.shown;
        let Some(own) = lock(&self.view).own else {
            reset(conn);
            self.fail(&ctx, "the relay serves no network now");
            return;
        };
        if let Err(e) =
            sock::split_options(&conn, split_opts(SplitSocket::Lan, self.settings.nodelay))
        {
            debug!("Lane relay: the options of {}: {e}", ctx.name());
        }
        let syn = tcp_info(&conn)
            .and_then(|b| relay::syn_of_tcp_info(&b))
            .unwrap_or(Syn {
                flags: 0,
                mss: 0,
                wscale: 0,
            });
        let mut header = Header {
            kind: relay::Kind::Split,
            syn_flags: syn.flags,
            split_id: id,
            network: network_id(own, ctx.peer),
            vlan,
            // (B1 does not keep them: the server's box takes its own.)
            ttl: 0,
            device,
            server,
            device_mac: inj.dst,
            next_mac: inj.src,
            mss: syn.mss,
            wscale: syn.wscale,
            tos: 0,
            receive: None,
        };
        // A warm leg, else a new one (the device has its SYN-ACK: it only
        // waits for the bytes of the server).
        let (mut stream, tells, measured) = match self.legs.take(ctx.peer).await {
            Some(l) => {
                debug!(
                    "Lane relay: {} takes a warm leg to {} ({:.0} s old)",
                    ctx.name(),
                    l.peer,
                    l.since.elapsed().as_secs_f64()
                );
                let tells = self.legs.tells_receive(ctx.peer) == Some(true);
                (l.stream, tells, l.measured)
            }
            // (With a hello first, as a warm one, though it takes a round
            // trip: data sent at once would be lost with the third packet
            // of the handshake, and the kernel of the peer then takes the
            // whole connection for plain TCP, see `leg::open`.)
            None => match leg::open(own, ctx.peer, self.settings).await {
                Ok((s, takes)) => (s, takes.receive.is_some(), std::time::Instant::now()),
                Err(e) => {
                    reset(conn);
                    self.fail(&ctx, &format!("no leg: {}", e.why));
                    return;
                }
            },
        };
        if let Err(e) =
            sock::split_options(&stream, split_opts(SplitSocket::Leg, self.settings.nodelay))
        {
            debug!("Lane relay: the options of the leg of {}: {e}", ctx.name());
        }
        // (Its reply tells what the other box's leg receives with.)
        let buffers = self.buffers(&stream, tells.then_some(None));
        header.receive = tells.then_some(buffers.limit);
        let wrote = timeout(leg::HEADER_WAIT, stream.write_all(&header.encode())).await;
        if !matches!(wrote, Ok(Ok(()))) {
            sock::abort(&stream);
            reset(conn);
            self.fail(&ctx, "the leg took no header");
            return;
        }
        let leg = match stream.into_std() {
            Ok(s) => OwnedFd::from(s),
            Err(e) => {
                reset(conn);
                self.fail(&ctx, &format!("the leg: {e}"));
                return;
            }
        };
        self.run(
            ctx,
            load,
            Job {
                id,
                lan: OwnedFd::from(conn),
                leg,
                measured,
                reply_of: Some(id),
                counts: Arc::default(),
                receive: buffers.share,
                leg_receive: buffers.receive,
                leg_limit: buffers.limit,
                lan_receive: buffers.lan,
                send: buffers.send,
            },
        );
    }

    /// B: a split header `header` on the leg `stream` of `peer`, which
    /// counts for the peer (`held`) until the split runs or the leg goes.
    pub async fn begin_b(
        self: Arc<Self>,
        mut stream: TcpStream,
        header: Header,
        peer: Ipv4Addr,
        held: leg::Held,
    ) {
        let device = header.device;
        let server = header.server;
        let vlan = header.vlan;
        let what = format!(
            "split {:x} {device} → {server} (VLAN {vlan}) for {peer}",
            header.split_id
        );
        self.counted(peer, |c| {
            c.begun += 1;
            c.v6 += u64::from(header.is_ipv6());
        });
        // (A box that says it takes no IPv6 gets no splits of it: this one
        // has none in its relay's namespace now, or it is off here.)
        if header.is_ipv6() && !self.settings.ipv6 {
            debug!("Lane relay: {what} refused: this box does not split IPv6");
            self.counted(peer, |c| c.failed += 1);
            refuse(stream, held, Reply::new(Status::Version, header.split_id));
            return;
        }
        let tunnel = lock(&self.view).tunnels.get(&peer).cloned().flatten();
        let Some(tunnel) = tunnel.filter(|t| t.vlans.contains(&vlan)) else {
            debug!("Lane relay: {what} refused: its tunnel does not carry the VLAN here");
            self.counted(peer, |c| c.failed += 1);
            refuse(stream, held, Reply::new(Status::Policy, header.split_id));
            return;
        };
        let veth = self.shared.veth(tunnel.bridge, vlan);
        // (B1 and B2 in the kernel on the peer's tunnel: else the server's
        // frames would not come into the relay.)
        let hooked = relay::attached().contains(&peer);
        let Some(veth) = veth.filter(|_| hooked) else {
            debug!(
                "Lane relay: {what} refused: not ready for it (no veth, or the tunnel's programs are not yet there)"
            );
            self.counted(peer, |c| c.failed += 1);
            refuse(stream, held, Reply::new(Status::Busy, header.split_id));
            return;
        };
        // The server's frames into the relay, the relay's to the server.
        let keys = match (server, device) {
            (SocketAddr::V4(s), SocketAddr::V4(d)) => {
                let flow = Flow {
                    saddr: *s.ip(),
                    daddr: *d.ip(),
                    sport: s.port(),
                    dport: d.port(),
                };
                FlowKeys::V4(
                    DivKey {
                        net: tunnel.bridge,
                        vlan,
                        flow,
                    },
                    InjKey {
                        wlr: veth.wlr,
                        flow: flow.reversed(),
                    },
                )
            }
            (SocketAddr::V6(s), SocketAddr::V6(d)) => {
                let flow = Flow6 {
                    saddr: *s.ip(),
                    daddr: *d.ip(),
                    sport: s.port(),
                    dport: d.port(),
                };
                FlowKeys::V6(
                    DivKey6 {
                        net: tunnel.bridge,
                        vlan,
                        flow,
                    },
                    InjKey6 {
                        wlr: veth.wlr,
                        flow: flow.reversed(),
                    },
                )
            }
            _ => {
                debug!("Lane relay: {what} refused: the addresses are of two families");
                self.counted(peer, |c| c.failed += 1);
                refuse(stream, held, Reply::new(Status::Version, header.split_id));
                return;
            }
        };
        let t = now_ns();
        let div = DivValue {
            wlr: veth.wlr,
            rv_mac: veth.rv_mac,
            vx: tunnel.vx,
            check: !lock(&self.view).unchecked,
            other: false,
            t,
        };
        let inj = InjValue {
            peer,
            vlan,
            dst: header.next_mac,
            src: header.device_mac,
            vx: tunnel.vx,
            t,
        };
        if let Err(e) = self.maps.add_flow_keys(&keys, &div, &inj) {
            debug!("Lane relay: {what} refused: its entries: {e}");
            self.counted(peer, |c| c.failed += 1);
            refuse(stream, held, Reply::new(Status::Busy, header.split_id));
            return;
        }
        self.shared.hold(keys.flow());
        self.behind(tunnel.bridge, &inj, device);
        let ctx = Ctx {
            side: Side::Server,
            shown: header.split_id,
            peer,
            vlan,
            device,
            server,
            mac: header.device_mac,
            keys,
            div_t: t,
            inj_t: t,
            began: Instant::now(),
            counts: Arc::default(),
        };
        let onward = match relay_net::onward_socket(self.ns, veth.k, device) {
            Ok(fd) => fd,
            Err(e) => {
                self.fail(&ctx, &e);
                refuse(stream, held, Reply::new(Status::Busy, header.split_id));
                return;
            }
        };
        if let Err(e) =
            sock::split_options(&onward, split_opts(SplitSocket::Lan, self.settings.nodelay))
        {
            debug!("Lane relay: the options of {what}: {e}");
        }
        // (What the header says the other box's leg receives with; one of
        // 1.4.0 or older says nothing.)
        let buffers = self.buffers(&stream, header.receive.map(Some));
        // The device's MSS toward the server (its own SYN's).
        if header.mss >= 536
            && let Err(e) = crate::sockopt::set_tcp_mss(&onward, header.mss)
        {
            debug!("Lane relay: the MSS of {what}: {e}");
        }
        let socket = TcpSocket::from_std_stream(std::net::TcpStream::from(onward));
        let connected = tokio::select! {
            biased;
            c = timeout(CONNECT_WAIT, socket.connect(server)) => Some(c),
            () = self.other_mac(&keys) => None,
        };
        let (status, icmp_type, icmp_code) = match &connected {
            Some(Ok(Ok(_))) => (Status::Ok, 0, 0),
            Some(Ok(Err(e))) => relay::connect_status(Some(e.raw_os_error().unwrap_or(libc::EIO))),
            Some(Err(_)) => relay::connect_status(None),
            None => (Status::OtherMac, 0, 0),
        };
        let Some(Ok(Ok(conn))) = connected else {
            // (The entries stay a while: a late SYN-ACK of the server gets
            // the relay's reset.)
            self.forget_after(&ctx, FAIL_LINGER);
            self.counted(peer, |c| c.failed += 1);
            debug!(
                "Lane relay: {what}: {} ({})",
                status.as_str(),
                match connected {
                    Some(Ok(Err(e))) => e.to_string(),
                    Some(_) => format!("no answer within {} s", CONNECT_WAIT.as_secs()),
                    None => format!("than {}", mac_text(&ctx.mac)),
                }
            );
            refuse(
                stream,
                held,
                Reply {
                    icmp_type,
                    icmp_code,
                    ..Reply::new(status, header.split_id)
                },
            );
            return;
        };
        // (Where that fails, its frames go on being checked.)
        if let Err(e) = self.maps.opened(&keys, &div) {
            debug!("Lane relay: {what}: its entry stays to be checked: {e}");
        }
        if let Err(e) =
            sock::split_options(&stream, split_opts(SplitSocket::Leg, self.settings.nodelay))
        {
            debug!("Lane relay: the options of the leg of {what}: {e}");
        }
        let ok = Reply::split_ok(header.split_id, header.receive.map(|_| buffers.limit)).encode();
        let wrote = timeout(leg::HEADER_WAIT, stream.write_all(&ok)).await;
        if !matches!(wrote, Ok(Ok(()))) {
            sock::abort(&stream);
            sock::reset_on_close(&conn);
            drop(conn);
            self.fail(&ctx, "the leg took no reply");
            return;
        }
        let fds = conn
            .into_std()
            .and_then(|c| Ok((OwnedFd::from(c), OwnedFd::from(stream.into_std()?))));
        let (lan, leg) = match fds {
            Ok(f) => f,
            Err(e) => {
                // (Both sockets went with the error, closed as reset.)
                self.fail(&ctx, &e.to_string());
                return;
            }
        };
        let id = self.next_id();
        let load = Load::new(&self.loads, peer);
        self.run(
            ctx,
            load,
            Job {
                id,
                lan,
                leg,
                measured: held.measured,
                reply_of: None,
                counts: Arc::default(),
                receive: buffers.share,
                leg_receive: buffers.receive,
                leg_limit: buffers.limit,
                lan_receive: buffers.lan,
                send: buffers.send,
            },
        );
        // (The split counts for the peer from now on.)
        drop(held);
    }

    /// Until the server answered the connection of `keys` at another MAC than
    /// the device's: B1 says so in the entry.
    async fn other_mac(&self, keys: &FlowKeys) {
        let (mut wait, longest) = LOOK;
        loop {
            tokio::time::sleep(wait).await;
            if let Ok(Some(div)) = self.maps.div_keys_of(keys)
                && div.other
            {
                return;
            }
            wait = (wait * 2).min(longest);
        }
    }

    /// The server of the split `ctx` of a device here answered to another
    /// MAC than the one its SYN came from: the new connections from this MAC
    /// in this VLAN go past the relay for [`PAST_FOR`].
    fn go_past(&self, ctx: &Ctx) {
        let (net, vlan) = match &ctx.keys {
            FlowKeys::V4(d, _) => (d.net, d.vlan),
            FlowKeys::V6(d, _) => (d.net, d.vlan),
        };
        let key = FdbKey {
            net,
            vlan,
            mac: ctx.mac,
        };
        let until = now_ns().saturating_add(u64::try_from(PAST_FOR.as_nanos()).unwrap_or(u64::MAX));
        match self.maps.set_past(key, until) {
            Ok(true) => info!(
                "Lane relay: {} answers {} at another MAC than {}, which it sends from in VLAN {vlan}: the connections from there go past the relay for {} h",
                ctx.server.ip(),
                ctx.device.ip(),
                mac_text(&ctx.mac),
                PAST_FOR.as_secs() / 3600
            ),
            Ok(false) => {}
            Err(e) => debug!("Lane relay: {} not put past it: {e}", mac_text(&ctx.mac)),
        }
    }

    /// The devices here whose new connections to `peer` go past the relay
    /// (the status).
    pub fn past(&self, peer: Ipv4Addr) -> Vec<String> {
        let tunnel = lock(&self.view).tunnels.get(&peer).cloned().flatten();
        let Some(tunnel) = tunnel else {
            return Vec::new();
        };
        let mut past: Vec<FdbKey> = self
            .maps
            .past()
            .unwrap_or_default()
            .into_iter()
            .filter(|(k, until)| {
                k.net == tunnel.bridge && tunnel.vlans.contains(&k.vlan) && *until > now_ns()
            })
            .map(|(k, _)| k)
            .collect();
        past.sort_unstable();
        past.iter()
            .map(|k| format!("{} in VLAN {}", mac_text(&k.mac), k.vlan))
            .collect()
    }

    /// The buffers of a new split's leg `leg` and its connection in the LAN:
    /// its part of the box's budget, the receive buffer of the leg now and
    /// the one it takes at its first data, that in the LAN (0: as made),
    /// the leg's send buffer (as set). Where the peer `tells` the receive
    /// buffer of its leg (what it told; at the device's side its reply tells
    /// it), the leg takes at its first data what the budget gives a new
    /// split ([`memory::start_now`], told to the peer; its worker then sizes
    /// it by what it needs; until then the full one it was made with, see
    /// [`super::splice`]), and sends with a quarter of the peer's at most
    /// ([`relay::send_buffer_to`]; until the reply the least,
    /// [`memory::SEND_MIN`]); the connection in the LAN is to receive with
    /// twice that ([`memory::lan_receive`]; [`Self::run`] sets it, which
    /// knows the leg's cap). Else both keep the buffers they were made
    /// with, and the share counts them. Where the budget has no room for
    /// another split now, the interception lets new connections pass at
    /// once (the relay's tick says so again within a second).
    fn buffers(&self, leg: &impl std::os::fd::AsRawFd, tells: Option<Option<u32>>) -> Buffers {
        let (own_send, own_receive) = relay::leg_buffers();
        let Some(peer) = tells else {
            let send = relay::send_buffer_to(own_send, None);
            return Buffers {
                share: memory::Share::fixed(own_receive, send),
                receive: own_receive,
                limit: own_receive,
                lan: 0,
                send,
            };
        };
        let limit = memory::start_now(own_receive);
        let send = peer.map_or(memory::SEND_MIN, |p| {
            relay::send_buffer_to(own_send, Some(p))
        });
        let _ = sock::set_send_buffer(leg, send);
        // (Of what it sends only the least at first: which way it moves
        // shows soon.)
        let share = memory::Share::start(limit, memory::SEND_MIN);
        if !memory::room() {
            for (p, _) in self.maps.ready_peers().unwrap_or_default() {
                let _ = self.maps.clear_ready(p);
            }
            for (p, _) in self.maps.ready6_peers().unwrap_or_default() {
                let _ = self.maps.clear_ready6(p);
            }
        }
        Buffers {
            share,
            receive: own_receive,
            limit,
            lan: memory::lan_receive(send),
            send,
        }
    }

    /// Hands a split to the workers; it counts for its peer (`load`) until
    /// it ends.
    fn run(self: &Arc<Self>, ctx: Ctx, load: Load, mut job: Job) {
        let id = job.id;
        job.counts = ctx.counts.clone();
        let floor = lock(&self.floors).get(&ctx.peer).copied();
        job.counts.path(floor, lock(&self.trips).mean(ctx.peer));
        let left = lock(&self.view).left;
        job.counts.left.store(left, Ordering::Relaxed);
        if lock(&self.caps).start(ctx.peer, &job.counts) {
            self.look_at_shares(ctx.peer);
        }
        if job.lan_receive > 0 {
            // (By its cap from the first byte on: a full buffer does not
            // shrink.)
            let cap = match job.counts.cap.load(Ordering::Relaxed) {
                0 => u32::MAX,
                cap => cap,
            };
            let lan = memory::lan_receive(job.send.min(cap));
            job.lan_receive = match sock::set_lan_receive(&job.lan, lan) {
                Ok(()) => lan,
                Err(_) => 0,
            };
        }
        debug!("Lane relay: {} begins", ctx.name());
        lock(&self.splits).insert(id, Running { ctx, _load: load });
        if let Err(job) = self.engine.add(job) {
            // (Not under the lock of the splits: the failure is counted,
            // whose lock comes first.)
            let ctx = lock(&self.splits).remove(&id).map(|r| r.ctx);
            if let Some(ctx) = ctx {
                self.fail(&ctx, "no splice worker");
            }
            // (Closed with their SO_LINGER 0: resets.)
            drop(job);
        }
    }

    /// Looks at the shares of the legs to `peer` that began since the last
    /// tick until the next one ([`cap::Caps::share_again`]).
    fn look_at_shares(self: &Arc<Self>, peer: Ipv4Addr) {
        let splitter = Arc::downgrade(self);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(SHARE_LOOK).await;
                let Some(s) = splitter.upgrade() else {
                    return;
                };
                if !lock(&s.caps).share_again(peer, std::time::Instant::now()) {
                    return;
                }
            }
        });
    }

    /// The end of a split from the workers.
    fn ended(&self, end: End) {
        // Its bytes go over to those ended at once (see `count`).
        let ctx = {
            let mut counted = lock(&self.counted);
            let Some(ctx) = lock(&self.splits).remove(&end.id).map(|r| r.ctx) else {
                return;
            };
            let c = counted.peers.entry(ctx.peer).or_default();
            c.out += end.out;
            c.back += end.back;
            ctx
        };
        let (up, down) = match ctx.side {
            Side::Device => (end.out, end.back),
            Side::Server => (end.back, end.out),
        };
        if ctx.side == Side::Device {
            // (The peer's own refusals count, not the server's answers.)
            match &end.how {
                How::Refused(r) if r.status == Status::OtherMac => self.go_past(&ctx),
                How::Refused(r) => self.refused(
                    ctx.peer,
                    match r.status {
                        Status::Refused | Status::Unreachable | Status::Timeout => Went::Through,
                        _ => Went::Refused,
                    },
                ),
                How::NoReply(_) => self.refused(ctx.peer, Went::Unanswered),
                How::Closed => self.refused(ctx.peer, Went::Through),
                How::Reset(..) | How::Stopped | How::Dropped => {}
            }
        }
        let how = match &end.how {
            How::Closed => "ended".to_string(),
            How::Refused(r) => format!("refused by {} ({})", ctx.peer, r.status.as_str()),
            How::NoReply(why) => format!("failed ({why})"),
            How::Reset(which, e) => {
                format!("reset ({which}: {})", std::io::Error::from_raw_os_error(*e))
            }
            How::Stopped => "reset (the relay stopped)".to_string(),
            How::Dropped => "reset (its peer is no longer relayed with)".to_string(),
        };
        if matches!(end.how, How::Refused(_) | How::NoReply(_)) {
            self.counted(ctx.peer, |c| c.failed += 1);
        }
        debug!(
            "Lane relay: {} {how}: {} to the server, {} to the device, {:.1} s",
            ctx.name(),
            bytes(up),
            bytes(down),
            ctx.began.elapsed().as_secs_f64()
        );
        // The entries stay for late segments.
        self.forget_after(&ctx, linger(ctx.side, &end.how));
    }

    /// A split that failed before its splicing (its socket reset before):
    /// said, its entries gone after [`FAIL_LINGER`] (the reset goes out
    /// through them).
    fn fail(&self, ctx: &Ctx, why: &str) {
        debug!("Lane relay: {} failed: {why}", ctx.name());
        self.counted(ctx.peer, |c| c.failed += 1);
        if ctx.side == Side::Device {
            self.refused(ctx.peer, Went::Unanswered);
        }
        self.forget_after(ctx, FAIL_LINGER);
    }

    /// The entries of a split go after `after`.
    fn forget_after(&self, ctx: &Ctx, after: Duration) {
        let (maps, shared, ctx) = (self.maps.clone(), self.shared.clone(), ctx.clone());
        tokio::spawn(async move {
            tokio::time::sleep(after).await;
            if shared.release(&ctx.flow()) {
                maps.remove_flow_keys_if(&ctx.keys, ctx.div_t, ctx.inj_t);
            }
        });
    }
}

/// How long the entries of a split at `side` that ended `how` stay. On B
/// only briefly after a reset: A may be starting anew, and a device that
/// connects again from the same port then passes A unsplit, while the
/// entries here would still take the server's answers into the relay,
/// where no split waits for them.
fn linger(side: Side, how: &How) -> Duration {
    match (side, how) {
        (Side::Server, How::Reset(..) | How::Dropped) => FAIL_LINGER,
        _ => LINGER,
    }
}

/// The bytes as the log says them.
fn bytes(n: u64) -> String {
    #[allow(clippy::cast_precision_loss)]
    let mib = n as f64 / f64::from(1u32 << 20);
    if n >= 1 << 20 {
        format!("{mib:.1} MiB")
    } else {
        format!("{n} bytes")
    }
}

/// An address of a socket as a header carries it: of IPv6 without its
/// flow label and scope.
fn plain(a: SocketAddr) -> SocketAddr {
    match a {
        SocketAddr::V6(v) => SocketAddr::V6(SocketAddrV6::new(*v.ip(), v.port(), 0, 0)),
        v4 => v4,
    }
}

/// Resets a connection (closed with `SO_LINGER` {1, 0}).
fn reset(conn: std::net::TcpStream) {
    sock::reset_on_close(&conn);
    drop(conn);
}

/// What became of a split of this box's devices at a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Went {
    /// It took it (whatever the server said).
    Through,
    /// It said that it does not.
    Refused,
    /// It said nothing, or there was no leg to it.
    Unanswered,
}

/// The splits a peer refused lately.
#[derive(Debug, Default)]
struct Refusals {
    /// How many in a row, and whether it answered one of them.
    row: u32,
    answered: bool,
    /// Until when it takes no new ones, and whether it had answered one of
    /// those before.
    until: Option<(Instant, bool)>,
}

impl Refusals {
    /// One more at `now`: whether it takes no new splits from now on.
    fn add(&mut self, went: Went, now: Instant) -> bool {
        if went == Went::Through {
            (self.row, self.answered) = (0, false);
            return false;
        }
        self.row += 1;
        self.answered |= went == Went::Refused;
        if self.row < TRIP_AFTER {
            return false;
        }
        self.until = Some((now + TRIP_FOR, self.answered));
        (self.row, self.answered) = (0, false);
        true
    }
}

/// A peer whose splits wait until `until` takes none at `now`: not where it
/// is `back` since the last refusal. (A box that starts anew lets those to it
/// fail while it is away. One that refused them itself was there, whatever
/// happened to a leg since: it is back only when it was seen to have started
/// again, [`Legs::back_at`].)
fn trips(until: Instant, back: Option<Instant>, now: Instant) -> bool {
    until > now && back.is_none_or(|back| back + TRIP_FOR <= until)
}

/// Answers a header on a leg with `reply` and resets the leg after a while
/// (the other box closes first, also on what it sent behind the header:
/// this box never reads it). The leg counts for its peer until then.
fn refuse(mut stream: TcpStream, held: leg::Held, reply: Reply) {
    tokio::spawn(async move {
        let _ = timeout(leg::HEADER_WAIT, stream.write_all(&reply.encode())).await;
        let _ = stream.shutdown().await;
        tokio::time::sleep(REFUSED_HOLD).await;
        sock::abort(&stream);
        drop(held);
    });
}

/// A listener for tokio, readable.
#[allow(unsafe_code)]
fn watch(listener: Arc<OwnedFd>) -> std::io::Result<AsyncFd<Arc<OwnedFd>>> {
    // SAFETY: the `Arc` keeps the descriptor open, the same, as long as the
    // `AsyncFd` that owns it.
    unsafe { AsyncFd::register_with_interest(listener, tokio::io::Interest::READABLE) }
        .map_err(std::io::Error::from)
}

/// Takes every connection of the listener `fd` with `take` and hands it to
/// `conn`, until the listener accepts no more (that error is the result).
///
/// The listener is watched edge-triggered: only a queue that `take` found
/// empty clears its readiness. Another failure (`failed`: EMFILE, ENFILE,
/// ENOBUFS, ENOMEM, EPERM) comes before the kernel dequeues a connection,
/// so the queue still holds it, answered with this box's SYN-ACK, and no
/// new edge comes for it: the same queue is tried again after
/// [`ACCEPT_RETRY`], until descriptors or memory are free.
async fn accept_all(
    fd: &AsyncFd<Arc<OwnedFd>>,
    mut take: impl FnMut(&OwnedFd) -> std::io::Result<OwnedFd>,
    mut conn: impl FnMut(OwnedFd),
    mut failed: impl FnMut(&std::io::Error),
) -> std::io::Error {
    loop {
        let mut ready = match fd.readable().await {
            Ok(r) => r,
            Err(e) => return e,
        };
        loop {
            match take(fd.get_ref()) {
                Ok(c) => conn(c),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    ready.clear_ready();
                    break;
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::Interrupted | std::io::ErrorKind::ConnectionAborted
                    ) => {}
                // (No listener any more: no retry helps.)
                Err(e)
                    if matches!(
                        e.raw_os_error(),
                        Some(libc::EBADF | libc::EINVAL | libc::ENOTSOCK)
                    ) =>
                {
                    return e;
                }
                Err(e) => {
                    failed(&e);
                    tokio::time::sleep(ACCEPT_RETRY).await;
                }
            }
        }
    }
}

/// Accepts a connection of `listener` (non-blocking, close on exec).
#[allow(unsafe_code)]
fn accept4(listener: &OwnedFd) -> std::io::Result<OwnedFd> {
    // SAFETY: an open listener; no address wanted.
    let fd = unsafe {
        libc::accept4(
            listener.as_raw_fd(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: just accepted, owned by nobody else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// The bytes of `TCP_INFO` of a connection.
#[allow(unsafe_code)]
fn tcp_info(conn: &std::net::TcpStream) -> Option<[u8; 104]> {
    let mut b = [0u8; 104];
    let mut len = libc::socklen_t::try_from(b.len()).ok()?;
    // SAFETY: an open socket; `b` and `len` live for the call, `len` is the
    // size of `b`.
    let rc = unsafe {
        libc::getsockopt(
            conn.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            b.as_mut_ptr().cast(),
            &raw mut len,
        )
    };
    (rc == 0).then_some(b)
}

/// What each of `peers` may have with a box whose process may open `nofile`
/// descriptors: the splits those leave room for beside the spare ones,
/// shared alike, are its splits and legs, four fifths of them its splits
/// ([`SHARE_MIN`] at least, [`BEYOND_MIN`] fewer); or the `share` set, and a
/// quarter of it ([`BEYOND_MIN`] at least) beyond. (Whatever is set, no new
/// split begins once the descriptors run short: [`Splitter::short_of_fds`].)
fn limits(nofile: u64, peers: usize, share: Option<u32>) -> Limits {
    if let Some(n) = share {
        let share = usize::try_from(n).unwrap_or(usize::MAX);
        return Limits {
            share,
            legs: share.saturating_add((share / 4).max(BEYOND_MIN)),
        };
    }
    let splits = nofile.saturating_sub(FDS_SPARE) / FDS_PER_SPLIT;
    let each = splits / u64::try_from(peers.max(1)).unwrap_or(u64::MAX);
    let legs = usize::try_from(each)
        .unwrap_or(usize::MAX)
        .max(SHARE_MIN + BEYOND_MIN);
    Limits {
        share: legs - (legs / 5).max(BEYOND_MIN),
        legs,
    }
}

/// The descriptors this process may open: as many as the box lets it (6
/// per split). How many that is (unknown: unlimited).
#[allow(unsafe_code)]
pub(super) fn raise_nofile() -> u64 {
    let mut r = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: a struct that lives for the call.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut r) } != 0 {
        return u64::MAX;
    }
    if r.rlim_cur < r.rlim_max {
        let raised = libc::rlimit {
            rlim_cur: r.rlim_max,
            rlim_max: r.rlim_max,
        };
        // SAFETY: as above.
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const raised) } == 0 {
            r = raised;
        }
    }
    r.rlim_cur
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_log_says_bytes_and_mib() {
        assert_eq!(bytes(5), "5 bytes");
        assert_eq!(bytes(64 << 20), "64.0 MiB");
        assert_eq!(bytes(3 << 19), "1.5 MiB");
    }

    /// A peer that refused its splits takes none for 30 s; one that started
    /// again meanwhile takes them as soon as it answers.
    #[test]
    fn a_peer_that_is_back_takes_splits_at_once() {
        let start = Instant::now();
        let at = |s| start + Duration::from_secs(s);
        let until = at(100) + TRIP_FOR;
        assert!(trips(until, None, at(101)));
        assert!(!trips(until, None, until));
        // It answered all along, or was back before: it refuses as it runs.
        assert!(trips(until, Some(at(50)), at(101)));
        assert!(trips(until, Some(at(100)), at(101)));
        assert!(!trips(until, Some(at(103)), at(103)));
    }

    /// Three in a row, whatever they were; whether the peer answered one of
    /// them stays known.
    #[test]
    fn three_refusals_in_a_row_make_the_peer_wait() {
        use Went::{Refused, Through, Unanswered};
        let now = Instant::now();
        let until = |went: &[Went]| {
            let mut r = Refusals::default();
            let tripped: Vec<bool> = went.iter().map(|w| r.add(*w, now)).collect();
            assert_eq!(tripped.contains(&true), r.until.is_some());
            r.until
        };
        let end = now + TRIP_FOR;
        assert_eq!(until(&[Unanswered; 3]), Some((end, false)));
        assert_eq!(until(&[Refused; 3]), Some((end, true)));
        assert_eq!(until(&[Refused, Unanswered, Unanswered]), Some((end, true)));
        assert_eq!(until(&[Refused, Refused, Through, Refused]), None);
        assert_eq!(
            until(&[Refused, Through, Unanswered, Unanswered, Unanswered]),
            Some((end, false))
        );
        assert_eq!(
            until(&[Refused, Refused, Refused, Unanswered, Unanswered]),
            Some((end, true))
        );
    }

    /// The descriptors beside the spare ones, by the splits they make,
    /// shared alike among the peers; 64 splits each at least, and room
    /// beyond them for the warm legs and for what comes at once.
    #[test]
    fn each_peer_has_its_share_of_the_descriptors() {
        let nofile = 1 << 20;
        let splits = usize::try_from((nofile - FDS_SPARE) / FDS_PER_SPLIT).unwrap();
        let auto = |nofile, peers| limits(nofile, peers, None);
        assert_eq!(auto(nofile, 1).legs, splits);
        assert_eq!(auto(nofile, 1).share, splits - splits / 5);
        assert_eq!(auto(nofile, 4).legs, splits / 4);
        assert_eq!(auto(nofile, 0), auto(nofile, 1));
        let least = Limits {
            share: SHARE_MIN,
            legs: SHARE_MIN + BEYOND_MIN,
        };
        assert_eq!(auto(1024, 1), least);
        assert_eq!(auto(1024, 3), least);
        assert_eq!(auto(100, 1), least, "fewer than the spare ones");
        // A number of the user's holds for each peer, however many there are.
        let set = |share, legs| Limits { share, legs };
        assert_eq!(limits(nofile, 4, Some(16)), set(16, 80));
        assert_eq!(limits(1024, 3, Some(500)), set(500, 625));
        // The warm legs alone never fill it, nor do they and a share of
        // splits, whatever the numbers.
        for (nofile, peers, n) in [(1024, 9, None), (1 << 19, 64, None), (1024, 1, Some(16))] {
            let l = limits(nofile, peers, n);
            assert!(l.share + 2 * relay::POOL_MAX + 40 <= l.legs, "{l:?}");
        }
    }

    /// A split counts for its peer from its start until it ends, however it
    /// ends.
    #[test]
    fn the_splits_with_a_peer_count_until_they_end() {
        let loads = Loads::default();
        let [a, b] = [Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2)];
        let with = |peer| lock(&loads).get(&peer).copied().unwrap_or(0);
        let first = Load::new(&loads, a);
        let second = Load::new(&loads, a);
        let other = Load::new(&loads, b);
        assert_eq!((with(a), with(b)), (2, 1));
        drop(first);
        drop(other);
        assert_eq!((with(a), with(b)), (1, 0));
        drop(second);
        assert!(lock(&loads).is_empty());
    }

    /// The accept of a listener that goes (dropped) ends its task.
    #[tokio::test]
    async fn an_accept_that_goes_ends_its_task() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let listener = Arc::new(OwnedFd::from(listener));
        let held = Arc::new(());
        let task = {
            let held = held.clone();
            tokio::spawn(async move {
                let _held = held;
                std::future::pending::<()>().await;
            })
        };
        tokio::task::yield_now().await;
        drop(Accept { listener, task });
        for _ in 0..100 {
            if Arc::strong_count(&held) == 1 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(Arc::strong_count(&held), 1, "the task ended");
    }

    /// A device whose connection the other box's restart reset may connect
    /// again from the same port unsplit: the server's side takes the
    /// answers of the server no longer than the reset needs.
    #[test]
    fn the_entries_of_a_reset_split_go_early_at_the_servers_side() {
        let reset = How::Reset("leg", libc::ECONNRESET);
        for how in [&reset, &How::Dropped] {
            assert_eq!(linger(Side::Server, how), FAIL_LINGER);
            assert_eq!(linger(Side::Device, how), LINGER);
        }
        assert_eq!(linger(Side::Server, &How::Closed), LINGER);
    }

    /// Accepts that fail for lack of descriptors leave the connections in
    /// the queue: they are taken once descriptors are free, without a new
    /// connection to wake the listener.
    #[tokio::test]
    async fn the_queue_is_taken_after_accepts_that_failed() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.set_nonblocking(true).unwrap();
        let at = l.local_addr().unwrap();
        let _a = std::net::TcpStream::connect(at).unwrap();
        let _b = std::net::TcpStream::connect(at).unwrap();
        let fd = watch(Arc::new(OwnedFd::from(l))).unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let failures = Arc::new(AtomicU32::new(0));
        let f = failures.clone();
        let task = tokio::spawn(async move {
            accept_all(
                &fd,
                |l| {
                    if f.load(Ordering::Relaxed) < 3 {
                        Err(std::io::Error::from_raw_os_error(libc::EMFILE))
                    } else {
                        accept4(l)
                    }
                },
                |c| {
                    let _ = tx.send(c);
                },
                |_| {
                    f.fetch_add(1, Ordering::Relaxed);
                },
            )
            .await
        });
        for _ in 0..2 {
            let taken = timeout(Duration::from_secs(5), rx.recv()).await;
            assert!(
                matches!(taken, Ok(Some(_))),
                "a queued connection stayed in the queue"
            );
        }
        assert_eq!(failures.load(Ordering::Relaxed), 3);
        task.abort();
    }

    /// A socket that does not listen ends the accepts (no retries).
    #[tokio::test]
    #[allow(unsafe_code)]
    async fn a_socket_that_does_not_listen_ends_the_accepts() {
        // SAFETY: no pointers; the descriptor is checked and owned below.
        let raw = unsafe {
            libc::socket(
                libc::AF_INET,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        assert!(raw >= 0, "{}", std::io::Error::last_os_error());
        // SAFETY: just opened, owned by nobody else.
        let fd = watch(Arc::new(unsafe { OwnedFd::from_raw_fd(raw) })).unwrap();
        let failed = AtomicU32::new(0);
        let e = timeout(
            Duration::from_secs(5),
            accept_all(&fd, accept4, drop, |_| {
                failed.fetch_add(1, Ordering::Relaxed);
            }),
        )
        .await
        .expect("the accepts went on");
        assert_eq!(e.raw_os_error(), Some(libc::EINVAL));
        assert_eq!(failed.load(Ordering::Relaxed), 0);
    }
}
