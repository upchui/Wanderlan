//! The pacer of the tunnels, in the daemon: one thread for every tunnel of
//! the box, which reads what the programs of each tunnel count, decides
//! how much the tunnel may have in flight and tells the programs (the
//! daemon side of the prototype of the controller, `ctl3.py`; the maps and
//! their layouts are in [`wanderlan_core::sys::pacer`]).
//!
//! Every 100 ms the thread reads the counters of each tunnel and the cut of
//! its last probe, keeps its estimators ([`estimate`]), runs the law of the
//! tunnel ([`law`]) and writes the control of the tunnel once, the whole
//! value: [`CF_ON`] where the law acts (the programs rewrite the windows of
//! the connections, and with [`CF_PACE`], where wanderlan's fq is the root
//! qdisc of the tunnel, write departure times), else [`CF_MEASURE`]; the
//! window, the phase and its generation, the cut of the probe, the rates
//! of the pacing, a lease of 3 s, the next epoch and the bias of its sum in
//! flight. The programs count and act only while that lease lasts: a
//! daemon that hangs or is killed leaves no tunnel steered for long. A
//! tunnel without TCP for a second is read and written once a second (the
//! lease outlasts that), and fully again as soon as TCP moves.
//!
//! The law starts with the first connection through the tunnel, from the
//! last edge of the tunnel where that is under an hour old (the seeds,
//! kept in a file over a restart), else from the speed test. It only
//! measures where the loss budget is `off`, where `shape` is set (the
//! shaper paces the tunnel), while a speed test runs, and where it stepped
//! aside: a tunnel in a LAN (its least round trip under 2 ms) without loss
//! over its budget or a queue for 10 min is only counted (DESIGN 1.7), and
//! acts again at the next loss over it or the next queue. The law of any
//! other tunnel acts as long as it runs (`TickIn::stay`): its fq stays,
//! and the next transfer leaves paced, under the window the law kept.
//! While the law acts, the tunnel asks for wanderlan's fq with the limits
//! the law needs ([`pacer_fq`]): from its first connection on, but for a
//! tunnel in a LAN, which asks only where it lost more than its budget
//! within the last 10 min (DESIGN 1.7). The reconcile of its network puts
//! it in place, and the next feed says it is there (until then, for 5 s
//! at most, and for three round trips after the departure times began, a
//! loss of a device's slow start sets no edge: what left before them is
//! lost and sent again within those; `TickIn::pace_soon`). Then the
//! programs write departure times as long as the law acts (PACE is never
//! taken from under a queue in fq: a frame without a time would pass
//! those of its connection that wait); when the law stops acting (a
//! tunnel in a LAN that steps aside), PACE stays through the drain, and
//! the wish is withdrawn once what waits in fq with a time is gone (the
//! latest time the programs wrote until then has passed, and the deadline
//! of their drain). Without fq (a tunnel in a LAN without loss over the
//! budget lately, no `sch_fq`, a root qdisc of someone else) the law sets
//! the windows only.
//!
//! Every 5 s, right after a tick, the thread reads all connections at once
//! and corrects the sum in flight of each tunnel and lane by what
//! evictions took from it and what connections that send no more still
//! count in it ([`STALE_NS`]: the bias), forgets the entries of interfaces
//! that are no tunnel any more and reads the TCP congestion control of the
//! box again.
//! Every 5 min a thread of its own writes the seeds into their file (two
//! fsyncs can take longer on an SD card than the lease lasts).
//!
//! The networks feed it their tunnels after each reconcile ([`Pacer::feed`]),
//! the status reads what it measured and decided ([`Pacer::status`], made
//! anew once a second and when the tunnels change);
//! neither waits for a map call, and nothing of it runs on the runtime. A
//! tunnel made anew (a new index of its interface) starts afresh; one gone
//! from the feed is forgotten. At the stop the thread clears ON and the
//! measuring of every tunnel, waits until nothing waits in fq with a
//! departure time, and keeps the edges of the tunnels for the next start.

mod estimate;
mod lanes;
mod law;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tracing::{debug, info, warn};
use wanderlan_core::api::{PacerLaneStatus, PacerStatus};
use wanderlan_core::config::LossBudget;
use wanderlan_core::sys::pacer::{
    CF_CUT, CF_MEASURE, CF_ON, CF_PACE, Conn, CtlLane, FlyLane, LANES_MAX, PH_MEASURE, PacerMaps,
    TUN_MAP_SIZE, TunCtl, TunStat, missing, monotonic_ns,
};
use wanderlan_core::sys::pacer_fq;
use wanderlan_core::sys::shape::FqOptions;

use self::estimate::{Class, Estimates, Estimator};
use self::lanes::{Coord, LaneIn, LaneLoad, Turn, fill, holds};
use self::law::{Law, Params, Phase, Rng, Start, TickIn, TickOut};

/// The tick (ns).
const TICK_NS: u64 = 100_000_000;
/// Ticks in a second.
const TICKS_PER_SECOND: u32 = 10;
/// How long the programs count after a write (ns).
const LEASE_NS: u64 = 3_000_000_000;
/// How often all connections are read (ns).
const RECONCILE_NS: u64 = 5_000_000_000;
/// A connection that sent no segment for this long (ns: no new data, no
/// retransmission, no FIN) counts nothing in flight at the reconcile
/// ([`counted`]): it is gone or waits out a retransmission timeout, and
/// what it had in flight left the network. Its entry stays, its next
/// segment counts it again. One that ended without the box seeing it (its
/// RST lost on a congested line, a device gone without a word) kept its
/// bytes in the sums of its tunnel and its lane until its entry was
/// evicted, which on a box with few connections is never: every new
/// connection on that lane got the least allowance, 2 segments.
const STALE_NS: u64 = 3_000_000_000;
/// A tunnel without TCP for this many ticks is read once a second.
const IDLE_TICKS: u32 = 10;
/// A tick this late puts the lease at risk (ns).
const LATE_NS: u64 = 1_000_000_000;
/// A fence that takes this long is logged ([`Core::fence`]).
const FENCE_SLOW: Duration = Duration::from_millis(50);
/// The window of the rate and the connections the status shows (ns).
const SECOND_NS: u64 = 1_000_000_000;
/// How long the least round trip a lane keeps stands against higher ones
/// (ns, [`Lane::rtt`]).
const LANE_RTT_NS: u64 = 600_000_000_000;
/// The window of the lag the status shows (ns).
const LAG_WINDOW_NS: u64 = 60_000_000_000;
/// How often the log has a line of each tunnel (debug, ns).
const DEBUG_EVERY_NS: u64 = 10_000_000_000;
/// The lead limit at the cap without a law (s): 2 R within these.
const LEAD_LO: f64 = 0.020;
const LEAD_HI: f64 = 0.200;
/// The lead limit while ramping without a law (s).
const LEAD_RAMP: f64 = 0.003;
/// How long a cap holds without a law (s).
const HOLD: f64 = 1.0;
/// The MSS of a tunnel whose MSS clamping is not known.
pub const MSS_DEFAULT: u32 = 1448;
/// How often the seeds are written while laws run (ns): a daemon that is
/// killed loses at most this much of them.
const SEEDS_EVERY_NS: u64 = 300_000_000_000;
/// What fq's limits grow by at least: each change is a reconcile.
const FQ_LIMIT_STEP: u32 = 10_000;
const FQ_FLOW_STEP: u32 = 1_000;
/// The tunnel's window over a lane busy alone is this many segments
/// beyond the room the lane's window leaves: the lane's binds its
/// connections, not the tunnel's on a tie (or through the noise of the sums
/// and their biases), whose BPF cut would hold them.
const ALONE_SLACK: f64 = 8.0;
/// A tunnel whose least round trip is under this (s) is one in a LAN:
/// fq paces it only within 10 min of a loss over its budget, and its law
/// steps aside without loss over it or a queue (DESIGN 1.7). Any other is
/// paced while its law runs, and its law does not step aside.
const LAN_RTT: f64 = 0.002;
/// How long the law waits for the fq its tunnel asked for, at most (ns):
/// meanwhile a loss of a device's slow start sets no edge (the reconcile
/// puts fq in place within about a second).
const PACE_WAIT_NS: u64 = 5_000_000_000;
/// ... and for how many round trips after the programs began to write
/// departure times: what left before them in bursts is dropped on the
/// way, seen lost a round trip later (the SACKs of what came after it),
/// and sent again over about one more (the recovery spreads it over a
/// round); one more for RACK's wait for reordering and a queue that grew
/// meanwhile.
const PACE_SETTLE_RTTS: f64 = 3.0;

/// A tunnel the pacer measures, as its network feeds it.
#[derive(Debug, Clone, PartialEq)]
pub struct PacerTunnel {
    /// Its interface.
    pub device: String,
    /// The index of the interface (another one: it was made anew).
    pub ifindex: u32,
    /// How the site at its other end is called (for the log).
    pub peer: String,
    /// Its loss budget.
    pub budget: LossBudget,
    /// The MSS of its TCP (the MSS clamping of the tunnel).
    pub mss: u32,
    /// The rate of its line from the speed test (bytes of TCP payload per
    /// second), if it was measured.
    pub line: Option<f64>,
    /// The round trip of its probes (s), if they are answered.
    pub rtt: Option<f64>,
    /// Its shaper is set (`shape`): the shaper paces it, the law only
    /// measures.
    pub shaped: bool,
    /// A speed test runs through it: the law only measures meanwhile.
    pub testing: bool,
    /// wanderlan's fq is its root qdisc: departure times may be written.
    pub paced: bool,
    /// Why wanderlan's fq cannot be its root qdisc (no `sch_fq`, a root
    /// qdisc of someone else).
    pub unpaced: Option<String>,
    /// Its WireGuard lanes, lane 0 first (empty, or one: none; its programs
    /// then have no lane code).
    pub lanes: Vec<LaneFeed>,
}

/// A WireGuard lane of a tunnel, as its network feeds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LaneFeed {
    /// The lane (0: the network's own WireGuard device).
    pub lane: u8,
    /// Its UDP port on the wire at the lane client (0: lane 0, or the lane
    /// server, which knows none).
    pub port: u16,
    /// It takes new flows.
    pub live: bool,
}

/// Days a lane's seed by its port on the wire is kept ([`lane_key`]).
const LANE_SEED_DAYS: f64 = 2.0;

/// The key of a lane's seed among those of the tunnels: `<interface>/<lane>`
/// and its port on the wire where it has one (`@<port>`): a lane given
/// another port is another path, and starts from no seed of the old.
fn lane_key(device: &str, lane: LaneFeed) -> String {
    if lane.port == 0 {
        format!("{device}/{}", lane.lane)
    } else {
        format!("{device}/{}@{}", lane.lane, lane.port)
    }
}

/// The seed of the law of a tunnel: its last edge, as kept over a restart
/// (`{"w_hi", "bhat", "t"}` per tunnel, as the prototype keeps them).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
struct Seed {
    /// The edge (`W_hi`, bytes).
    w_hi: f64,
    /// The bandwidth then (bytes/s).
    bhat: f64,
    /// When the law measured it (s since 1970; older versions wrote the
    /// time of each save, so that a seed never aged out).
    t: f64,
}

impl Seed {
    /// It is worth a start at `mss` ([`Law::seed_ok`]): older versions
    /// also kept the edge of a near-idle tunnel (0.98 x 4 MSS, at a
    /// bandwidth of 0 or a few bytes per second).
    fn usable(&self, mss: u32, params: &Params) -> bool {
        Law::seed_ok(params, f64::from(mss), self.w_hi, self.bhat)
    }
}

/// The seeds of the tunnels in `path`, by interface (none where it cannot
/// be read).
fn read_seeds(path: &Path) -> BTreeMap<String, Seed> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

/// Writes the seeds `text` into `path`: whether that went (where not, the
/// log says why).
fn write_seeds(path: &Path, text: &str) -> bool {
    match crate::files::write_atomic(path, text) {
        Ok(()) => true,
        Err(e) => {
            warn!(
                "The pacer cannot keep the edges of the tunnels in {}: {e:#}",
                path.display()
            );
            false
        }
    }
}

/// The time of the wall clock (s since 1970).
fn unix_now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

/// The params of the law as the daemon runs it: the prototype's, with
/// stepping aside on (DESIGN 1.7).
fn params() -> Params {
    Params {
        step_aside: true,
        ..Params::default()
    }
}

/// The loss budget as a share (`None`: `off`).
fn budget_share(budget: LossBudget) -> Option<f64> {
    budget.percent().map(|percent| percent / 100.0)
}

/// The tunnels of the networks, and how often they changed.
#[derive(Debug, Default)]
struct Feed {
    networks: BTreeMap<String, Vec<PacerTunnel>>,
    generation: u64,
}

/// What the pacer measured, by interface.
type Shown = BTreeMap<String, PacerStatus>;

/// The pacer of the box: the handle of its thread.
#[derive(Debug, Clone)]
pub struct Pacer {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    feed: Arc<Mutex<Feed>>,
    /// Swapped once per tick.
    shown: Arc<RwLock<Shown>>,
    /// Why it measures nothing at all (no maps, no thread).
    error: Option<String>,
    /// How to stop the thread, and the thread, until it is stopped.
    thread: Mutex<Option<(mpsc::Sender<()>, JoinHandle<()>)>>,
}

/// Starts the thread of the pacer with the maps of the process (or without
/// any: why there are none), and the file of the seeds of the laws.
pub fn spawn(maps: Result<Arc<dyn PacerMaps>, String>, seeds: Option<PathBuf>) -> Pacer {
    let feed = Arc::new(Mutex::new(Feed::default()));
    let shown = Arc::new(RwLock::new(Shown::new()));
    let (error, thread) = match maps {
        Err(why) => (Some(format!("no maps for the measuring: {why}")), None),
        Ok(maps) => {
            let (stop, stopped) = mpsc::channel();
            let mut core = Core::new(maps, crate::congestion::current);
            if let Some(path) = seeds {
                core.seeds = read_seeds(&path);
                core.seeds_kept = core.seeds.clone();
                core.seeds_path = Some(path);
            }
            let (feed, shown) = (feed.clone(), shown.clone());
            match std::thread::Builder::new()
                .name("pacer".into())
                .spawn(move || run(core, &feed, &shown, &stopped))
            {
                Ok(handle) => (None, Some((stop, handle))),
                Err(e) => (Some(format!("its thread did not start: {e}")), None),
            }
        }
    };
    if let Some(why) = &error {
        warn!("The pacer measures no tunnel: {why}");
    }
    Pacer {
        inner: Arc::new(Inner {
            feed,
            shown,
            error,
            thread: Mutex::new(thread),
        }),
    }
}

impl Pacer {
    /// The tunnels of network `network` are `tunnels` (none: it has none
    /// any more), after each of its reconciles.
    pub fn feed(&self, network: &str, tunnels: Vec<PacerTunnel>) {
        let mut feed = self
            .inner
            .feed
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let same = feed
            .networks
            .get(network)
            .map_or(tunnels.is_empty(), |old| *old == tunnels);
        if same {
            return;
        }
        if tunnels.is_empty() {
            feed.networks.remove(network);
        } else {
            feed.networks.insert(network.to_string(), tunnels);
        }
        feed.generation += 1;
    }

    /// What it measured in the tunnel of interface `device` (`None`: it does
    /// not measure it yet).
    pub fn status(&self, device: &str) -> Option<PacerStatus> {
        if let Some(why) = &self.inner.error {
            return Some(PacerStatus {
                note: Some(why.clone()),
                ..PacerStatus::default()
            });
        }
        self.inner
            .shown
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(device)
            .cloned()
    }

    /// Stops the thread: it clears ON and the measuring of every tunnel,
    /// waits until what waits in fq left, keeps the seeds and ends. Its
    /// handle, to wait for that (`None`: none runs).
    pub fn stop(&self) -> Option<JoinHandle<()>> {
        let (stop, handle) = self
            .inner
            .thread
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()?;
        let _ = stop.send(());
        Some(handle)
    }
}

/// The thread: a tick every 100 ms until the stop, the reconcile every 5 s
/// right after a tick, then the stop of every tunnel.
fn run(mut core: Core, feed: &Mutex<Feed>, shown: &RwLock<Shown>, stop: &mpsc::Receiver<()>) {
    let mut generation = None;
    let mut due = monotonic_ns();
    let mut reconcile_due = due.saturating_add(RECONCILE_NS);
    // The status is made anew once a second, and when the tunnels change.
    let mut shown_at: Option<u64> = None;
    loop {
        let wait = due.saturating_sub(monotonic_ns());
        let stopped = if wait > 0 {
            !matches!(
                stop.recv_timeout(Duration::from_nanos(wait)),
                Err(mpsc::RecvTimeoutError::Timeout)
            )
        } else {
            !matches!(stop.try_recv(), Err(mpsc::TryRecvError::Empty))
        };
        if stopped {
            break;
        }
        let now = monotonic_ns();
        let (lag, next) = schedule(due, now);
        due = next;
        // (The lock only for the copy: no map call under it.)
        let networks = {
            let feed = feed.lock().unwrap_or_else(PoisonError::into_inner);
            (generation != Some(feed.generation)).then(|| {
                generation = Some(feed.generation);
                feed.networks.clone()
            })
        };
        let followed = networks.is_some();
        if let Some(networks) = networks {
            core.follow(&networks);
        }
        core.tick(now, lag);
        if now >= reconcile_due {
            core.reconcile(now);
            core.save_seeds(Some(now));
            reconcile_due = now.saturating_add(RECONCILE_NS);
        }
        if followed || shown_at.is_none_or(|at| now.saturating_sub(at) >= SECOND_NS) {
            let status = core.status();
            *shown.write().unwrap_or_else(PoisonError::into_inner) = status;
            shown_at = Some(now);
        }
    }
    core.stop(monotonic_ns());
}

/// The tick due at `due` runs at `now`: how late it is, and when the next
/// one is due. Ticks missed are skipped, never caught up in a burst.
fn schedule(due: u64, now: u64) -> (u64, u64) {
    let lag = now.saturating_sub(due);
    let next = if lag > TICK_NS { now } else { due };
    (lag, next.saturating_add(TICK_NS))
}

/// What the thread keeps (the clock is passed in: the tests have their
/// own).
#[derive(Debug)]
struct Core {
    maps: Arc<dyn PacerMaps>,
    /// Reads the TCP congestion control of the box.
    read_cc: fn() -> String,
    /// ... as read last.
    box_cc: String,
    /// The tunnels it measures, by interface.
    tunnels: BTreeMap<String, Tunnel>,
    /// The lags of the ticks of the last minute (when, how late; ns).
    lags: VecDeque<(u64, u64)>,
    /// How long the last reconcile took (ms).
    reconcile_ms: Option<f64>,
    /// Why the last one could not read the connections (logged once).
    reconcile_error: Option<String>,
    /// The params of the laws.
    params: Params,
    /// The seeds of the laws by interface, the file they are kept in, and
    /// when they were written last (ns).
    seeds: BTreeMap<String, Seed>,
    seeds_path: Option<PathBuf>,
    seeds_at: u64,
    /// The seeds as their file has them (or will, once the write in flight
    /// is done).
    seeds_kept: BTreeMap<String, Seed>,
    /// The write of the seeds in flight, on a thread of its own: whether it
    /// went.
    seeds_writing: Option<JoinHandle<bool>>,
    /// Why the last fence did not wait for the programs (logged when it
    /// changes).
    fence_note: Option<String>,
    /// When a slow fence was logged last (`Instant`; at most once a minute).
    fence_slow_said: Option<Instant>,
}

impl Core {
    fn new(maps: Arc<dyn PacerMaps>, read_cc: fn() -> String) -> Self {
        Self {
            maps,
            read_cc,
            box_cc: read_cc(),
            tunnels: BTreeMap::new(),
            lags: VecDeque::new(),
            reconcile_ms: None,
            reconcile_error: None,
            params: params(),
            seeds: BTreeMap::new(),
            seeds_path: None,
            seeds_at: 0,
            seeds_kept: BTreeMap::new(),
            seeds_writing: None,
            fence_note: None,
            fence_slow_said: None,
        }
    }

    /// The tunnels are those of `networks` now: one gone is forgotten (its
    /// entries go, and its wish for fq), one made anew starts afresh.
    fn follow(&mut self, networks: &BTreeMap<String, Vec<PacerTunnel>>) {
        let wanted: BTreeMap<&str, (&str, &PacerTunnel)> = networks
            .iter()
            .flat_map(|(network, tunnels)| {
                tunnels
                    .iter()
                    .map(move |t| (t.device.as_str(), (network.as_str(), t)))
            })
            .collect();
        let gone: Vec<String> = self
            .tunnels
            .keys()
            .filter(|device| !wanted.contains_key(device.as_str()))
            .cloned()
            .collect();
        for device in gone {
            if let Some(tunnel) = self.tunnels.remove(&device) {
                info!(
                    "The pacer no longer measures {device} (the tunnel to \"{}\")",
                    tunnel.spec.peer
                );
                pacer_fq::set(&tunnel.network, &device, None);
                self.keep_seed(&device, &tunnel);
                self.forget(tunnel.spec.ifindex);
            }
        }
        for (device, (network, spec)) in wanted {
            let seed = self.seed_of(device, spec.mss);
            match self.tunnels.get_mut(device) {
                Some(tunnel) if tunnel.spec.ifindex == spec.ifindex => {
                    tunnel.spec = spec.clone();
                    tunnel.follow_lanes(&mut self.seeds, &self.params);
                }
                Some(tunnel) => {
                    // What the programs keep of the old interface goes; its
                    // connections age out of the map.
                    let old = tunnel.spec.ifindex;
                    let seed = tunnel.seed().or(seed);
                    pacer_fq::set(&tunnel.network, device, None);
                    *tunnel = Tunnel::new(spec.clone(), network, seed);
                    tunnel.follow_lanes(&mut self.seeds, &self.params);
                    debug!(
                        "pacer: {device} was made anew (index {old}, now {})",
                        spec.ifindex
                    );
                    self.forget(old);
                }
                None => {
                    info!(
                        "The pacer measures {device} (the tunnel to \"{}\")",
                        spec.peer
                    );
                    let mut tunnel = Tunnel::new(spec.clone(), network, seed);
                    tunnel.follow_lanes(&mut self.seeds, &self.params);
                    self.tunnels.insert(device.to_string(), tunnel);
                }
            }
        }
    }

    /// The seed kept for `device` where it is worth a start at `mss`; one
    /// that is not goes (from the file too, at its next write).
    fn seed_of(&mut self, device: &str, mss: u32) -> Option<Seed> {
        let seed = self.seeds.get(device).copied()?;
        if seed.usable(mss, &self.params) {
            return Some(seed);
        }
        self.seeds.remove(device);
        None
    }

    /// The seed of the law of `tunnel` (interface `device`), for its next
    /// law.
    fn keep_seed(&mut self, device: &str, tunnel: &Tunnel) {
        if let Some(seed) = tunnel.seed() {
            self.seeds.insert(device.to_string(), seed);
        }
        for lane in &tunnel.lanes {
            if let Some(seed) = lane.seed() {
                self.seeds.insert(lane_key(device, lane.feed), seed);
            }
        }
    }

    /// Writes the seeds of the tunnels into their file where they changed:
    /// at most every [`SEEDS_EVERY_NS`] on a thread of its own, at the stop
    /// (`now`: `None`) here, after the write in flight. A write ends with
    /// two fsyncs, which can take seconds on an SD card: longer than the
    /// lease of the tunnels, so the ticks never wait for one.
    fn save_seeds(&mut self, now: Option<u64>) {
        // The write in flight, once it is done (the stop waits for it: both
        // use one temporary file); where it failed, the next one writes
        // the seeds again. None begins before.
        if let Some(writing) = self
            .seeds_writing
            .take_if(|writing| now.is_none() || writing.is_finished())
            && !writing.join().unwrap_or(false)
        {
            self.seeds_kept.clear();
        }
        if self.seeds_writing.is_some() {
            return;
        }
        if let Some(now) = now {
            if now.saturating_sub(self.seeds_at) < SEEDS_EVERY_NS {
                return;
            }
            self.seeds_at = now;
        }
        for (device, tunnel) in &self.tunnels {
            if let Some(seed) = tunnel.seed() {
                self.seeds.insert(device.clone(), seed);
            }
            for lane in &tunnel.lanes {
                if let Some(seed) = lane.seed() {
                    self.seeds.insert(lane_key(device, lane.feed), seed);
                }
            }
        }
        // A lane's seed by its port on the wire goes after two days: its
        // port has long been chosen anew (each new one a key of its own).
        let now_s = unix_now();
        self.seeds
            .retain(|key, seed| !key.contains('@') || now_s - seed.t <= LANE_SEED_DAYS * 86_400.0);
        let Some(path) = self.seeds_path.clone() else {
            return;
        };
        if self.seeds == self.seeds_kept {
            return;
        }
        let text = match serde_json::to_string_pretty(&self.seeds) {
            Ok(text) => text,
            Err(e) => {
                warn!("The pacer cannot keep the edges of the tunnels: {e}");
                return;
            }
        };
        self.seeds_kept = self.seeds.clone();
        if now.is_none() {
            write_seeds(&path, &text);
            return;
        }
        let spawned = std::thread::Builder::new()
            .name("pacer-seeds".into())
            .spawn(move || write_seeds(&path, &text));
        match spawned {
            Ok(writing) => self.seeds_writing = Some(writing),
            Err(e) => {
                warn!(
                    "The pacer cannot keep the edges of the tunnels: no thread to write them: {e}"
                );
                self.seeds_kept.clear();
            }
        }
    }

    /// The entries of interface `ifindex` go (where that fails, the next
    /// reconcile tries again: a stray).
    fn forget(&self, ifindex: u32) {
        if let Err(e) = self.maps.forget(ifindex) {
            debug!("pacer: {e}");
        }
    }

    /// One tick at `now`, `lag` late (ns).
    fn tick(&mut self, now: u64, lag: u64) {
        while self
            .lags
            .front()
            .is_some_and(|(at, _)| at.saturating_add(LAG_WINDOW_NS) < now)
        {
            self.lags.pop_front();
        }
        self.lags.push_back((now, lag));
        if lag > LATE_NS {
            warn!(
                "The pacer's tick came {} ms late: the lease of the measuring of the tunnels ({} s) is at risk",
                lag / 1_000_000,
                LEASE_NS / 1_000_000_000
            );
        }
        let lag_ms = self.lag_ms();
        // More than the maps hold: the tunnels beyond have no entries.
        let crowded = self.tunnels.len() > TUN_MAP_SIZE as usize;
        for (device, tunnel) in &mut self.tunnels {
            let done = tunnel
                .tick(&*self.maps, now, &self.box_cc, &self.params)
                .map_err(|e| {
                    if crowded {
                        format!("no counters: more than {TUN_MAP_SIZE} tunnels on this box")
                    } else {
                        e
                    }
                });
            tunnel.noted(device, done);
            tunnel.log(device, now, lag_ms);
        }
        self.fence();
    }

    /// After the writes of a tick: no program reads a control written
    /// before once this returns, so the next tick's write may reuse its
    /// element ([`PacerMaps::fence`]). Where the kernel refuses, a tick
    /// lies between two writes of a tunnel (a program would have to run
    /// for 100 ms to see a torn value); the log says so once. Not after a
    /// tick that wrote nothing (every tunnel idle): what the last write
    /// left is fenced.
    fn fence(&mut self) {
        let mut wrote = false;
        for tunnel in self.tunnels.values_mut() {
            wrote |= std::mem::take(&mut tunnel.wrote);
        }
        if !wrote {
            return;
        }
        let started = Instant::now();
        let fenced = self.maps.fence();
        // One RCU grace period: a few ms, more under a storm of softirqs or
        // on a kernel of HZ=100. Too long and the ticks come late (the
        // lease of the measuring is 3 s): the log says so.
        let took = started.elapsed();
        if took >= FENCE_SLOW
            && self
                .fence_slow_said
                .is_none_or(|at| at.elapsed() >= Duration::from_secs(60))
        {
            warn!(
                "The pacer waited {} ms for the programs of the tunnels after a tick (membarrier); its ticks come late if that grows",
                took.as_millis()
            );
            self.fence_slow_said = Some(Instant::now());
        }
        let note = match &fenced {
            Ok(true) => None,
            Ok(false) => Some("the kernel refuses membarrier".to_string()),
            Err(e) => Some(e.clone()),
        };
        if note != self.fence_note {
            match &note {
                Some(why) => info!(
                    "The pacer writes the control of a tunnel at most once a tick without waiting for its programs ({why})"
                ),
                None => {
                    info!("The pacer waits for the programs of the tunnels again after each tick")
                }
            }
            self.fence_note = note;
        }
    }

    /// Every 5 s (`reconcile_once` of the prototype): the sum in flight of
    /// each tunnel and lane from its connections that still send at `now`
    /// ([`counted`]), its bias from that; the entries of interfaces that
    /// are no tunnel forgotten; the TCP of the box read again.
    fn reconcile(&mut self, now: u64) {
        let started = Instant::now();
        let maps = &*self.maps;
        // (Of the blocks its programs read: a lane that went keeps what its
        // connections left in its block, and the bias would make up for
        // bytes no program counts.)
        let inflight = |t: &Tunnel| {
            maps.fly_lanes(t.spec.ifindex)
                .ok()
                .flatten()
                .map(|fly| read_sums(&fly, t.lanes_read()).0)
        };
        let before: Vec<Option<i64>> = self.tunnels.values().map(inflight).collect();
        let conns = maps.conns();
        let after: Vec<Option<i64>> = self.tunnels.values().map(inflight).collect();
        self.reconcile_ms = Some(started.elapsed().as_secs_f64() * 1e3);
        match conns {
            Ok(conns) => {
                let mut sums: BTreeMap<u32, i64> = BTreeMap::new();
                for (key, conn) in &conns {
                    let sum = sums.entry(key.ifindex).or_default();
                    *sum = sum.saturating_add(i64::from(counted(conn, now)));
                }
                let read: BTreeMap<u32, usize> = self
                    .tunnels
                    .values()
                    .map(|t| (t.spec.ifindex, t.lanes_read()))
                    .collect();
                let tunnels = self.tunnels.values_mut().zip(before.into_iter().zip(after));
                for (tunnel, sides) in tunnels {
                    // (One without counters keeps its bias.)
                    if let (Some(before), Some(after)) = sides {
                        let sum = sums.get(&tunnel.spec.ifindex).copied().unwrap_or(0);
                        tunnel.bias = bias(before, after, sum);
                    }
                }
                // Each lane's from its connections (by the lane each keeps;
                // none yet, or one beyond the lanes the programs read: lane
                // 0, as they count it), read after the connections: a
                // lane's sum moves less in between than the tunnel's.
                let mut lane_sums: BTreeMap<(u32, u8), i64> = BTreeMap::new();
                for (key, conn) in &conns {
                    let n = read.get(&key.ifindex).copied().unwrap_or(1);
                    let lane = conn.lane.saturating_sub(1);
                    let lane = if usize::from(lane) < n { lane } else { 0 };
                    let sum = lane_sums.entry((key.ifindex, lane)).or_default();
                    *sum = sum.saturating_add(i64::from(counted(conn, now)));
                }
                for tunnel in self.tunnels.values_mut() {
                    let ifindex = tunnel.spec.ifindex;
                    for lane in &mut tunnel.lanes {
                        let inflight = maps
                            .lane_stat(ifindex, u32::from(lane.feed.lane))
                            .ok()
                            .flatten()
                            .map(|s| s.inflight);
                        if let Some(inflight) = inflight {
                            let sum = lane_sums
                                .get(&(ifindex, lane.feed.lane))
                                .copied()
                                .unwrap_or(0);
                            lane.bias = bias(inflight, inflight, sum);
                        }
                    }
                }
                if self.reconcile_error.take().is_some() {
                    info!("The pacer reads the connections of the tunnels again");
                }
            }
            Err(e) => {
                if self.reconcile_error.is_none() {
                    warn!(
                        "The pacer cannot read the connections of the tunnels: {e}; their sums in flight keep their corrections"
                    );
                }
                self.reconcile_error = Some(e);
            }
        }
        match maps.interfaces() {
            Ok(found) => {
                let known: BTreeSet<u32> = self.tunnels.values().map(|t| t.spec.ifindex).collect();
                for stray in found.difference(&known) {
                    debug!("pacer: entries of interface {stray}, which is no tunnel, go");
                    self.forget(*stray);
                }
            }
            Err(e) => debug!("pacer: {e}"),
        }
        self.box_cc = (self.read_cc)();
        // Why the programs of a tunnel measure nothing, when that changes.
        let notes = missing();
        for (device, tunnel) in &mut self.tunnels {
            let why = notes.get(device);
            if why == tunnel.missing.as_ref() {
                continue;
            }
            match why {
                Some(why) => info!(
                    "The programs of {device} (the tunnel to \"{}\") measure nothing: {why}",
                    tunnel.spec.peer
                ),
                None => info!(
                    "The programs of {device} (the tunnel to \"{}\") measure again",
                    tunnel.spec.peer
                ),
            }
            tunnel.missing = why.cloned();
        }
    }

    /// The most a tick was late within the last minute (ms).
    #[allow(clippy::cast_precision_loss)]
    fn lag_ms(&self) -> f64 {
        self.lags.iter().map(|(_, lag)| *lag).max().unwrap_or(0) as f64 / 1e6
    }

    /// What it measured, by interface.
    fn status(&self) -> Shown {
        let lag_ms = self.lag_ms();
        self.tunnels
            .iter()
            .map(|(device, t)| (device.clone(), t.status(lag_ms, self.reconcile_ms)))
            .collect()
    }

    /// The stop at `now`: the programs of every tunnel act and measure no
    /// more; the thread waits until what waits in fq with a departure time
    /// left (the latest drain of a tunnel that paced, at most fq's horizon:
    /// fq holds no frame longer), then keeps the seeds.
    fn stop(&mut self, now: u64) {
        let mut cleared = 0;
        for (device, tunnel) in &mut self.tunnels {
            match tunnel.stop(&*self.maps, now) {
                Ok(()) => cleared += 1,
                Err(e) => warn!("The pacer could not stop the measuring of {device}: {e}"),
            }
        }
        if cleared > 0 {
            info!("The pacer stopped the measuring of {cleared} tunnels");
        }
        let horizon = u64::from(FqOptions::default().horizon_us).saturating_mul(1_000);
        let drain = self
            .tunnels
            .values()
            .map(|t| t.drain_end.saturating_sub(now))
            .max()
            .unwrap_or(0)
            .min(horizon);
        if drain > 0 {
            std::thread::sleep(Duration::from_nanos(drain));
        }
        self.save_seeds(None);
    }
}

/// What `conn` counts in flight at the reconcile at `now`: its bytes in
/// flight ([`Conn::in_flight`]), none where its last segment left more than
/// [`STALE_NS`] before (`last_ns`, the programs' clock, `CLOCK_MONOTONIC`
/// as `now`).
fn counted(conn: &Conn, now: u64) -> u32 {
    if now.saturating_sub(conn.last_ns) > STALE_NS {
        0
    } else {
        conn.in_flight()
    }
}

/// What the sum in flight of a tunnel has too much: the mean of the sums
/// before and after the connections were read, less what they hold now
/// (`int((before + after) / 2 - sum)` of the prototype, toward zero).
fn bias(before: i64, after: i64, sum: i64) -> i64 {
    let twice = i128::from(before) + i128::from(after) - 2 * i128::from(sum);
    let bias = twice / 2;
    i64::try_from(bias).unwrap_or(if bias < 0 { i64::MIN } else { i64::MAX })
}

/// What the law decided for the control of a tunnel (`Decision` of the
/// prototype): what its tick gives the programs.
#[derive(Debug, Clone, PartialEq)]
struct Decision {
    /// Act (the law's own: whether it may, the tunnel decides).
    on: bool,
    /// Why not.
    why_off: &'static str,
    phase: u32,
    generation: u32,
    /// The window and the share of a connection at its allowance (bytes;
    /// a fair share of 0: the window over the connections at it).
    w: u32,
    fair: u32,
    /// Growth per round across the connections (bytes).
    grow: u64,
    /// The cut of the probe is armed, after so many segments.
    cut_armed: bool,
    cut_segs: u64,
    /// The headroom.
    h: f64,
    /// What else the law says (none without a law).
    note: Option<Note>,
}

/// What a decision of the law carries besides (`Decision.note` of the
/// prototype).
#[derive(Debug, Clone, Copy, PartialEq)]
struct Note {
    /// Where the cut counts from.
    retrans_at_gen: u64,
    /// The lead limits and the hold (s).
    lead_max: f64,
    lead_ramp: f64,
    hold: f64,
    /// What fq needs: packets in all, of one flow.
    fq_limit: u32,
    fq_flow_limit: u32,
}

impl Decision {
    /// Measure only, for `why`.
    fn off(why: &'static str) -> Self {
        Self {
            on: false,
            why_off: why,
            phase: PH_MEASURE,
            generation: 0,
            w: 0,
            fair: 0,
            grow: 0,
            cut_armed: false,
            cut_segs: 0,
            h: 0.05,
            note: None,
        }
    }

    /// What the law decided in its tick `o` on the estimates `e`
    /// (`Ctl3Law.tick` of the prototype; `hi_factor` the law's).
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )]
    fn of(o: &TickOut, e: &Estimates, mss: f64, hi_factor: f64) -> Self {
        let f = e.f.max(4.0 * mss);
        Self {
            on: o.act,
            why_off: if o.act { "" } else { WHY_ASIDE },
            phase: o.phase.code(),
            generation: o.generation,
            w: o.w as u32,
            fair: o.fair as u32,
            grow: (o.grow_k * f) as u64,
            cut_armed: o.phase.probes(),
            cut_segs: o.cut_segs,
            h: 1.0 - o.h_cut / hi_factor,
            note: Some(Note {
                retrans_at_gen: o.retrans_at_gen,
                lead_max: o.lead_max,
                lead_ramp: o.lead_ramp,
                hold: o.hold,
                fq_limit: o.fq_limit,
                fq_flow_limit: o.fq_flow_limit,
            }),
        }
    }
}

/// Why a law does not act, in the status.
const WHY_ASIDE: &str = "stepped aside: no loss over the budget and no queue for 10 min";
const WHY_NO_TCP: &str = "no TCP through it yet";
/// ... where its law went with the budget off, and it is on again.
const WHY_NO_TCP_AGAIN: &str = "no TCP through it since the loss budget is on again";
const WHY_BUDGET_OFF: &str = "the loss budget is off";
const WHY_SHAPED: &str = "shape is set: the shaper paces it";
const WHY_TESTING: &str = "a speed test runs";
/// Why a law that acts sets the windows only, without fq.
const WHY_NO_LOSS: &str = "no loss over the budget within 10 min";

/// A u32 of the control from a float, as the prototype's `u32()`: toward
/// zero, within 0 and `u32::MAX`.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn u32_of(x: f64) -> u32 {
    x as u32
}

/// What the programs of a tunnel with `n` lanes (1: none) read of its
/// lanes' sums `fly`: in flight that of its first `n` blocks; the count of
/// its probe's cut with lanes the retransmissions its own window bound
/// (`retrans_tun`), else lane 0's of controlled connections.
fn read_sums(fly: &[FlyLane; LANES_MAX], n: usize) -> (i64, u64) {
    let read = &fly[..n.clamp(1, LANES_MAX)];
    let inflight = read.iter().fold(0i64, |a, l| a.wrapping_add(l.inflight));
    let retrans = if n >= 2 {
        read.iter().fold(0u64, |a, l| a.wrapping_add(l.retrans_tun))
    } else {
        fly[0].retrans_ctl
    };
    (inflight, retrans)
}

/// A number of packets as a multiple of `step` above it (fq's limits grow
/// in steps: each change is a reconcile).
fn in_steps(n: u32, step: u32) -> u32 {
    n.div_ceil(step).saturating_mul(step)
}

/// The random numbers of the probe schedule of a law: from the kernel,
/// else from the clock.
fn rng(ifindex: u32) -> Rng {
    let seed = crate::random::bytes::<8>()
        .map(u64::from_le_bytes)
        .unwrap_or_else(|_| monotonic_ns() ^ u64::from(ifindex));
    Rng::new(seed)
}

/// What the law of a tunnel is given in a tick (`tickin_from_estimates`
/// of the prototype).
#[allow(clippy::cast_precision_loss)]
fn tick_in(e: &Estimates) -> TickIn {
    let at_allow = e.at_allow.unwrap_or(if e.n_act > 0 {
        (e.n_bulk as f64 / e.n_act as f64).min(1.0)
    } else {
        0.0
    });
    TickIn {
        t: e.t,
        dt: e.dt,
        delivered: e.r * e.dt,
        inflight: e.f,
        inflight_pk: e.f_pk,
        inflight_now: e.inflight.max(0) as f64,
        rtt_sum: e.rtt_mean,
        rtt_cnt: u64::from(e.rtt_mean > 0.0),
        rtt_min: e.rtt_min,
        sent_segs: e.sent_segs,
        retrans_ctl: e.l,
        dsack_ctl: 0,
        retrans_all: e.retrans,
        dsack_all: e.dsack,
        retrans_ctl_abs: e.retrans_ctl,
        n_bulk: e.n_bulk,
        at_allow: at_allow.clamp(0.0, 1.0),
        cut_gen: e.cut.map(|c| c.generation),
        cut_inflight: e.cut.map_or(0.0, |c| c.inflight as f64),
        free: e.class == Class::Free,
        pace_soon: false,
        stay: false,
        hold: false,
        rtt_probe: 0.0,
    }
}

/// A law's state after its tick `o` at `t` (s), for the log.
fn law_state(o: &TickOut, t: f64) -> String {
    let known = |w: Option<f64>| w.map_or_else(|| "-".to_string(), |w| format!("{w:.0}"));
    format!(
        "W {:.0}, edge {}, W_lo {}, knee {}{}, h {:.2}, class {}, b {:.2}/s, probe every {:.1} s (next in {:.1} s, {} so far)",
        o.w,
        known(o.w_hi),
        known(o.w_lo),
        known(o.w_knee),
        if o.knee_test { " (testing)" } else { "" },
        o.h,
        o.class,
        o.b,
        o.interval,
        (o.t_probe - t).max(0.0),
        o.probes,
    )
}

/// The law found the edge in its tick `o` (`before`: its tick before,
/// `None` in its first): its start (STARTUP, SEEDED) ended but by stepping
/// aside (at a loss, or the senders held the seed's window), or its edge
/// moved (a probe ended at a loss or past the old edge, a cruise lost more
/// than the budget below it, a law that stepped aside lost on acting
/// again). The senders were at the line then.
fn found_edge(before: Option<&TickOut>, o: &TickOut) -> bool {
    let start = |phase: Phase| matches!(phase, Phase::Startup | Phase::Seeded);
    let ended =
        before.is_none_or(|b| start(b.phase)) && !start(o.phase) && o.phase != Phase::Measure;
    let moved = o.w_hi.is_some() && before.is_some_and(|b| b.w_hi != o.w_hi);
    ended || moved
}

/// What the log says of the hold of the ACKs of a tunnel (an experiment,
/// [`wanderlan_core::sys::win::HOLD_ENV`]).
#[derive(Debug, Default)]
struct HoldLog {
    /// The counters of the tunnel as its last tick read them.
    read: Option<TunStat>,
    /// Those of the last line, and its time (ns).
    logged: Option<(u64, TunStat)>,
}

impl HoldLog {
    /// A line every 10 s (info) where the hold did something since the last
    /// one: the frames held, how long (mean; the longest so far), the
    /// connections whose hold ended and why (a connection whose other side
    /// sends data is no bulk sender's: its hold ends at that data, mostly
    /// before it held anything).
    #[allow(clippy::cast_precision_loss)]
    fn log(&mut self, device: &str, now: u64) {
        let Some(st) = self.read else {
            return;
        };
        if self
            .logged
            .is_some_and(|(at, _)| now.saturating_sub(at) < DEBUG_EVERY_NS)
        {
            return;
        }
        let before = self.logged.map(|(_, b)| b).unwrap_or_default();
        self.logged = Some((now, st));
        let d = |f: fn(&TunStat) -> u64| f(&st).wrapping_sub(f(&before));
        let held = d(|s| s.hold_acks);
        let ended = [
            d(|s| s.hold_retrans),
            d(|s| s.hold_late),
            d(|s| s.hold_data),
            d(|s| s.hold_window),
            d(|s| s.hold_odd),
        ];
        if held == 0 && ended == [0; 5] {
            return;
        }
        let mean_ms = if held == 0 {
            0.0
        } else {
            d(|s| s.hold_us) as f64 / held as f64 / 1e3
        };
        info!(
            "ACK hold {device}: {held} frames held since the last line (mean {mean_ms:.2} ms, longest so far {:.2} ms); \
             holds ended by a retransmission {}, by a late segment {}, by data of the other side {}, by the window {}, \
             by an odd timestamp {} (in all: {} frames, {} {} {} {} {})",
            st.hold_max as f64 / 1e3,
            ended[0],
            ended[1],
            ended[2],
            ended[3],
            ended[4],
            st.hold_acks,
            st.hold_retrans,
            st.hold_late,
            st.hold_data,
            st.hold_window,
            st.hold_odd,
        );
    }
}

/// A tunnel the thread measures and steers.
#[derive(Debug)]
struct Tunnel {
    spec: PacerTunnel,
    /// Its network (whose reconcile puts its fq in place).
    network: String,
    est: Estimator,
    /// The epoch the programs use now: the one written last (the first
    /// write has 2, as in the prototype).
    epoch: u32,
    /// What the sum in flight of its programs has too much.
    bias: i64,
    /// Ticks in a row without traffic.
    idle: u32,
    /// Ticks still skipped (an idle tunnel is read once a second).
    skip: u32,
    /// It wrote its control since the last fence ([`Core::fence`]).
    wrote: bool,
    /// What its ticks of the last second told: when (ns).
    second: VecDeque<(u64, Estimates)>,
    /// TCP went through it since it is measured.
    seen: bool,
    /// Why its last map call failed (logged once; noted in the status until
    /// one passes again).
    error: Option<String>,
    /// Why its programs measure nothing, as logged last.
    missing: Option<String>,
    /// When the log had a line of it last (debug, ns).
    logged: Option<u64>,
    /// What the log says of the hold of the ACKs (an experiment).
    ack_hold: HoldLog,
    /// Its law, from its first connection while the budget is on.
    law: Option<Law>,
    /// What the law decided last, and its tick.
    d: Decision,
    out: Option<TickOut>,
    /// The generation written last, and the counter of the controlled
    /// retransmissions the cut counts from.
    generation: u32,
    retrans_at_gen: u64,
    /// The last generation of the law before (`None`: there was none): the
    /// next law goes on after it, as the programs keep the cut of a probe
    /// by its generation (one of the law before would cap the new law's
    /// window and keep its probe from being cut).
    gen_before: Option<u32>,
    /// ON as written last (`None`: nothing written yet), when it went off,
    /// and the lead limit written last (ns).
    on_prev: Option<bool>,
    off_ns: u64,
    lead_max_ns: u32,
    /// When a tick lost more than the budget last (ns): DESIGN 1.7 paces
    /// a tunnel in a LAN only within [`Params::aside_after`] of that.
    lost_at: Option<u64>,
    /// ... and whether that was within it, or the law acts on a tunnel in
    /// no LAN ([`Tunnel::wan`]), as of the last tick.
    pace_ok: bool,
    /// Departure times were written last (ON and PACE), and once that
    /// stopped, when what waits in fq with one has left (ns): the latest
    /// time the programs wrote, or the deadline of their drain (`off_ns`
    /// and the lead limit), whichever is later. Fixed when it stops (but
    /// for a larger lead limit since): the latest time as the programs
    /// keep it goes on growing under PACE with every frame, a
    /// millisecond ahead of now.
    timed: bool,
    drain_end: u64,
    /// When the departure times began, as long as they are written (ns).
    paced_at: Option<u64>,
    /// The control computed last stopped the departure times: the latest
    /// one written is read right after its write ([`Tunnel::write`]).
    drain_began: bool,
    /// What it asks of fq (`None`: nothing), and since when (ns).
    fq: Option<FqOptions>,
    fq_since: Option<u64>,
    /// The seed of its next law: its last edge.
    seed: Option<Seed>,
    /// The daemon stops.
    stopped: bool,
    /// With lanes: a law per lane beside its own (pacer/lanes.rs), the
    /// rolling second of their losses, whether its own law holds its next
    /// probe for another's, its ticks.
    lanes: Vec<Lane>,
    coord: Coord,
    hold: bool,
    /// The last second its lanes lost in was a path one: its programs do
    /// not cut its probe ([`lanes::Split::cut`]).
    path_second: bool,
    /// The lane (its place in `lanes`) busy alone over the last second
    /// ([`lanes::Split::alone`]).
    alone: Option<usize>,
    /// Its programs cut its window in a second whose losses were a
    /// lane's: its law's next tick begins a new generation
    /// ([`Law::cut_not_ours`]).
    cut_not_ours: bool,
    ticks: u64,
}

/// A WireGuard lane of a tunnel with lanes: its counters, its law (from its
/// first connection, seeded), what its law said last.
#[derive(Debug)]
struct Lane {
    feed: LaneFeed,
    est: Estimator,
    /// What its sum in flight has too much.
    bias: i64,
    law: Option<Law>,
    out: Option<TickOut>,
    /// The estimates of its last tick.
    e: Option<Estimates>,
    /// Its least round trip (s) and when it was measured (ns), for while it
    /// is quiet: the estimates forget theirs after 10 s, and the steering
    /// would take a lane that just ended a transfer for one it does not
    /// know. Not the last one before the pause: that may be a lone
    /// segment's, with the delay of its ACK in it.
    rtt: Option<(f64, u64)>,
    /// The share of the last tick's ACKs at its window, and whether its law
    /// holds its next probe.
    at_allow: f64,
    hold: bool,
    seed: Option<Seed>,
}

impl Lane {
    fn new(feed: LaneFeed, seed: Option<Seed>) -> Self {
        Self {
            feed,
            est: Estimator::default(),
            bias: 0,
            law: None,
            out: None,
            e: None,
            rtt: None,
            at_allow: 0.0,
            hold: false,
            seed,
        }
    }

    /// The seed of its next law (as [`Tunnel::seed`]).
    fn seed(&self) -> Option<Seed> {
        self.law
            .as_ref()
            .and_then(Law::seed)
            .map(|(w_hi, bhat, age)| Seed {
                w_hi,
                bhat,
                t: unix_now() - age,
            })
            .or(self.seed)
    }

    /// Takes the estimates `e` of its tick at `now`.
    fn estimated(&mut self, e: Option<Estimates>, now: u64) {
        self.e = e;
        if let Some(r) = e.map(|e| e.r_min).filter(|r| *r > 0.0)
            && self
                .rtt
                .is_none_or(|(least, at)| r <= least || now.saturating_sub(at) >= LANE_RTT_NS)
        {
            self.rtt = Some((r, now));
        }
    }

    /// Its law probes: the tunnel's window leaves it room up to its own.
    fn probes(&self) -> bool {
        self.out
            .as_ref()
            .is_some_and(|o| o.act && matches!(o.phase, Phase::Refill | Phase::Up))
    }

    /// It measured a round trip within the last 10 s.
    fn measures(&self) -> bool {
        self.e.is_some_and(|e| e.r_min > 0.0)
    }

    /// Its line in the status; with `kept` the round trip of a quiet lane
    /// is the least it measured before.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    fn status(&self, kept: bool) -> PacerLaneStatus {
        let bytes = |w: f64| w.max(0.0).round() as u64;
        let mut status = PacerLaneStatus {
            lane: self.feed.lane,
            port: (self.feed.port != 0).then_some(self.feed.port),
            ..PacerLaneStatus::default()
        };
        if let Some(o) = &self.out {
            status.phase = Some(o.phase.name().to_lowercase());
            status.window_bytes = Some(bytes(o.w));
            status.edge_bytes = o.w_hi.map(bytes);
            status.knee_bytes = o.w_knee.map(bytes);
        }
        if let Some(e) = &self.e {
            status.rate_bps = Some((e.r * 8.0).round() as u64);
            status.bandwidth_bps = (e.bhat > 0.0).then(|| (e.bhat * 8.0).round() as u64);
            status.loss_permille = Some(e.loss_60s * 1000.0);
            let least = self.rtt.filter(|_| kept).map(|(least, _)| least);
            let rtt = (e.r_min > 0.0).then_some(e.r_min).or(least);
            status.rtt_min_ms = rtt.map(|r| r * 1e3);
        }
        status
    }
}

impl Tunnel {
    fn new(spec: PacerTunnel, network: &str, seed: Option<Seed>) -> Self {
        let mut est = Estimator::default();
        est.line = spec.line;
        Self {
            spec,
            network: network.to_string(),
            est,
            epoch: 1,
            bias: 0,
            idle: 0,
            skip: 0,
            wrote: false,
            second: VecDeque::new(),
            seen: false,
            error: None,
            missing: None,
            logged: None,
            ack_hold: HoldLog::default(),
            law: None,
            d: Decision::off(WHY_NO_TCP),
            out: None,
            generation: 0,
            retrans_at_gen: 0,
            gen_before: None,
            on_prev: None,
            off_ns: 0,
            lead_max_ns: u32_of(LEAD_LO * 1e9),
            lost_at: None,
            pace_ok: false,
            timed: false,
            drain_end: 0,
            paced_at: None,
            drain_began: false,
            fq: None,
            fq_since: None,
            seed,
            stopped: false,
            lanes: Vec::new(),
            coord: Coord::default(),
            hold: false,
            path_second: false,
            alone: None,
            cut_not_ours: false,
            ticks: 0,
        }
    }

    /// Its lanes are those of its spec now (two or more: else none): one
    /// with another port on the wire is a new lane (a new path), whose law
    /// starts from its own seed in `seeds` if any; the seeds of those that
    /// go stay there.
    fn follow_lanes(&mut self, seeds: &mut BTreeMap<String, Seed>, params: &Params) {
        let want: &[LaneFeed] = if self.spec.lanes.len() >= 2 {
            &self.spec.lanes
        } else {
            &[]
        };
        let same = want
            .iter()
            .map(|f| (f.lane, f.port))
            .eq(self.lanes.iter().map(|l| (l.feed.lane, l.feed.port)));
        if same {
            for (lane, feed) in self.lanes.iter_mut().zip(want) {
                lane.feed = *feed;
            }
            return;
        }
        let mut old = std::mem::take(&mut self.lanes);
        for feed in want {
            match old
                .iter()
                .position(|l| (l.feed.lane, l.feed.port) == (feed.lane, feed.port))
            {
                Some(i) => {
                    let mut lane = old.remove(i);
                    lane.feed = *feed;
                    self.lanes.push(lane);
                }
                None => {
                    let seed = seeds
                        .get(&lane_key(&self.spec.device, *feed))
                        .copied()
                        .filter(|s| s.usable(self.spec.mss, params));
                    self.lanes.push(Lane::new(*feed, seed));
                }
            }
        }
        for lane in old {
            if let Some(seed) = lane.seed() {
                seeds.insert(lane_key(&self.spec.device, lane.feed), seed);
            }
        }
        self.coord = Coord::default();
        self.alone = None;
    }

    /// The seed for its next law: the edge its law measured, from when it
    /// measured it (its age on the law's clock), else the one kept.
    fn seed(&self) -> Option<Seed> {
        self.law
            .as_ref()
            .and_then(Law::seed)
            .map(|(w_hi, bhat, age)| Seed {
                w_hi,
                bhat,
                t: unix_now() - age,
            })
            .or(self.seed)
    }

    /// Why its law may not act whatever it decides: `shape` is set, a
    /// speed test runs (`requested_off` of the prototype).
    fn held(&self) -> Option<&'static str> {
        if self.spec.shaped {
            Some(WHY_SHAPED)
        } else if self.spec.testing {
            Some(WHY_TESTING)
        } else {
            None
        }
    }

    /// One tick (`Tunnel.tick` of the prototype): the counters and the cut
    /// read, the estimators, the law, one write of the control, what it
    /// asks of fq. Skipped while it is idle, but once a second or when TCP
    /// moved.
    fn tick(
        &mut self,
        maps: &dyn PacerMaps,
        now: u64,
        box_cc: &str,
        params: &Params,
    ) -> Result<(), String> {
        if self.skip > 0 {
            self.skip -= 1;
            if !self.skip.is_multiple_of(TICKS_PER_SECOND) {
                // TCP moved on the idle tunnel: the whole tick now. Until
                // the law sees a connection it does not act, and a transfer
                // would run up to a second without it.
                let moved = maps
                    .stat(self.spec.ifindex)?
                    .is_some_and(|st| self.est.moved(&st));
                if !moved {
                    return Ok(());
                }
                self.skip = 0;
            }
        }
        // (None until its programs counted a frame: the control is written
        // all the same, they count only once it is there.)
        let read = maps.read(self.spec.ifindex)?;
        let (mut stat, state, fly) = (read.stat, read.state, read.fly);
        self.ack_hold.read = stat;
        // In flight what its programs read (the blocks of its lanes).
        let sums = fly.as_ref().map(|fly| read_sums(fly, self.lanes_read()));
        if let (Some(st), Some((inflight, _))) = (stat.as_mut(), sums) {
            st.inflight = inflight;
        }
        if !self.lanes.is_empty()
            && let Some(st) = stat.as_mut()
        {
            // Its ACKs at its allowance are those its own window bound (the
            // lanes' count theirs).
            st.lim_acks = st.lim_acks_t;
        }
        self.est.line = self.spec.line;
        let mut estimates =
            stat.and_then(|st| self.est.update(now, &st, self.epoch, self.bias, box_cc));
        if let (Some(e), Some(state)) = (estimates.as_mut(), state.as_ref()) {
            e.cut = self.est.cut(state, self.generation);
        }
        if let (Some(e), Some((_, retrans))) = (estimates.as_mut(), sums) {
            // The count its programs' cut compares with the baseline.
            e.retrans_ctl = retrans;
        }
        let lanes = self.lane_estimates(&read.lanes, now, box_cc, fly.as_ref());
        if let Some(e) = estimates.as_mut() {
            self.sum_lanes(e, &lanes);
            self.split(e, &lanes, params);
        }
        if let Some(e) = &estimates {
            let soon = self.pace_soon(e, now);
            self.decide(e, params, soon);
            self.decide_lanes(params, e, soon);
            self.note_loss(now);
        }
        self.ticks += 1;
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let aside_ns = (params.aside_after * 1e9) as u64;
        // (Not once the law stopped acting: PACE goes before fq, after the
        // drain.)
        self.pace_ok = !params.step_aside
            || (self.d.on && self.wan(estimates.as_ref()))
            || self
                .lost_at
                .is_some_and(|at| now.saturating_sub(at) <= aside_ns);
        let mut ctl = self.ctl(estimates.as_ref(), now);
        let on = ctl.flags & CF_ON != 0;
        if self.path_second && !self.lanes.is_empty() {
            ctl.flags &= !CF_CUT;
        }
        self.lane_ctl(&mut ctl, on, estimates.as_ref());
        self.write(maps, &ctl)?;
        self.want_fq(now);
        if let Some(e) = estimates {
            self.idle = if e.busy { 0 } else { self.idle + 1 };
            if self.idle >= IDLE_TICKS && self.skip == 0 {
                self.skip = TICKS_PER_SECOND;
            }
            self.seen |= e.busy;
            while self
                .second
                .front()
                .is_some_and(|(at, _)| at.saturating_add(SECOND_NS) <= now)
            {
                self.second.pop_front();
            }
            self.second.push_back((now, e));
        }
        Ok(())
    }

    /// With lanes: the estimates of each lane's tick from its counters
    /// (`stats`, by lane; `None`: its programs counted nothing yet); its
    /// law's count of retransmissions those of the connections its own
    /// window bound (from the lanes' sums `fly`).
    fn lane_estimates(
        &mut self,
        stats: &[Option<TunStat>; LANES_MAX],
        now: u64,
        box_cc: &str,
        fly: Option<&[FlyLane; LANES_MAX]>,
    ) -> Vec<Option<Estimates>> {
        let mut out = Vec::with_capacity(self.lanes.len());
        for lane in &mut self.lanes {
            let st = stats.get(usize::from(lane.feed.lane)).copied().flatten();
            let mut e = st.and_then(|st| lane.est.update(now, &st, self.epoch, lane.bias, box_cc));
            if let (Some(x), Some(sums)) = (
                e.as_mut(),
                fly.and_then(|f| f.get(usize::from(lane.feed.lane))),
            ) {
                x.retrans_ctl = sums.retrans_ctl.wrapping_sub(sums.retrans_tun);
            }
            lane.estimated(e, now);
            out.push(e);
        }
        out
    }

    /// The lanes its programs read (1: none).
    fn lanes_read(&self) -> usize {
        self.lanes.len().max(1)
    }

    /// The lane busy alone over the last second ([`lanes::Split::alone`])
    /// whose law acts: its law alone holds the lane's connections.
    fn lone(&self) -> Option<&Lane> {
        self.alone
            .and_then(|i| self.lanes.get(i))
            .filter(|l| l.out.as_ref().is_some_and(|o| o.act))
    }

    /// With lanes: the tunnel's in flight in `e` the sum of its lanes'
    /// (each ACK samples its own lane's, less the lane's bias): its mean,
    /// and its peak as the sum of theirs.
    fn sum_lanes(&self, e: &mut Estimates, lanes: &[Option<Estimates>]) {
        if self.lanes.is_empty() || lanes.iter().all(Option::is_none) {
            return;
        }
        e.f = lanes.iter().flatten().map(|x| x.f).sum();
        e.f_pk = lanes.iter().flatten().map(|x| x.f_pk).sum::<f64>().max(e.f);
    }

    /// With lanes: which law takes the tick's losses ([`Coord::split`]),
    /// into the estimates of the tunnel `e` and of the lanes; the cut of
    /// its probe reaches the tunnel's law in shared seconds only. Then
    /// which laws hold their next probe ([`holds`]). Without lanes its own
    /// law holds nothing: the hold of the last tick with lanes held its
    /// probes and knee tests for as long as the tunnel ran without them.
    fn split(&mut self, e: &mut Estimates, lanes: &[Option<Estimates>], params: &Params) {
        if self.lanes.is_empty() {
            self.hold = false;
            self.alone = None;
            return;
        }
        let ins: Vec<LaneIn> = lanes
            .iter()
            .map(|x| {
                x.as_ref().map_or_else(LaneIn::default, |x| LaneIn {
                    lost: x.l,
                    // Its window bound few of its ACKs: the tunnel's did.
                    lost_tun: if x.at_allow.unwrap_or(0.0) < 0.5 {
                        x.l
                    } else {
                        0
                    },
                    lost_all: x.retrans.saturating_sub(x.dsack),
                    sent: x.sent_segs,
                })
            })
            .collect();
        let budget = budget_share(self.spec.budget).unwrap_or(0.01);
        let split = self.coord.split(&ins, budget, params.cut_min0);
        self.path_second = !split.cut();
        self.alone = split.alone();
        e.l = split.tunnel.0;
        e.retrans = split.tunnel.1 + e.dsack;
        if !split.cut() {
            // The programs cut before they learnt that the second's losses
            // were a lane's (the first ticks of a loss episode): that cut
            // capped the tunnel's window for its generation, and with one
            // busy lane a STARTUP never began another (it met no loss):
            // one connection ran at a fifth of the line for good.
            self.cut_not_ours |= e.cut.is_some();
            e.cut = None;
        }
        for (lane, (ctl, all)) in self.lanes.iter_mut().zip(&split.lanes) {
            if let Some(x) = lane.e.as_mut() {
                x.l = *ctl;
                x.retrans = all + x.dsack;
            }
        }
        // While its law holds a lane busy alone, the tunnel's law holds and
        // takes no turn: its window binds nothing then (`lane_ctl` lifts it
        // past the lane's), and its probe, which can meet no loss of its
        // own, held the lane's first probe for a second and more.
        let lone = self.lone().is_some();
        let mut turns = vec![self.out.as_ref().map(Turn::of).filter(|_| !lone)];
        turns.extend(self.lanes.iter().map(|l| l.out.as_ref().map(Turn::of)));
        let held = holds(&turns, e.t, self.ticks);
        self.hold = held[0] || lone;
        for (lane, hold) in self.lanes.iter_mut().zip(&held[1..]) {
            lane.hold = *hold;
        }
    }

    /// With lanes: each lane's law on its tick (`lanes`, as [`Tunnel::split`]
    /// left them in each lane), made at its first connection from its seed,
    /// else from the tunnel's whole edge (none before the tunnel's law has
    /// one: the tunnel's window alone holds them). Not the edge split by
    /// the lanes: one connection on one lane would run at that part for
    /// many seconds, and the tunnel's window caps their sum anyway. That
    /// edge is no measurement of the lane's path: a law from it holds it as
    /// provisional, as STARTUP's, and its first probe is the early one
    /// ([`Law::provisional`]). A lane
    /// law never starts in STARTUP and has no cut; none while the budget is
    /// off. A lane's seed older than the law takes (`seed_age`) is none:
    /// the law made from it started in STARTUP. And a lane's law takes a
    /// loss while fq is on the way as the tunnel's does (`soon`,
    /// [`TickIn::pace_soon`]): the device's slow start lost its unpaced
    /// bursts there, which set no edge of the tunnel's law, but the lane's
    /// edge (far below its path, and held there while the tunnel's STARTUP
    /// went on).
    #[allow(clippy::cast_precision_loss)]
    fn decide_lanes(&mut self, params: &Params, e: &Estimates, soon: bool) {
        let Some(budget) = budget_share(self.spec.budget) else {
            for lane in &mut self.lanes {
                lane.seed = lane.seed();
                lane.law = None;
                lane.out = None;
            }
            return;
        };
        let stay = self.wan(Some(e));
        let mss = f64::from(self.spec.mss);
        let edge = self.out.as_ref().and_then(|o| o.w_hi);
        let ifindex = self.spec.ifindex;
        let probe_rtt = self.spec.rtt.filter(|r| *r > 0.0);
        for lane in &mut self.lanes {
            let Some(x) = lane.e else {
                continue;
            };
            if lane.law.is_none() {
                let own = lane
                    .seed
                    .map(|s| (s.w_hi, (unix_now() - s.t).max(0.0)))
                    .filter(|(_, age)| *age < params.seed_age);
                let Some((w_hi, age)) = own.or(edge.map(|w| (w, 0.0))).filter(|_| x.n_act > 0)
                else {
                    continue;
                };
                let start = Start {
                    mss,
                    budget,
                    t0: x.t,
                    c_line_test: None,
                    probe_rtt: probe_rtt
                        .or((x.rtt_min > 0.0).then_some(x.rtt_min))
                        .or((x.rs > 0.0).then_some(x.rs)),
                    last_w_hi: Some(w_hi),
                    last_w_hi_age: Some(age),
                    generation: 0,
                    retrans_abs: x.retrans_ctl,
                };
                let rng = rng(ifindex ^ (u32::from(lane.feed.lane) << 24));
                let mut law = Law::new(params.clone(), start, rng);
                if own.is_none() {
                    law.provisional();
                }
                lane.law = Some(law);
            }
            let Some(law) = lane.law.as_mut() else {
                continue;
            };
            law.budget = budget;
            let input = TickIn {
                pace_soon: soon,
                stay,
                hold: lane.hold,
                cut_gen: None,
                cut_inflight: 0.0,
                ..tick_in(&x)
            };
            lane.at_allow = input.at_allow;
            lane.out = Some(law.tick(&input));
        }
    }

    /// With lanes, into the control `ctl` of the tick (`on`: the law acts;
    /// `e`: its estimates): each lane's window, share and pacing where its
    /// law acts, the lanes that are live; the tunnel's window lifted for a
    /// lane whose law probes (the room its own window leaves it: else each
    /// level's probe stalls at the other's window), up to the tunnel's edge
    /// where it has one (above it a lane's probe overflows the links the
    /// lanes share, and a second there gives the lanes no loss to end it
    /// on); for a lane busy alone whose law acts, always and above the
    /// tunnel's edge, a few segments past the room its window leaves (its
    /// law takes every loss, [`lanes::Split::alone`], and alone binds its
    /// connections: the tunnel's window bound them too, at an edge that
    /// nothing raised: one connection over a tunnel with four lanes ran at
    /// 13-50 Mbit/s for good, in other runs at 115-150); the tunnel's share
    /// and pacing what the lanes whose own window binds leave ([`fill`]).
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )]
    fn lane_ctl(&self, ctl: &mut TunCtl, on: bool, e: Option<&Estimates>) {
        if self.lanes.is_empty() {
            return;
        }
        let mss = self.spec.mss;
        let mut live = 1;
        for lane in &self.lanes {
            let i = usize::from(lane.feed.lane);
            if i >= LANES_MAX {
                continue;
            }
            if lane.feed.live {
                live |= 1 << i;
            }
            let mut part = CtlLane {
                bias: lane.bias,
                ..CtlLane::default()
            };
            if let (Some(o), Some(x), true) = (&lane.out, &lane.e, on)
                && o.act
            {
                let nb = x.n_bulk.max(1);
                part.allow = u32_of(o.w);
                part.fair = (2 * mss).max(u32_of(o.w / nb as f64));
                part.npk = if x.bhat > 0.0 {
                    u32_of(nb as f64 * 1024e9 / (1.1 * x.bhat))
                } else {
                    0
                };
            }
            ctl.lanes[i] = part;
        }
        ctl.lane_live = live;
        if !on {
            return;
        }
        let fly = |l: &Lane| l.e.as_ref().map_or(0.0, |x| x.f);
        let edge = self.out.as_ref().and_then(|o| o.w_hi).unwrap_or(f64::MAX);
        for (i, lane) in self.lanes.iter().enumerate() {
            let alone = self.alone == Some(i) && lane.out.as_ref().is_some_and(|o| o.act);
            if !alone && !lane.probes() {
                continue;
            }
            let others: f64 = self
                .lanes
                .iter()
                .filter(|l| l.feed.lane != lane.feed.lane)
                .map(fly)
                .sum();
            let w = lane.out.as_ref().map_or(0.0, |o| o.w);
            let lift = if alone {
                w + others + ALONE_SLACK * f64::from(mss)
            } else {
                (w + others).min(edge)
            };
            ctl.allow = ctl.allow.max(u32_of(lift));
        }
        let Some(e) = e else {
            return;
        };
        let loads: Vec<LaneLoad> = self
            .lanes
            .iter()
            .filter_map(|l| {
                l.e.as_ref().map(|x| LaneLoad {
                    bound: l.at_allow >= 0.5,
                    inflight: x.f,
                    rate: x.r,
                    n_bulk: x.n_bulk,
                })
            })
            .collect();
        let (fair, rate) = fill(f64::from(self.d.w), e.bhat, e.n_bulk, &loads);
        if self.d.fair == 0 {
            ctl.fair = (2 * mss).max(u32_of(fair));
        }
        if rate > 0.0 {
            ctl.bhat_npk = u32_of(1024e9 / (1.1 * rate));
        }
    }

    /// It is no tunnel in a LAN: the least round trip known of it, its
    /// probes' or its TCP's over the last 10 s (`e`), is [`LAN_RTT`] or
    /// more. A slow start through it is paced from its first rounds, as
    /// the prototype paced every tunnel: unpaced, each round leaves as a
    /// burst at the speed of the box, and a small buffer on the way (64
    /// KB) drops it far below the edge, where a device's CUBIC then leaves
    /// its slow start. So its law does not step aside either: the next
    /// transfer leaves paced too. A tunnel in a LAN pays nothing for a
    /// qdisc where it loses nothing; one whose round trip is not known yet
    /// counts as one.
    fn wan(&self, e: Option<&Estimates>) -> bool {
        let probes = self.spec.rtt.filter(|r| *r > 0.0);
        let tcp = e.map(|e| e.r_min).filter(|r| *r > 0.0);
        let least = match (probes, tcp) {
            (Some(probes), Some(tcp)) => Some(probes.min(tcp)),
            (probes, tcp) => probes.or(tcp),
        };
        least.is_some_and(|r| r >= LAN_RTT)
    }

    /// fq paces it soon, as of the tick `e` at `now` ([`TickIn::pace_soon`]):
    /// it asked for fq less than [`PACE_WAIT_NS`] ago, or will in this tick
    /// (before its first wish, a tunnel in no LAN), and the programs write
    /// no departure times yet (also in the tick in which the feed says fq
    /// is there: PACE is written at its end), or began to less than
    /// [`PACE_SETTLE_RTTS`] round trips before the tick began; nothing
    /// keeps fq out (no `sch_fq`, a root qdisc of someone else, a shaper)
    /// and no speed test runs.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    fn pace_soon(&self, e: &Estimates, now: u64) -> bool {
        let spec = &self.spec;
        if spec.unpaced.is_some() || spec.shaped || spec.testing {
            return false;
        }
        if let Some(at) = self.paced_at {
            // The tick counts what was sent again since it began: some of
            // it may have left before PACE, in bursts. The smoothed round
            // trip has the queue of a slow start in it.
            let r = e.rs.max(e.r_min).max(spec.rtt.unwrap_or(0.0));
            let settle = (PACE_SETTLE_RTTS * r * 1e9) as u64;
            let began = now.saturating_sub((e.dt * 1e9) as u64);
            return began < at.saturating_add(settle);
        }
        match self.fq_since {
            Some(since) => now.saturating_sub(since) < PACE_WAIT_NS,
            None => self.wan(Some(e)),
        }
    }

    /// The law's tick at `now` lost more than the budget, as its step aside
    /// counts it ([`TickOut::lost`]: every segment sent again less those
    /// reported twice, at least cut_min of them, on enough data, from an in
    /// flight above the floor). A share of one segment sent again of one
    /// sent anew had a near-idle tunnel in a LAN paced for 10 min.
    fn note_loss(&mut self, now: u64) {
        if self.out.as_ref().is_some_and(|o| o.lost) {
            self.lost_at = Some(now);
        }
    }

    /// The law's tick on `e` (`Ctl3Law.tick` of the prototype): none where
    /// the budget is off (its law goes, its edge stays for the next) or
    /// before the first connection; the law made at that, from the seed,
    /// after the generations of the law before (where the budget was off
    /// in between). `soon`: fq paces the tunnel soon. The law of a tunnel
    /// in no LAN does not step aside ([`TickIn::stay`]).
    fn decide(&mut self, e: &Estimates, params: &Params, soon: bool) {
        let Some(budget) = budget_share(self.spec.budget) else {
            if self.law.is_some() {
                self.seed = self.seed();
                self.gen_before = Some(self.generation);
                self.law = None;
                self.out = None;
            }
            self.d = Decision::off(WHY_BUDGET_OFF);
            return;
        };
        let mss = f64::from(self.spec.mss);
        if self.law.is_none() {
            if e.n_act == 0 {
                self.d = Decision::off(if self.gen_before.is_some() {
                    WHY_NO_TCP_AGAIN
                } else {
                    WHY_NO_TCP
                });
                return;
            }
            // With lanes and no seed of its own: the sum of the lanes' (no
            // STARTUP over lanes that bind), where each has one, as old as
            // the oldest of them (a lane's seed is kept for days: a sum of
            // age 0 made edges of yesterday a fresh seed).
            let lanes_seed = (!self.lanes.is_empty()
                && self.lanes.iter().all(|l| l.seed.is_some()))
            .then(|| {
                self.lanes
                    .iter()
                    .filter_map(|l| l.seed)
                    .fold((0.0, 0.0_f64), |(w, age), s| {
                        (w + s.w_hi, age.max(unix_now() - s.t))
                    })
            });
            let seed = self
                .seed
                .map(|s| (s.w_hi, (unix_now() - s.t).max(0.0)))
                .or(lanes_seed);
            // The round trip of its probes, else the first of TCP.
            let rtt = self
                .spec
                .rtt
                .filter(|r| *r > 0.0)
                .or((e.rtt_min > 0.0).then_some(e.rtt_min))
                .or((e.rs > 0.0).then_some(e.rs));
            let start = Start {
                mss,
                budget,
                t0: e.t,
                c_line_test: self.spec.line,
                probe_rtt: rtt,
                last_w_hi: seed.map(|(w_hi, _)| w_hi),
                last_w_hi_age: seed.map(|(_, age)| age),
                generation: self.gen_before.map_or(0, |g| g.wrapping_add(1)),
                retrans_abs: e.retrans_ctl,
            };
            self.law = Some(Law::new(params.clone(), start, rng(self.spec.ifindex)));
        }
        let stay = self.wan(Some(e));
        // The edge the law of a lane busy alone measured: the shared links
        // carried it.
        let lone = self
            .lone()
            .and_then(|l| l.law.as_ref())
            .and_then(Law::seed)
            .map(|(w_hi, _, _)| w_hi);
        let Some(law) = self.law.as_mut() else {
            return;
        };
        law.budget = budget;
        if std::mem::take(&mut self.cut_not_ours) {
            law.cut_not_ours();
        }
        if let Some(w) = lone {
            law.edge_at_least(w);
        }
        let input = TickIn {
            pace_soon: soon,
            stay,
            hold: self.hold,
            rtt_probe: self.spec.rtt.filter(|r| *r > 0.0).unwrap_or(0.0),
            ..tick_in(e)
        };
        let o = law.tick(&input);
        if found_edge(self.out.as_ref(), &o) {
            self.est.edge();
        }
        self.d = Decision::of(&o, e, mss, params.hi_factor);
        self.out = Some(o);
    }

    /// The control of its programs at `now` from the decision, with the
    /// estimates of the tick (`None`: none, the stop): `Tunnel.ctl_value`
    /// of the prototype.
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )]
    fn ctl(&mut self, e: Option<&Estimates>, now: u64) -> TunCtl {
        let d = &self.d;
        let mss = self.spec.mss;
        let on =
            d.on && self.spec.budget != LossBudget::Off && !self.stopped && self.held().is_none();
        // Departure times where fq is there, and the tunnel is in no LAN or
        // lost more than its budget lately (DESIGN 1.7). Once the programs
        // write them, they go on while the law acts, and PACE stays through
        // the drain after (until the latest time written has passed): a
        // frame without a time would pass those of its connection that
        // still wait in fq.
        let draining = !self.timed && now < self.drain_end;
        let pace = self.spec.paced && (self.pace_ok || self.timed || draining);
        let mut flags = if pace { CF_PACE } else { 0 };
        if on {
            flags |= CF_ON;
            if d.cut_armed {
                flags |= CF_CUT;
            }
        } else if !self.stopped {
            flags |= CF_MEASURE;
        }
        // The drain counts from here.
        if self.on_prev.is_none_or(|was| was && !on) {
            self.off_ns = now;
        }
        self.on_prev = Some(on);
        let began = self.timed && !(on && pace);
        self.drain_began |= began;
        let timed = on && pace;
        if !timed {
            self.paced_at = None;
        } else if !self.timed {
            self.paced_at = Some(now);
        }
        self.timed = timed;
        if let Some(e) = e
            && d.generation != self.generation
        {
            self.retrans_at_gen = e.retrans_ctl;
        }
        if let Some(note) = &d.note {
            // The cut's baseline every tick (the free class's counts from
            // the start of the last tick), never above the counter.
            self.retrans_at_gen = e.map_or(note.retrans_at_gen, |e| {
                note.retrans_at_gen.min(e.retrans_ctl)
            });
        }
        self.generation = d.generation;
        let n_bulk = e.map_or(0, |e| e.n_bulk);
        let nb = n_bulk.max(1);
        let w = d.w;
        let f = e.map_or(0.0, |e| e.f).max(4.0 * f64::from(mss));
        let rs = e.map_or(0.0, |e| e.rs);
        let bhat = e.map_or(0.0, |e| e.bhat);
        let c_free = e.map_or(0.0, |e| e.c_free);
        // (The stop drains at the line as measured, too.)
        let c_line = e.map_or_else(|| self.est.c_line(), |e| e.c_line);
        let lead = match d.note.map(|n| n.lead_max).filter(|l| *l != 0.0) {
            Some(lead) => lead,
            None if rs > 0.0 => (2.0 * rs).clamp(LEAD_LO, LEAD_HI),
            None => LEAD_LO,
        };
        let lead_ramp = d
            .note
            .map(|n| n.lead_ramp)
            .filter(|l| *l != 0.0)
            .unwrap_or(LEAD_RAMP);
        let hold = d.note.map(|n| n.hold).filter(|h| *h != 0.0).unwrap_or(HOLD);
        let mut lead_max_ns = u32_of(lead * 1e9);
        if !self.timed && (began || draining) {
            // The drain behind what waits goes on with the lead limit it
            // began with (a decision without a law has a shorter one), up
            // to its deadline, and ends no earlier.
            lead_max_ns = lead_max_ns.max(self.lead_max_ns);
            let deadline = self.off_ns.saturating_add(u64::from(lead_max_ns));
            self.drain_end = self.drain_end.max(deadline);
        }
        self.lead_max_ns = lead_max_ns;
        let share = |x: u64| u32::try_from(x).unwrap_or(u32::MAX);
        TunCtl {
            lease_ns: now.saturating_add(LEASE_NS),
            off_ns: self.off_ns,
            bias: self.bias,
            retrans_at_gen: self.retrans_at_gen,
            cap_k: if rs > 0.0 {
                (0.8 * rs * 1e9 * 1024.0) as u64
            } else {
                0
            },
            ramp_k: if rs > 0.0 {
                (0.5 * rs * 1e9 * 1024.0) as u64
            } else {
                0
            },
            flags,
            generation: self.generation,
            phase: d.phase,
            epoch: self.epoch.wrapping_add(1),
            allow: w,
            fair: if d.fair != 0 {
                d.fair
            } else {
                (2 * mss).max(share(u64::from(w) / nb))
            },
            grow_k: u32_of((d.grow as f64 * 65536.0 / f).min(65536.0)),
            head: share(d.grow.max(u64::from(4 * mss))),
            slack: 2 * mss,
            floor: 2 * mss,
            init_cap: (16 * mss).min((4 * mss).max(share(u64::from(w) / (n_bulk + 1)))),
            cut_segs: share(d.cut_segs),
            h_cut: u32_of((1.0 - d.h) * 0.98 * 65536.0),
            bhat_npk: if bhat > 0.0 {
                u32_of(nb as f64 * 1024e9 / (1.1 * bhat))
            } else {
                0
            },
            free_npk: if c_free > 0.0 {
                u32_of(1024e9 / c_free)
            } else {
                0
            },
            line_npk: if c_line > 0.0 {
                u32_of(1024e9 / c_line)
            } else {
                0
            },
            lead_max: self.lead_max_ns,
            lead_ramp: u32_of(lead_ramp * 1e9),
            hold: u32_of(hold * 1e9),
            own_iif: 0,
            ..TunCtl::default()
        }
    }

    /// What it asks of fq after a tick at `now`: wanderlan's fq with the
    /// limits its law needs (raised, never lowered: a lower limit drops
    /// what waits above it) while the law acts, the tunnel is in no LAN or
    /// lost more than its budget lately or fq paces it already, and no
    /// shaper is set; none once no departure times are written and what
    /// waited with one left. A speed test leaves it as it is.
    fn want_fq(&mut self, now: u64) {
        if self.spec.testing {
            return;
        }
        let acting = !self.stopped
            && self.d.on
            && (self.pace_ok || self.timed)
            && !self.spec.shaped
            && self.spec.budget != LossBudget::Off;
        let next = match self.d.note.filter(|_| acting) {
            Some(note) => {
                let old = self.fq.unwrap_or_default();
                Some(FqOptions {
                    limit: in_steps(note.fq_limit, FQ_LIMIT_STEP).max(old.limit),
                    flow_limit: in_steps(note.fq_flow_limit, FQ_FLOW_STEP).max(old.flow_limit),
                    ..FqOptions::default()
                })
            }
            None => {
                let drained = !self.timed && now >= self.drain_end;
                if drained { None } else { self.fq }
            }
        };
        if next != self.fq {
            if next.is_none() {
                self.fq_since = None;
            } else if self.fq.is_none() {
                self.fq_since = Some(now);
            }
            self.fq = next;
            pacer_fq::set(&self.network, &self.spec.device, next);
        }
    }

    /// The stop: ON and MEASURE off (what waits in fq drains in order),
    /// the time of the stop in `off_ns` where it acted.
    fn stop(&mut self, maps: &dyn PacerMaps, now: u64) -> Result<(), String> {
        self.stopped = true;
        self.est.line = self.spec.line;
        let ctl = self.ctl(None, now);
        self.write(maps, &ctl)
    }

    /// Writes the control `ctl` into the programs. Where it stopped their
    /// departure times, the drain lasts at least until the latest time they
    /// wrote, as they keep it right after the write: a frame of a capped
    /// connection waits at the line rate behind its queue, past the lead
    /// limit, and one timed while the control was decided counts too.
    fn write(&mut self, maps: &dyn PacerMaps, ctl: &TunCtl) -> Result<(), String> {
        maps.set_ctl(self.spec.ifindex, ctl)?;
        self.wrote = true;
        self.epoch = ctl.epoch;
        if self.drain_began {
            self.drain_began = false;
            match maps.state(self.spec.ifindex) {
                Ok(state) => {
                    let t_hi = state.map_or(0, |s| s.t_hi);
                    self.drain_end = self.drain_end.max(t_hi);
                }
                Err(e) => debug!("pacer: the latest departure time is not known: {e}"),
            }
        }
        Ok(())
    }

    /// The outcome of the map calls of a tick: an error is logged once and
    /// noted until a tick passes again.
    fn noted(&mut self, device: &str, done: Result<(), String>) {
        match done {
            Ok(()) => {
                if self.error.take().is_some() {
                    info!("The pacer measures {device} again");
                }
            }
            Err(e) => {
                if self.error.is_none() {
                    warn!(
                        "The pacer cannot measure {device} (the tunnel to \"{}\"): {e}",
                        self.spec.peer
                    );
                }
                self.error = Some(e);
            }
        }
    }

    /// What the law did in the tick, in the log: when it acts again or
    /// steps aside, and the competition mode (info); the phases, edges and
    /// knees (debug), also those of its lanes' laws.
    fn log_law(&self, device: &str) {
        for lane in &self.lanes {
            if let (Some(o), Some(x)) = (&lane.out, &lane.e)
                && !o.events.is_empty()
            {
                debug!(
                    "pacer {device} lane {}: {} ({})",
                    wanderlan_core::lanes::number(lane.feed.lane),
                    o.events.join(", "),
                    law_state(o, x.t)
                );
            }
        }
        let Some(o) = &self.out else {
            return;
        };
        if o.events.is_empty() {
            return;
        }
        let events = o.events.join(", ");
        let state = law_state(o, self.out_t());
        let notable = o.events.iter().any(|e| {
            matches!(
                e.as_str(),
                "act" | "MEASURE" | "competition on" | "competition off"
            )
        });
        if notable {
            info!(
                "The pacer of {device} (the tunnel to \"{}\"): {events} ({state})",
                self.spec.peer
            );
        } else {
            debug!("pacer {device}: {events} ({state})");
        }
    }

    /// The time of the last tick of the law (s).
    fn out_t(&self) -> f64 {
        self.second.back().map_or(0.0, |(_, e)| e.t)
    }

    /// A line of the log every 10 s (debug).
    fn log(&mut self, device: &str, now: u64, lag_ms: f64) {
        self.log_law(device);
        if wanderlan_core::sys::win::hold_acks().is_some() {
            self.ack_hold.log(device, now);
        }
        let Some((_, e)) = self.second.back() else {
            return;
        };
        if self
            .logged
            .is_some_and(|at| now.saturating_sub(at) < DEBUG_EVERY_NS)
        {
            return;
        }
        self.logged = Some(now);
        let lanes: String = self
            .lanes
            .iter()
            .filter_map(|l| {
                let (o, x) = (l.out.as_ref()?, l.e.as_ref()?);
                Some(format!(
                    "; lane {} {} at {:.0} B (edge {}), {:.2} Mbit/s, peak {:.0} B{}",
                    wanderlan_core::lanes::number(l.feed.lane),
                    o.phase.name(),
                    o.w,
                    o.w_hi
                        .map_or_else(|| "-".to_string(), |w| format!("{w:.0}")),
                    x.r * 8e-6,
                    x.f_pk,
                    if self
                        .alone
                        .is_some_and(|i| self.lanes[i].feed.lane == l.feed.lane)
                    {
                        ", busy alone"
                    } else {
                        ""
                    },
                ))
            })
            .collect();
        debug!(
            "pacer {device}: {:.2} Mbit/s (best {:.2}, line {:.2}), RTT {:.2} ms (min {:.2} over 10 s; tick mean {:.2}, min {:.2}), \
             in flight {:.0} B (peak {:.0}, sum {}, bias {}), {} connections ({} own, {} bulk), L {} ({} in 1 s), \
             retransmitted {:.3} % over 60 s ({:.3} % in all), class {}, lag {:.1} ms; {}{lanes}",
            e.r * 8e-6,
            e.bhat * 8e-6,
            e.c_line * 8e-6,
            e.rs * 1e3,
            e.r_min * 1e3,
            e.rtt_mean * 1e3,
            e.rtt_min * 1e3,
            e.f,
            e.f_pk,
            e.inflight,
            self.bias,
            e.n_act,
            e.n_own,
            e.n_bulk,
            e.l,
            e.l_1s,
            e.loss_60s * 100.0,
            e.loss_all * 100.0,
            e.class,
            lag_ms,
            self.steering_words(),
        );
    }

    /// Why it does not steer or pace, for the status (`None`: it paces).
    fn why_not(&self) -> Option<String> {
        if self.on_prev != Some(true) {
            let why = match self.held() {
                Some(why) if self.law.is_some() => why,
                _ if self.spec.budget == LossBudget::Off => WHY_BUDGET_OFF,
                _ => self.d.why_off,
            };
            return Some(why.to_string());
        }
        if self.timed {
            return None;
        }
        if !self.pace_ok {
            return Some(WHY_NO_LOSS.to_string());
        }
        Some(
            self.spec
                .unpaced
                .clone()
                .unwrap_or_else(|| "fq is not in place yet".to_string()),
        )
    }

    /// The steering in words, for the log.
    fn steering_words(&self) -> String {
        match (&self.out, self.why_not()) {
            (Some(o), why) if self.on_prev == Some(true) => format!(
                "{} at {:.0} B{}",
                o.phase.name(),
                o.w,
                why.map_or_else(|| ", paced".to_string(), |w| format!(", window only: {w}"))
            ),
            (_, why) => format!("not steering: {}", why.unwrap_or_default()),
        }
    }

    /// What the status shows of it.
    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss
    )]
    fn status(&self, lag_ms: f64, reconcile_ms: Option<f64>) -> PacerStatus {
        let steering = self.on_prev == Some(true);
        let mut status = PacerStatus {
            note: self.error.clone(),
            budget_percent: self.spec.budget.percent(),
            lag_ms: Some(lag_ms),
            reconcile_ms,
            steering: Some(steering),
            paced: Some(steering && self.timed),
            why_not: self.why_not(),
            ..PacerStatus::default()
        };
        if let Some(o) = &self.out {
            status.phase = Some(o.phase.name().to_lowercase());
            status.window_bytes = Some(o.w.max(0.0).round() as u64);
            status.edge_bytes = o.w_hi.map(|w| w.max(0.0).round() as u64);
            status.competition = Some(o.competition);
        }
        // A quiet lane's round trip stays known where there is another to
        // compare it with: one that is measured now, or every live lane's.
        // (Else a lane that never carried a thing would count as farther
        // than the quiet ones, and get hardly a flow to learn it.)
        let mut live = self.lanes.iter().filter(|l| l.feed.live);
        let kept = self.lanes.iter().any(Lane::measures) || live.all(|lane| lane.rtt.is_some());
        status.lanes = self.lanes.iter().map(|l| l.status(kept)).collect();
        let Some((_, e)) = self.second.back().filter(|_| self.seen) else {
            return status;
        };
        let (secs, bytes) = self
            .second
            .iter()
            .fold((0.0, 0.0), |(secs, bytes), (_, t)| {
                (secs + t.dt, bytes + t.r * t.dt)
            });
        let bits = |bytes_per_sec: f64| (bytes_per_sec * 8.0).round() as u64;
        status.rate_bps = Some(bits(if secs > 0.0 { bytes / secs } else { 0.0 }));
        status.bandwidth_bps = Some(bits(e.bhat));
        status.rtt_ms = (e.rs > 0.0).then_some(e.rs * 1e3);
        status.rtt_min_ms = (e.r_min > 0.0).then_some(e.r_min * 1e3);
        status.in_flight_bytes = Some(e.f.max(0.0).round() as u64);
        let most = |n: fn(&Estimates) -> u64| {
            let n = self.second.iter().map(|(_, t)| n(t)).max().unwrap_or(0);
            u32::try_from(n).unwrap_or(u32::MAX)
        };
        status.connections = Some(most(|t| t.n_act));
        status.own_connections = Some(most(|t| t.n_own));
        status.retrans_percent_60s = Some(e.loss_60s * 100.0);
        status.retrans_percent_total = Some(e.loss_all * 100.0);
        let window = self.est.window();
        status.retrans_segs_60s = Some(window.retrans);
        status.late_segs_60s = Some(window.late);
        status.dsack_segs_60s = Some(window.dsack);
        status.sent_segs_60s = Some(window.sent);
        let all = window.nontcp_bytes.saturating_add(window.tcp_bytes);
        if all > 0 {
            status.not_tcp_percent_60s = Some(window.nontcp_bytes as f64 * 100.0 / all as f64);
        }
        status.class = Some(e.class.to_string());
        status
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use wanderlan_core::sys::pacer::{
        CUT_TAG, Conn, ConnKey, FakeMaps, ST_DONE, TunStat, TunState,
    };

    use super::estimate::sim::{Sim, Traffic};
    use super::*;

    /// The start (ns).
    const T0: u64 = 1_000_000_000_000;
    /// The index of the interface of the tunnel.
    const IF: u32 = 7;

    fn tunnel(device: &str, ifindex: u32) -> PacerTunnel {
        PacerTunnel {
            device: device.into(),
            ifindex,
            peer: "site2".into(),
            budget: LossBudget::Auto,
            mss: MSS_DEFAULT,
            line: None,
            rtt: None,
            shaped: false,
            testing: false,
            paced: false,
            unpaced: None,
            lanes: Vec::new(),
        }
    }

    /// A transfer of 1.25 MB/s with one connection, 60 KB in flight and a
    /// round trip of 20 ms; `retrans` of its 87 segments sent again.
    fn transfer(retrans: u64) -> Traffic {
        Traffic {
            delivered: 125_000,
            sent_segs: 87,
            retrans,
            rtts: vec![0.020],
            fl: vec![60_000],
            act: 1,
            ..Traffic::default()
        }
    }

    /// `ticks` ticks of `traffic` through the tunnel `device` (index
    /// [`IF`]), from `*step` on.
    fn run(
        core: &mut Core,
        maps: &FakeMaps,
        sim: &mut Sim,
        step: &mut u64,
        device: &str,
        ticks: u64,
        traffic: &Traffic,
    ) {
        for _ in 0..ticks {
            let epoch = core.tunnels[device].epoch;
            maps.put_stat(IF, &sim.tick(epoch, traffic));
            core.tick(at(*step), 0);
            *step += 1;
        }
    }

    /// A thread's state over `maps`, measuring `tunnels` of one network.
    fn core(maps: &Arc<FakeMaps>, tunnels: &[PacerTunnel]) -> Core {
        let mut core = Core::new(maps.clone(), || "cubic".to_string());
        core.follow(&BTreeMap::from([("default".to_string(), tunnels.to_vec())]));
        core
    }

    /// The tick of `step` (100 ms each) after `T0`.
    fn at(step: u64) -> u64 {
        T0 + step * TICK_NS
    }

    /// Missed ticks are skipped, never caught up; the lag is measured and
    /// the status shows the largest of the last minute.
    #[test]
    fn the_tick_skips_what_it_missed() {
        assert_eq!(schedule(T0, T0), (0, T0 + TICK_NS));
        // A little late: the next one stays on its beat.
        assert_eq!(schedule(T0, T0 + 30_000_000), (30_000_000, T0 + TICK_NS));
        // Three ticks late: the next is one tick from now.
        let late = T0 + 3 * TICK_NS + 5;
        assert_eq!(schedule(T0, late), (3 * TICK_NS + 5, late + TICK_NS));
        let maps = Arc::new(FakeMaps::default());
        let mut core = core(&maps, &[tunnel("v1a2b", IF)]);
        core.tick(at(0), 42_000_000);
        core.tick(at(1), 0);
        assert_eq!(core.status()["v1a2b"].lag_ms, Some(42.0));
        core.tick(at(601), 1_000);
        assert_eq!(core.status()["v1a2b"].lag_ms, Some(0.001));
    }

    /// One write per tunnel and tick from the first on, also before its
    /// programs counted anything: MEASURE, a lease of 3 s, the next epoch
    /// (2 first, as in the prototype), the bias; the rest as `ctl_value`
    /// of the prototype has it without a law.
    #[test]
    fn every_tick_writes_the_control() {
        let maps = Arc::new(FakeMaps::default());
        let mut core = core(&maps, &[tunnel("v1a2b", IF), tunnel("v1c3d", IF + 1)]);
        core.tick(at(0), 0);
        let ctl = maps.ctl(IF).unwrap();
        assert_eq!(
            ctl,
            TunCtl {
                lease_ns: T0 + 3_000_000_000,
                off_ns: T0,
                flags: CF_MEASURE,
                phase: PH_MEASURE,
                epoch: 2,
                fair: 2896,
                head: 5792,
                slack: 2896,
                floor: 2896,
                init_cap: 5792,
                h_cut: 61014,
                line_npk: 8192,
                lead_max: 20_000_000,
                lead_ramp: 3_000_000,
                hold: 1_000_000_000,
                ..TunCtl::default()
            }
        );
        assert_eq!(maps.ctl_writes(), 2);
        core.tunnels.get_mut("v1a2b").unwrap().bias = -1448;
        core.tick(at(1), 0);
        let ctl = maps.ctl(IF).unwrap();
        assert_eq!(
            (ctl.epoch, ctl.bias, ctl.lease_ns),
            (3, -1448, at(1) + LEASE_NS)
        );
        assert_eq!(maps.ctl_writes(), 4);
        // One fence per tick, after its writes.
        assert_eq!(maps.fences(), (2, 4));
        // Before TCP went through, the status says so.
        let status = &core.status()["v1a2b"];
        assert_eq!(status.text(), "measuring; no TCP through it yet");
        assert_eq!(status.budget_percent, Some(1.0));
    }

    /// The values of `t_idle` of the prototype: a tunnel without TCP is
    /// read and written about once a second, never less often than its
    /// lease asks (and fenced as often: a tick that wrote nothing needs no
    /// fence); with traffic again every tick, from the tick in which TCP
    /// moved (the law must not miss the start of a transfer).
    #[test]
    fn an_idle_tunnel_is_read_once_a_second() {
        let maps = Arc::new(FakeMaps::default());
        let mut core = core(&maps, &[tunnel("v1a2b", IF)]);
        let mut sim = Sim::default();
        let mut lease = 0;
        for step in 0..=40 {
            let epoch = core.tunnels["v1a2b"].epoch;
            maps.put_stat(IF, &sim.tick(epoch, &Traffic::default()));
            core.tick(at(step), 0);
            let ctl = maps.ctl(IF).unwrap();
            assert!(ctl.lease_ns > at(step), "the lease lasts ({step})");
            lease = ctl.lease_ns;
        }
        assert_eq!(maps.ctl_writes(), 14, "10 ticks, then once a second");
        // A fence after each tick that wrote, none after those that did not.
        assert_eq!(maps.fences(), (14, 14));
        assert_eq!(lease, at(40) + LEASE_NS);
        let epoch = core.tunnels["v1a2b"].epoch;
        maps.put_stat(
            IF,
            &sim.tick(
                epoch,
                &Traffic {
                    delivered: 10_000,
                    fl: vec![1],
                    ..Traffic::default()
                },
            ),
        );
        core.tick(at(41), 0);
        assert_eq!(maps.ctl_writes(), 15);
        let tunnel = &core.tunnels["v1a2b"];
        assert_eq!((tunnel.skip, tunnel.idle), (0, 0));
    }

    /// The values of `t_reconcile` of the prototype: the bias is the mean
    /// of the sums before and after less the sum over the live connections
    /// of the tunnel; an eviction the programs did not see raises it by the
    /// connection's bytes in flight. It goes out with the next write.
    #[test]
    fn the_reconcile_corrects_the_sum_in_flight() {
        let maps = Arc::new(FakeMaps::default());
        let mut core = core(&maps, &[tunnel("v1a2b", IF)]);
        let local: SocketAddr = "10.0.0.1:40000".parse().unwrap();
        let conn = |ifindex, port, snd_nxt: u32, m: u32, state| {
            let key = ConnKey::new(
                ifindex,
                0,
                SocketAddr::new(local.ip(), port),
                "10.0.0.2:80".parse().unwrap(),
            );
            let value = Conn {
                snd_nxt,
                m,
                state,
                last_ns: at(0),
                ..Conn::default()
            };
            maps.put_conn(&key, &value);
            key
        };
        let first = conn(IF, 1, 5000, 1000, 1);
        conn(IF, 2, 10, 0u32.wrapping_sub(990), 1);
        conn(IF, 3, 9000, 1000, 1 | ST_DONE);
        conn(IF, 4, 1000, 2000, 1);
        conn(IF + 1, 5, 9000, 1000, 1);
        maps.put_stat(
            IF,
            &TunStat {
                inflight: 12_000,
                ..TunStat::default()
            },
        );
        core.reconcile(at(0));
        assert_eq!(core.tunnels["v1a2b"].bias, 7000);
        assert!(core.reconcile_ms.is_some());
        core.tick(at(0), 0);
        assert_eq!(maps.ctl(IF).unwrap().bias, 7000);
        // Evicted: its 4000 bytes stay in the sum of the programs.
        maps.evict(&first);
        core.reconcile(at(0));
        assert_eq!(core.tunnels["v1a2b"].bias, 11_000);
        // Toward zero, as the prototype's int().
        assert_eq!(bias(3, 0, 5), -3);
        assert_eq!(bias(-3, 0, 0), -1);
        // Without counters a tunnel keeps its bias.
        maps.forget(IF).unwrap();
        core.reconcile(at(0));
        assert_eq!(core.tunnels["v1a2b"].bias, 11_000);
    }

    /// A connection that ended without the box seeing it (its RST lost, a
    /// device gone without a word: no ACK, no RST) leaves the sums of its
    /// tunnel and its lane once it sent nothing for [`STALE_NS`]; its next
    /// segment counts it again. Before, its 627 KB stayed in the sum of
    /// its lane, and every new connection there got 2 segments (a window
    /// of 2816 with a scale of 8 and an MSS of 1326).
    #[test]
    fn a_connection_that_ended_unseen_leaves_the_sum_in_flight() {
        let maps = Arc::new(FakeMaps::default());
        let spec = PacerTunnel {
            lanes: vec![
                LaneFeed {
                    lane: 0,
                    port: 0,
                    live: true,
                },
                LaneFeed {
                    lane: 1,
                    port: 61423,
                    live: true,
                },
            ],
            ..tunnel("v1lane", IF)
        };
        let mut core = core(&maps, &[spec]);
        let conn = |port, in_flight: u32, last_ns, lane| {
            let key = ConnKey::new(
                IF,
                20,
                format!("[fd00:20::2]:{port}").parse().unwrap(),
                "[fd00:20::1]:50000".parse().unwrap(),
            );
            maps.put_conn(
                &key,
                &Conn {
                    snd_nxt: 1000 + in_flight,
                    m: 1000,
                    state: 1,
                    last_ns,
                    lane,
                    ..Conn::default()
                },
            );
        };
        // The one whose device vanished 10 s ago (on lane 1), a live one on
        // each lane (one at the bound).
        let now = at(200);
        let gone = at(100);
        conn(5201, 642_252, gone, 2);
        conn(5202, 30_000, now - 40_000_000, 2);
        conn(5203, 20_000, now - STALE_NS, 1);
        let sums = |tunnel: i64, lane0: i64, lane1: i64| {
            maps.put_stat(
                IF,
                &TunStat {
                    inflight: tunnel,
                    ..TunStat::default()
                },
            );
            for (lane, inflight) in [(0, lane0), (1, lane1)] {
                maps.put_lane_stat(
                    IF,
                    lane,
                    &TunStat {
                        inflight,
                        ..TunStat::default()
                    },
                );
            }
        };
        sums(692_252, 20_000, 672_252);
        core.reconcile(now);
        let tunnel = &core.tunnels["v1lane"];
        let biases: Vec<i64> = tunnel.lanes.iter().map(|l| l.bias).collect();
        assert_eq!(
            (tunnel.bias, biases),
            (642_252, vec![0, 642_252]),
            "what it had in flight is out of the sums"
        );
        // It sends again (a retransmission): it counts again.
        conn(5201, 642_252, now + 1, 2);
        core.reconcile(now);
        let tunnel = &core.tunnels["v1lane"];
        let biases: Vec<i64> = tunnel.lanes.iter().map(|l| l.bias).collect();
        assert_eq!((tunnel.bias, biases), (0, vec![0, 0]));
        let sent = Conn {
            snd_nxt: 1000,
            last_ns: T0,
            ..Conn::default()
        };
        assert_eq!(counted(&sent, T0 + STALE_NS), 1000);
        assert_eq!(counted(&sent, T0 + STALE_NS + 1), 0);
    }

    /// A tunnel made anew starts afresh and its old entries go; one gone
    /// from the feed is forgotten; entries of other interfaces go with the
    /// reconcile.
    #[test]
    fn tunnels_come_and_go() {
        let maps = Arc::new(FakeMaps::default());
        let mut core = core(&maps, &[tunnel("v1a2b", IF), tunnel("v1c3d", 8)]);
        let mut sim = Sim::default();
        maps.put_stat(IF, &sim.tick(1, &Traffic::default()));
        core.tick(at(0), 0);
        core.tick(at(1), 0);
        assert_eq!(core.tunnels["v1a2b"].epoch, 3);
        // v1a2b made anew (index 9), v1c3d gone.
        core.follow(&BTreeMap::from([(
            "default".to_string(),
            vec![tunnel("v1a2b", 9)],
        )]));
        assert_eq!(maps.ctl(IF), None);
        assert_eq!(maps.ctl(8), None);
        assert_eq!(maps.interfaces().unwrap(), BTreeSet::new());
        let fresh = &core.tunnels["v1a2b"];
        assert_eq!((fresh.epoch, fresh.spec.ifindex), (1, 9));
        assert!(!core.tunnels.contains_key("v1c3d"));
        // Entries the programs made after the feed lost the interface.
        maps.put_stat(8, &TunStat::default());
        core.tick(at(2), 0);
        core.reconcile(at(2));
        assert_eq!(maps.interfaces().unwrap(), BTreeSet::from([9]));
        // The budget follows the feed; another network's tunnels count too.
        core.follow(&BTreeMap::from([
            (
                "default".to_string(),
                vec![PacerTunnel {
                    budget: LossBudget::Off,
                    ..tunnel("v1a2b", 9)
                }],
            ),
            ("lab".to_string(), vec![tunnel("vb1a2b", 10)]),
        ]));
        core.tick(at(3), 0);
        let status = core.status();
        assert_eq!(status["v1a2b"].budget_percent, None);
        assert_eq!(maps.ctl(10).map(|c| c.epoch), Some(2));
        assert_eq!(core.tunnels["v1a2b"].epoch, 3);
    }

    /// The stop writes every tunnel's control without MEASURE (ON was
    /// off since the first write).
    #[test]
    fn the_stop_clears_the_measuring() {
        let maps = Arc::new(FakeMaps::default());
        let mut core = core(&maps, &[tunnel("v1a2b", IF), tunnel("v1c3d", 8)]);
        core.tick(at(0), 0);
        core.stop(at(1));
        for ifindex in [IF, 8] {
            let ctl = maps.ctl(ifindex).unwrap();
            assert_eq!((ctl.flags, ctl.off_ns, ctl.epoch), (0, at(0), 3));
        }
    }

    /// With the loss budget off the law steers nothing, whatever the loss:
    /// the programs only measure, nothing is asked of fq, the status says
    /// why.
    #[test]
    fn the_budget_off_only_measures() {
        let maps = Arc::new(FakeMaps::default());
        let device = "v1off";
        let off = PacerTunnel {
            budget: LossBudget::Off,
            ..tunnel(device, IF)
        };
        let mut core = core(&maps, &[off]);
        let (mut sim, mut step) = (Sim::default(), 0);
        run(
            &mut core,
            &maps,
            &mut sim,
            &mut step,
            device,
            20,
            &transfer(5),
        );
        let ctl = maps.ctl(IF).unwrap();
        assert_eq!((ctl.flags, ctl.phase), (CF_MEASURE, PH_MEASURE));
        assert!(core.tunnels[device].law.is_none());
        assert!(!pacer_fq::wanted().contains_key(device));
        let status = &core.status()[device];
        assert_eq!(status.steering, Some(false));
        assert_eq!(
            status.steering_text().as_deref(),
            Some("off: the loss budget is off")
        );
    }

    /// `transfer(retrans)` in a LAN: a round trip of 0.3 ms.
    fn in_a_lan(retrans: u64) -> Traffic {
        Traffic {
            rtts: vec![0.0003],
            ..transfer(retrans)
        }
    }

    /// Stepping aside (DESIGN 1.7; 5 s here, 10 min in the daemon), in a
    /// LAN: the law acts from the first connection, with the windows only
    /// until a tick loses more than the budget, then it asks for fq;
    /// without loss over the budget or a queue it measures only, and its
    /// fq goes; the next loss over the budget makes it act again, with fq.
    /// (The loss of a tick counts once the transfer sent enough for its
    /// share: 300 segments in the last second at 1 %, here half a second.)
    #[test]
    fn a_tunnel_without_loss_steps_aside() {
        let maps = Arc::new(FakeMaps::default());
        let device = "v1aside";
        let mut core = core(&maps, &[tunnel(device, IF)]);
        core.params.aside_after = 5.0;
        let (mut sim, mut step) = (Sim::default(), 0);
        let wished = || pacer_fq::wanted().contains_key(device);
        run(
            &mut core,
            &maps,
            &mut sim,
            &mut step,
            device,
            5,
            &in_a_lan(0),
        );
        assert_eq!(maps.ctl(IF).unwrap().flags & CF_ON, CF_ON);
        assert!(!wished());
        let status = &core.status()[device];
        assert_eq!(status.why_not.as_deref(), Some(WHY_NO_LOSS));
        run(
            &mut core,
            &maps,
            &mut sim,
            &mut step,
            device,
            1,
            &in_a_lan(5),
        );
        assert!(wished());
        run(
            &mut core,
            &maps,
            &mut sim,
            &mut step,
            device,
            60,
            &in_a_lan(0),
        );
        let ctl = maps.ctl(IF).unwrap();
        assert_eq!((ctl.flags, ctl.phase), (CF_MEASURE, PH_MEASURE));
        assert!(!wished());
        let status = &core.status()[device];
        assert_eq!(status.why_not.as_deref(), Some(WHY_ASIDE));
        run(
            &mut core,
            &maps,
            &mut sim,
            &mut step,
            device,
            1,
            &in_a_lan(5),
        );
        assert_eq!(maps.ctl(IF).unwrap().flags & CF_ON, CF_ON);
        assert!(wished());
    }

    /// A tunnel in a LAN whose law stepped aside, and that then carries a
    /// few segments for 10 s (a keepalive at 0.7 ms, one segment of them
    /// sent again and D-SACKed later; three at once): none of it is a loss
    /// over the budget. The law stays aside: no window, no fq. Before, the
    /// first one (one segment sent again with one sent anew) made it act
    /// at a window of 4 MSS ("act, DOWN, CRUISE (W 5384, edge 5276)" at an
    /// MSS of 1346), which capped the next transfer. A transfer's loss over
    /// the budget brings it back.
    #[test]
    fn a_near_idle_tunnel_in_a_lan_stays_aside() {
        let maps = Arc::new(FakeMaps::default());
        let device = "v1idle";
        let mut core = core(&maps, &[tunnel(device, IF)]);
        core.params.aside_after = 5.0;
        let (mut sim, mut step) = (Sim::default(), 0);
        let wished = || pacer_fq::wanted().contains_key(device);
        run(
            &mut core,
            &maps,
            &mut sim,
            &mut step,
            device,
            60,
            &in_a_lan(0),
        );
        assert_eq!(maps.ctl(IF).unwrap().flags, CF_MEASURE);
        // `sent` segments sent anew in a tick, `retrans` sent again, `dsack`
        // of them reported twice; one segment in flight.
        let few = |sent: u64, retrans: u64, dsack: u64| Traffic {
            delivered: 60 * sent,
            sent_segs: sent,
            retrans,
            dsack,
            rtts: vec![0.0007],
            fl: vec![1448],
            act: 1,
            ..Traffic::default()
        };
        for k in 0..100 {
            let traffic = match k % 20 {
                0 => few(1, 1, 0),
                3 => few(0, 0, 1),
                10 => few(2, 3, 0),
                _ => few(0, 0, 0),
            };
            run(&mut core, &maps, &mut sim, &mut step, device, 1, &traffic);
            let ctl = maps.ctl(IF).unwrap();
            assert_eq!((ctl.flags, ctl.phase), (CF_MEASURE, PH_MEASURE), "tick {k}");
            assert!(!wished(), "tick {k}");
        }
        assert_eq!(core.status()[device].why_not.as_deref(), Some(WHY_ASIDE));
        run(
            &mut core,
            &maps,
            &mut sim,
            &mut step,
            device,
            4,
            &in_a_lan(0),
        );
        assert_eq!(maps.ctl(IF).unwrap().flags, CF_MEASURE);
        run(
            &mut core,
            &maps,
            &mut sim,
            &mut step,
            device,
            1,
            &in_a_lan(5),
        );
        assert_eq!(maps.ctl(IF).unwrap().flags & CF_ON, CF_ON);
        assert!(wished());
    }

    /// A tunnel in no LAN (a round trip of 20 ms) asks for fq from its
    /// law's first tick on, without a loss: its first slow start leaves
    /// paced once fq is there. Its law does not step aside: without loss
    /// or a queue it acts on, fq stays and paces the next transfer. One
    /// whose probes answer within 2 ms is in a LAN, whatever the round trip
    /// of its TCP (a queue in the LAN).
    #[test]
    fn a_tunnel_in_no_lan_is_paced_while_its_law_acts() {
        let maps = Arc::new(FakeMaps::default());
        let device = "v1wan";
        let mut core = core(&maps, &[tunnel(device, IF)]);
        core.params.aside_after = 5.0;
        let (mut sim, mut step) = (Sim::default(), 0);
        let wished = || pacer_fq::wanted().contains_key(device);
        let mut ticks = |core: &mut Core, n| {
            run(core, &maps, &mut sim, &mut step, device, n, &transfer(0));
            maps.ctl(IF).unwrap()
        };
        // (The first tick reads the counters; the second has the deltas.)
        let ctl = ticks(&mut core, 2);
        assert_eq!(ctl.flags & (CF_ON | CF_PACE), CF_ON);
        assert!(wished());
        let status = &core.status()[device];
        assert_eq!(status.why_not.as_deref(), Some("fq is not in place yet"));
        // fq is in place, the next feed says so.
        let paced = PacerTunnel {
            paced: true,
            ..tunnel(device, IF)
        };
        core.follow(&BTreeMap::from([("default".to_string(), vec![paced])]));
        let ctl = ticks(&mut core, 1);
        assert_eq!(ctl.flags & (CF_ON | CF_PACE), CF_ON | CF_PACE);
        assert_eq!(core.status()[device].why_not, None);
        // No loss and no queue for 5 s: the law acts on, paced, with fq.
        let ctl = ticks(&mut core, 60);
        assert_eq!(ctl.flags & (CF_ON | CF_PACE), CF_ON | CF_PACE);
        assert_ne!(ctl.phase, PH_MEASURE);
        assert!(wished());
        assert_eq!(core.status()[device].why_not, None);

        let device = "v1lanq";
        let lan = PacerTunnel {
            rtt: Some(0.0005),
            ..tunnel(device, IF + 1)
        };
        let mut core = self::core(&maps, &[lan]);
        let mut sim = Sim::default();
        for step in 0..2 {
            let epoch = core.tunnels[device].epoch;
            maps.put_stat(IF + 1, &sim.tick(epoch, &transfer(0)));
            core.tick(at(step), 0);
        }
        assert_eq!(maps.ctl(IF + 1).unwrap().flags & CF_ON, CF_ON);
        assert!(!pacer_fq::wanted().contains_key(device));
        let status = &core.status()[device];
        assert_eq!(status.why_not.as_deref(), Some(WHY_NO_LOSS));
    }

    /// While the fq a tunnel asked for is not in place, a loss of a
    /// device's slow start sets no edge: its law stays in STARTUP. Not for
    /// more than 5 s: then a loss sets the edge all the same.
    #[test]
    fn a_slow_start_that_loses_before_its_fq_came_sets_no_edge() {
        let maps = Arc::new(FakeMaps::default());
        let device = "v1soon";
        let mut core = core(&maps, &[tunnel(device, IF)]);
        let (mut sim, mut step) = (Sim::default(), 0);
        let mut ticks = |core: &mut Core, n, retrans| {
            run(
                core,
                &maps,
                &mut sim,
                &mut step,
                device,
                n,
                &transfer(retrans),
            );
            let o = core.tunnels[device].out.clone().unwrap();
            (o.phase, o.w_hi, o.events)
        };
        // Asked for in the second tick (the first with the deltas).
        ticks(&mut core, 2, 0);
        assert!(pacer_fq::wanted().contains_key(device));
        let (phase, w_hi, events) = ticks(&mut core, 1, 5);
        assert_eq!(phase, law::Phase::Startup);
        assert!(w_hi.is_none());
        assert_eq!(events, ["STARTUP loss before pacing"]);
        // fq does not come: 4.9 s after it was asked for, then 5 s.
        ticks(&mut core, 47, 0);
        let (phase, w_hi, _) = ticks(&mut core, 1, 5);
        assert_eq!(phase, law::Phase::Startup);
        assert!(w_hi.is_none());
        let (phase, w_hi, events) = ticks(&mut core, 1, 5);
        assert_eq!(phase, law::Phase::Down, "{events:?}");
        assert!(w_hi.is_some());
    }

    /// What left before the departure times is lost and sent again up to a
    /// few round trips after they began: a loss of a device's slow start
    /// sets no edge in the tick in which the feed says fq is there (PACE
    /// is written at its end), nor in one that began within three round
    /// trips (60 ms here) of that write; the next one sets it.
    #[test]
    fn a_slow_start_that_loses_as_its_fq_comes_sets_no_edge() {
        let maps = Arc::new(FakeMaps::default());
        let device = "v1came";
        let mut core = core(&maps, &[tunnel(device, IF)]);
        let (mut sim, mut step) = (Sim::default(), 0);
        let mut ticks = |core: &mut Core, n, retrans| {
            run(
                core,
                &maps,
                &mut sim,
                &mut step,
                device,
                n,
                &transfer(retrans),
            );
            let o = core.tunnels[device].out.clone().unwrap();
            (o.phase, o.w_hi, o.events, maps.ctl(IF).unwrap().flags)
        };
        ticks(&mut core, 2, 0);
        assert!(pacer_fq::wanted().contains_key(device));
        let paced = PacerTunnel {
            paced: true,
            ..tunnel(device, IF)
        };
        core.follow(&BTreeMap::from([("default".to_string(), vec![paced])]));
        for _ in 0..2 {
            let (phase, w_hi, events, flags) = ticks(&mut core, 1, 5);
            assert_eq!((phase, w_hi), (law::Phase::Startup, None));
            assert_eq!(events, ["STARTUP loss before pacing"]);
            assert_eq!(flags & CF_PACE, CF_PACE);
        }
        let (phase, w_hi, events, _) = ticks(&mut core, 1, 5);
        assert_eq!(phase, law::Phase::Down, "{events:?}");
        assert!(w_hi.is_some());
    }

    /// The law found the edge where its start ended other than by stepping
    /// aside, or where its edge moved; a seed's edge is none, nor is a law
    /// that acts again without a loss.
    #[test]
    fn the_edge_is_found_where_the_start_ends_or_the_edge_moves() {
        let out = |phase: Phase, w_hi: Option<f64>| TickOut {
            w: 100_000.0,
            fair: 100_000.0,
            phase,
            bound: true,
            generation: 1,
            act: true,
            lost: false,
            cut_segs: 0,
            retrans_at_gen: 0,
            h_cut: 0.0,
            grow_k: 1.0,
            hold: 1.0,
            lead_max: 0.04,
            lead_ramp: 0.003,
            fq_limit: 0,
            fq_flow_limit: 0,
            w_hi,
            w_lo: None,
            w_knee: None,
            h: 0.0,
            class: Class::Cubic,
            competition: false,
            b: 0.0,
            interval: 0.0,
            t_probe: 0.0,
            knee_test: false,
            probes: 0,
            events: Vec::new(),
        };
        let found = |before: Option<(Phase, Option<f64>)>, (phase, w_hi): (Phase, Option<f64>)| {
            found_edge(before.map(|(p, w)| out(p, w)).as_ref(), &out(phase, w_hi))
        };
        let edge = Some(100_000.0);
        // The start goes on or steps aside; the seed's edge.
        assert!(!found(None, (Phase::Startup, None)));
        assert!(!found(None, (Phase::Seeded, edge)));
        assert!(!found(Some((Phase::Seeded, edge)), (Phase::Seeded, edge)));
        assert!(!found(Some((Phase::Startup, None)), (Phase::Measure, None)));
        // It ended at a loss, or the senders held the seed's window.
        assert!(found(None, (Phase::Down, edge)));
        assert!(found(Some((Phase::Startup, None)), (Phase::Down, edge)));
        assert!(found(Some((Phase::Seeded, edge)), (Phase::Refill, edge)));
        // Then only where the edge moved.
        assert!(found(
            Some((Phase::Up, edge)),
            (Phase::Down, Some(120_000.0))
        ));
        assert!(found(
            Some((Phase::Measure, edge)),
            (Phase::Down, Some(90_000.0))
        ));
        assert!(!found(Some((Phase::Cruise, edge)), (Phase::Refill, edge)));
        assert!(!found(Some((Phase::Measure, edge)), (Phase::Down, edge)));
    }

    /// Without a speed test what runs past its lead limit, and the drain
    /// after the stop, leave at 1 Gbit/s until the law found its edge, then
    /// at 1.25 x the bandwidth (1.25 MB/s here, 1024e9 / 1.5625e6 ns per
    /// KiB); with one at its rate throughout (its law starts from it).
    #[test]
    fn past_the_lead_limit_at_the_measured_line_once_the_law_found_its_edge() {
        for (line, start, before, after) in [
            (None, Phase::Startup, 8192, 655_360),
            (Some(50e6), Phase::Seeded, 20_480, 20_480),
        ] {
            let maps = Arc::new(FakeMaps::default());
            let device = "v1line";
            let paced = PacerTunnel {
                paced: true,
                line,
                ..tunnel(device, IF)
            };
            let mut core = core(&maps, &[paced]);
            let (mut sim, mut step) = (Sim::default(), 0);
            let mut ticks = |core: &mut Core, n, traffic: &Traffic| {
                run(core, &maps, &mut sim, &mut step, device, n, traffic);
                let o = core.tunnels[device].out.clone().unwrap();
                (o.phase, o.w_hi, maps.ctl(IF).unwrap().line_npk)
            };
            let (phase, w_hi, npk) = ticks(&mut core, 5, &transfer(0));
            assert_eq!((phase, w_hi, npk), (start, None, before));
            let lost = Traffic {
                retrans_ctl: 5,
                ..transfer(5)
            };
            let (phase, w_hi, npk) = ticks(&mut core, 1, &lost);
            assert_eq!((phase, npk), (Phase::Down, before), "{line:?}");
            assert!(w_hi.is_some());
            let (_, _, npk) = ticks(&mut core, 1, &transfer(0));
            assert!(npk.abs_diff(after) <= 1, "{line:?}: {npk}");
            core.stop(at(8));
            let ctl = maps.ctl(IF).unwrap();
            assert_eq!(ctl.flags & CF_ON, 0);
            assert!(
                ctl.line_npk.abs_diff(after) <= 1,
                "{line:?}: {}",
                ctl.line_npk
            );
        }
    }

    /// Departure times go on while the law acts, also once the tunnel lost
    /// nothing over its budget for a while, and PACE stays through the
    /// drain after the law stops acting, from `off_ns` for the lead limit
    /// (a frame without a time would pass those of its connection that
    /// wait in fq); only then the wish for fq goes.
    #[test]
    fn pace_stays_through_the_drain() {
        let device = "v1drain";
        let paced = PacerTunnel {
            paced: true,
            ..tunnel(device, IF)
        };
        let mut t = Tunnel::new(paced, "default", None);
        t.d = Decision {
            on: true,
            note: Some(Note {
                retrans_at_gen: 0,
                lead_max: 0.05,
                lead_ramp: 0.003,
                hold: 1.0,
                fq_limit: 10_000,
                fq_flow_limit: 1_000,
            }),
            ..Decision::off(WHY_NO_TCP)
        };
        let wished = || pacer_fq::wanted().contains_key(device);
        t.pace_ok = true;
        assert_eq!(t.ctl(None, at(0)).flags, CF_ON | CF_PACE);
        t.want_fq(at(0));
        assert!(wished());
        t.pace_ok = false;
        assert_eq!(t.ctl(None, at(1)).flags, CF_ON | CF_PACE);
        t.want_fq(at(1));
        assert!(wished());
        assert_eq!(t.why_not(), None);
        t.d.on = false;
        let ctl = t.ctl(None, at(2));
        assert_eq!((ctl.flags, ctl.off_ns), (CF_MEASURE | CF_PACE, at(2)));
        let lead = u64::from(ctl.lead_max);
        assert_eq!(lead, 50_000_000);
        t.want_fq(at(2));
        assert!(wished(), "what waits in fq drains first");
        let ctl = t.ctl(None, at(2) + lead - 1);
        assert_eq!(ctl.flags, CF_MEASURE | CF_PACE);
        let ctl = t.ctl(None, at(2) + lead);
        assert_eq!(ctl.flags, CF_MEASURE);
        t.want_fq(at(2) + lead);
        assert!(!wished());
    }

    /// The drain lasts until the latest departure time the programs wrote
    /// has passed (a capped connection waits at the line rate behind its
    /// queue, past the lead limit), as they kept it when their times
    /// stopped: under PACE every frame raises it to a millisecond ahead,
    /// read again it would never pass. A decision without a law (the
    /// budget off) has a shorter lead limit: the drain keeps the one it
    /// began with, the programs too, and ends no earlier.
    #[test]
    fn the_drain_lasts_until_what_waits_left() {
        let device = "v1late";
        let maps = FakeMaps::default();
        let paced = PacerTunnel {
            paced: true,
            ..tunnel(device, IF)
        };
        let mut t = Tunnel::new(paced, "default", None);
        t.d = Decision {
            on: true,
            note: Some(Note {
                retrans_at_gen: 0,
                lead_max: 0.165,
                lead_ramp: 0.108,
                hold: 1.0,
                fq_limit: 10_000,
                fq_flow_limit: 1_000,
            }),
            ..Decision::off(WHY_NO_TCP)
        };
        let wished = || pacer_fq::wanted().contains_key(device);
        let tick = |t: &mut Tunnel, now: u64| {
            let ctl = t.ctl(None, now);
            t.write(&maps, &ctl).unwrap();
            t.want_fq(now);
            ctl
        };
        t.pace_ok = true;
        assert_eq!(tick(&mut t, at(0)).flags, CF_ON | CF_PACE);
        assert!(wished());
        // The latest time written: 300 ms ahead, behind a capped queue.
        let state = |t_hi| TunState {
            t_hi,
            ..TunState::default()
        };
        let end = at(1) + 300_000_000;
        maps.put_state(IF, &state(end));
        t.d = Decision::off(WHY_BUDGET_OFF);
        t.pace_ok = false;
        let ctl = tick(&mut t, at(1));
        assert_eq!(
            (ctl.flags, ctl.off_ns, ctl.lead_max),
            (CF_MEASURE | CF_PACE, at(1), 165_000_000)
        );
        assert!(wished());
        // Frames without a time of their own raise it on.
        maps.put_state(IF, &state(end + 1_048_576));
        for now in [at(1) + 165_000_000, end - 1] {
            let ctl = tick(&mut t, now);
            assert_eq!(
                (ctl.flags, ctl.lead_max),
                (CF_MEASURE | CF_PACE, 165_000_000)
            );
            assert!(wished(), "what waits in fq drains first");
        }
        let ctl = tick(&mut t, end);
        assert_eq!((ctl.flags, ctl.lead_max), (CF_MEASURE, 20_000_000));
        assert!(!wished());
    }

    /// A law made anew after the budget was off goes on after the
    /// generations of the one before, its cut counting from the counter of
    /// the controlled retransmissions as it is: the programs keep the cut
    /// of the old law's probe by its generation (it would cap the new
    /// law's window and keep its probe from being cut) and the counter
    /// (counted from 0, the first retransmission would cut the new probe).
    /// Until its first connection the status says that none came since.
    #[test]
    fn a_law_anew_goes_on_after_the_one_before() {
        let maps = Arc::new(FakeMaps::default());
        let device = "v1again";
        let spec = tunnel(device, IF);
        let mut core = core(&maps, std::slice::from_ref(&spec));
        let (mut sim, mut step) = (Sim::default(), 0);
        let lossy = Traffic {
            retrans_ctl: 5,
            ..transfer(5)
        };
        run(
            &mut core,
            &maps,
            &mut sim,
            &mut step,
            device,
            2,
            &transfer(0),
        );
        let first = maps.ctl(IF).unwrap();
        assert_eq!(first.flags & (CF_ON | CF_CUT), CF_ON | CF_CUT);
        assert_eq!(first.generation, 0);
        // The programs cut the first probe, in generation 0.
        let cut = TunState {
            cut: (u64::from(CUT_TAG) << 32) | 40_000,
            cut_inflight: 60_000,
            cut_ns: at(step),
            ..TunState::default()
        };
        maps.put_state(IF, &cut);
        run(&mut core, &maps, &mut sim, &mut step, device, 3, &lossy);
        let old = core.tunnels[device].generation;
        let set_budget = |core: &mut Core, budget| {
            let spec = PacerTunnel {
                budget,
                ..spec.clone()
            };
            core.follow(&BTreeMap::from([("default".to_string(), vec![spec])]));
        };
        set_budget(&mut core, LossBudget::Off);
        run(&mut core, &maps, &mut sim, &mut step, device, 2, &lossy);
        assert!(core.tunnels[device].law.is_none());
        set_budget(&mut core, LossBudget::Auto);
        run(
            &mut core,
            &maps,
            &mut sim,
            &mut step,
            device,
            1,
            &Traffic::default(),
        );
        let status = &core.status()[device];
        assert_eq!(
            status.steering_text().as_deref(),
            Some("off: no TCP through it since the loss budget is on again")
        );
        run(
            &mut core,
            &maps,
            &mut sim,
            &mut step,
            device,
            1,
            &transfer(0),
        );
        let ctl = maps.ctl(IF).unwrap();
        assert_eq!(ctl.flags & (CF_ON | CF_CUT), CF_ON | CF_CUT);
        assert_eq!(ctl.generation, old + 1, "after the old law's {old}");
        assert_ne!(cut.cut >> 32, u64::from(ctl.generation ^ CUT_TAG));
        assert!(sim.stat.retrans_ctl > 0);
        assert_eq!(ctl.retrans_at_gen, sim.stat.retrans_ctl);
    }

    /// The seeds go into their file every 5 min on a thread of their own
    /// (a write ends with two fsyncs: the ticks never wait for the disk),
    /// at the stop here; a write that failed is done again by the next.
    #[test]
    fn the_seeds_are_written_off_the_tick() {
        let dir = std::env::temp_dir().join(format!("wl-pacer-seeds-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("pacer.json");
        let maps = Arc::new(FakeMaps::default());
        let mut core = core(&maps, &[tunnel("v1a2b", IF)]);
        core.seeds_path = Some(path.clone());
        let keep = |core: &mut Core, w_hi| {
            let seed = Seed {
                w_hi,
                bhat: 1e6,
                t: 1.0,
            };
            core.tunnels.get_mut("v1a2b").unwrap().seed = Some(seed);
            BTreeMap::from([("v1a2b".to_string(), seed)])
        };
        let written = |core: &Core| {
            let deadline = Instant::now() + Duration::from_secs(10);
            while core
                .seeds_writing
                .as_ref()
                .is_some_and(|w| !w.is_finished())
                && Instant::now() < deadline
            {
                std::thread::sleep(Duration::from_millis(5));
            }
        };
        let seeds = keep(&mut core, 100_000.0);
        core.save_seeds(Some(SEEDS_EVERY_NS));
        let writing = core.seeds_writing.as_ref().expect("a thread writes them");
        assert_eq!(writing.thread().name(), Some("pacer-seeds"));
        written(&core);
        assert_eq!(read_seeds(&path), seeds);
        // Not again within 5 min; at the stop, here.
        let seeds = keep(&mut core, 120_000.0);
        core.save_seeds(Some(SEEDS_EVERY_NS + 1));
        assert!(core.seeds_writing.is_none());
        core.save_seeds(None);
        assert_eq!(read_seeds(&path), seeds);
        // A write that failed (no directory where the file is).
        let seeds = keep(&mut core, 130_000.0);
        core.seeds_path = Some(path.join("pacer.json"));
        core.save_seeds(Some(2 * SEEDS_EVERY_NS));
        written(&core);
        core.seeds_path = Some(path.clone());
        core.save_seeds(Some(3 * SEEDS_EVERY_NS));
        written(&core);
        assert_eq!(read_seeds(&path), seeds);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A tunnel with two lanes: a law per lane from its seed (kept by its
    /// lane and its port on the wire), their windows, shares and the lanes
    /// that are live in the control, a line per lane in the status, the
    /// seeds kept by lane; a lane given another port starts without the
    /// old one's seed, which stays under the old key.
    #[test]
    fn a_tunnel_with_lanes_runs_a_law_per_lane() {
        let maps = Arc::new(FakeMaps::default());
        let device = "v1lane";
        let lanes = vec![
            LaneFeed {
                lane: 0,
                port: 0,
                live: true,
            },
            LaneFeed {
                lane: 1,
                port: 61423,
                live: true,
            },
        ];
        let spec = PacerTunnel {
            lanes: lanes.clone(),
            ..tunnel(device, IF)
        };
        let seed = |w_hi: f64| Seed {
            w_hi,
            bhat: w_hi / 0.02,
            t: unix_now(),
        };
        let mut core = Core::new(maps.clone(), || "cubic".to_string());
        core.seeds.insert(format!("{device}/0"), seed(60_000.0));
        core.seeds
            .insert(format!("{device}/1@61423"), seed(40_000.0));
        core.follow(&BTreeMap::from([(
            "default".to_string(),
            vec![spec.clone()],
        )]));
        assert_eq!(core.tunnels[device].lanes.len(), 2);
        let (mut sim, mut sims) = (Sim::default(), [Sim::default(), Sim::default()]);
        for step in 0..40 {
            let epoch = core.tunnels[device].epoch;
            maps.put_stat(IF, &sim.tick(epoch, &transfer(0)));
            for (lane, sim) in sims.iter_mut().enumerate() {
                maps.put_lane_stat(IF, lane as u32, &sim.tick(epoch, &transfer(0)));
            }
            core.tick(at(step), 0);
        }
        let tunnel = &core.tunnels[device];
        assert!(
            tunnel.lanes.iter().all(|l| l.law.is_some()),
            "a law per lane"
        );
        let ctl = maps.ctl(IF).unwrap();
        assert_eq!(ctl.lane_live, 0b11);
        assert!(ctl.flags & CF_ON != 0);
        for (lane, part) in ctl.lanes.iter().take(2).enumerate() {
            assert!(part.allow > 0 && part.fair > 0, "lane {lane}: {part:?}");
        }
        assert_eq!(ctl.lanes[2], CtlLane::default());
        let status = &core.status()[device];
        assert_eq!(status.lanes.len(), 2);
        assert_eq!(status.lanes[1].port, Some(61423));
        // (Counted from 1 in its text.)
        assert!(status.lanes[1].text().starts_with("lane 2 (UDP 61423): "));
        core.save_seeds(None);
        assert!(core.seeds.contains_key(&format!("{device}/1@61423")));
        // Lane 1 on another port: no seed of the old one.
        let mut moved = lanes;
        moved[1].port = 50000;
        let spec = PacerTunnel {
            lanes: moved,
            ..spec
        };
        core.follow(&BTreeMap::from([("default".to_string(), vec![spec])]));
        let tunnel = &core.tunnels[device];
        assert!(tunnel.lanes[1].law.is_none() && tunnel.lanes[1].seed.is_none());
        assert!(tunnel.lanes[0].law.is_some());
        assert!(core.seeds.contains_key(&format!("{device}/1@61423")));
        // A tunnel without lanes keeps no lane in its control.
        let plain = Arc::new(FakeMaps::default());
        let mut core = core_of(&plain, &[tunnel_plain(device)]);
        let mut sim = Sim::default();
        for step in 0..5 {
            let epoch = core.tunnels[device].epoch;
            plain.put_stat(IF, &sim.tick(epoch, &transfer(0)));
            core.tick(at(step), 0);
        }
        let ctl = plain.ctl(IF).unwrap();
        assert_eq!(ctl.lane_live, 0);
        assert!(ctl.lanes.iter().all(|l| *l == CtlLane::default()));
        assert!(core.status()[device].lanes.is_empty());
    }

    /// A lane stays known while it is quiet: 10 s after its last transfer
    /// its estimates have no round trip, its status still has the least it
    /// measured (not that of the last segment before, whose ACK came late),
    /// for the steering's weights. The other lane's is the one of its
    /// transfer that goes on; a lane that never carried a thing has none,
    /// and once all are quiet, none has one as long as that lane has none.
    #[test]
    fn a_quiet_lane_keeps_its_least_round_trip() {
        let maps = Arc::new(FakeMaps::default());
        let device = "v1lane";
        let lane = |lane: u8| LaneFeed {
            lane,
            port: 50_000 + u16::from(lane),
            live: true,
        };
        let spec = PacerTunnel {
            lanes: vec![lane(0), lane(1), lane(2)],
            ..tunnel(device, IF)
        };
        let mut core = core(&maps, &[spec]);
        let mut sim = Sim::default();
        let mut sims = [Sim::default(), Sim::default(), Sim::default()];
        // The round trips the status has after the ticks up to `until`:
        // lane 0 carries something for 2 s (its last round trip 60 ms),
        // lane 1 up to 15 s, lane 2 between 40 and 41 s.
        let mut step = 0;
        let mut rtts = |core: &mut Core, until: u64| -> Vec<Option<f64>> {
            while step < until {
                let epoch = core.tunnels[device].epoch;
                maps.put_stat(IF, &sim.tick(epoch, &transfer(0)));
                for (lane, sim) in (0u32..).zip(&mut sims) {
                    let traffic = match (lane, step) {
                        (0, 0..20) | (1, 0..150) | (2, 400..410) => transfer(0),
                        (0, 20) => Traffic {
                            rtts: vec![0.060],
                            ..transfer(0)
                        },
                        _ => Traffic::default(),
                    };
                    maps.put_lane_stat(IF, lane, &sim.tick(epoch, &traffic));
                }
                core.tick(at(step), 0);
                step += 1;
            }
            let lanes = core.status()[device].lanes.clone();
            lanes.iter().map(|l| l.rtt_min_ms.map(f64::round)).collect()
        };
        let known = Some(20.0);
        assert_eq!(rtts(&mut core, 150), [known, known, None]);
        assert_eq!(
            core.tunnels[device].lanes[0].e.map(|e| e.r_min),
            Some(0.0),
            "lane 0 is quiet"
        );
        assert_eq!(rtts(&mut core, 400), [None, None, None]);
        // Once every lane measured its own, they stay.
        assert_eq!(rtts(&mut core, 600), [known, known, known]);
    }

    /// A tunnel whose lanes are gone holds its law's probes for none. The
    /// hold of its last tick with lanes stayed, and its law held every due
    /// probe and knee test for as long as the tunnel ran without lanes.
    #[test]
    fn a_tunnel_whose_lanes_are_gone_holds_no_probe() {
        let maps = Arc::new(FakeMaps::default());
        let device = "v1unlane";
        let lanes = vec![
            LaneFeed {
                lane: 0,
                port: 0,
                live: true,
            },
            LaneFeed {
                lane: 1,
                port: 61423,
                live: true,
            },
        ];
        let spec = PacerTunnel {
            lanes,
            ..tunnel(device, IF)
        };
        let mut core = core(&maps, &[spec]);
        let (mut sim, mut sims) = (Sim::default(), [Sim::default(), Sim::default()]);
        for step in 0..5 {
            let epoch = core.tunnels[device].epoch;
            maps.put_stat(IF, &sim.tick(epoch, &transfer(0)));
            for (lane, sim) in sims.iter_mut().enumerate() {
                maps.put_lane_stat(IF, lane as u32, &sim.tick(epoch, &transfer(0)));
            }
            core.tick(at(step), 0);
        }
        // Its last tick with lanes held its law (a lane's probe ran).
        core.tunnels.get_mut(device).unwrap().hold = true;
        core.follow(&BTreeMap::from([(
            "default".to_string(),
            vec![tunnel(device, IF)],
        )]));
        assert!(core.tunnels[device].lanes.is_empty());
        let epoch = core.tunnels[device].epoch;
        maps.put_stat(IF, &sim.tick(epoch, &transfer(0)));
        core.tick(at(5), 0);
        assert!(!core.tunnels[device].hold, "the law holds its probe");
    }

    /// One connection on one lane of a tunnel (the other lane idle) is held
    /// by its lane's law alone. A tunnel law in STARTUP whose window binds
    /// nothing holds no lane law's probe (with one busy lane its STARTUP
    /// never met a loss, and the lane's probe never came); the tunnel's
    /// window over the lane busy alone leaves the lane's window room, also
    /// above the tunnel's edge (it held the connection at that edge, and
    /// neither law could raise it). Both held one connection at 13-50
    /// Mbit/s on a real line.
    #[test]
    fn one_connection_on_a_lane_is_held_by_its_lane_s_law_alone() {
        let device = "v1alone";
        let lanes = vec![
            LaneFeed {
                lane: 0,
                port: 0,
                live: true,
            },
            LaneFeed {
                lane: 1,
                port: 61423,
                live: true,
            },
        ];
        let seed = |w_hi: f64| Seed {
            w_hi,
            bhat: w_hi / 0.02,
            t: unix_now(),
        };
        // The connection on lane 1, at its lane's allowance (every ACK).
        let busy = Traffic {
            lim_acks: 1,
            ..transfer(0)
        };
        let run = |seeds: &[(String, Seed)], ticks: u64| {
            let maps = Arc::new(FakeMaps::default());
            let mut core = Core::new(maps.clone(), || "cubic".to_string());
            core.seeds.extend(seeds.iter().cloned());
            let spec = PacerTunnel {
                lanes: lanes.clone(),
                ..tunnel(device, IF)
            };
            core.follow(&BTreeMap::from([("default".to_string(), vec![spec])]));
            let (mut sim, mut sims) = (Sim::default(), [Sim::default(), Sim::default()]);
            for step in 0..ticks {
                let epoch = core.tunnels[device].epoch;
                maps.put_stat(IF, &sim.tick(epoch, &busy));
                maps.put_lane_stat(IF, 0, &sims[0].tick(epoch, &Traffic::default()));
                maps.put_lane_stat(IF, 1, &sims[1].tick(epoch, &busy));
                core.tick(at(step), 0);
            }
            (core, maps)
        };
        // No seed of the tunnel's: its law in STARTUP; lane 1 from its own,
        // its first probe due about 10 s on.
        let (core, _) = run(&[(format!("{device}/1@61423"), seed(50_000.0))], 150);
        let tunnel = &core.tunnels[device];
        assert_eq!(tunnel.out.as_ref().map(|o| o.phase), Some(Phase::Startup));
        let probes = tunnel.lanes[1].out.as_ref().map_or(0, |o| o.probes);
        assert!(probes > 0, "the tunnel's STARTUP held lane 1's probe");
        // The tunnel's edge 50 KB, lane 1's 200 KB.
        let (core, maps) = run(
            &[
                (device.to_string(), seed(50_000.0)),
                (format!("{device}/1@61423"), seed(200_000.0)),
            ],
            20,
        );
        assert_eq!(core.tunnels[device].alone, Some(1));
        let ctl = maps.ctl(IF).unwrap();
        let lane = ctl.lanes[1].allow;
        assert!(lane > 150_000, "lane 1's window {lane}");
        assert!(
            ctl.allow >= lane + 8 * MSS_DEFAULT,
            "the tunnel's window {} holds lane 1's {lane}",
            ctl.allow
        );
    }

    /// Lanes 0 and 1 (on UDP 61423 on the wire), both live.
    fn two_lanes() -> Vec<LaneFeed> {
        vec![
            LaneFeed {
                lane: 0,
                port: 0,
                live: true,
            },
            LaneFeed {
                lane: 1,
                port: 61423,
                live: true,
            },
        ]
    }

    /// A lane's law from the tunnel's edge (no seed of its own) holds that
    /// edge as provisional: its first probe is the early one (it grew 1.5 %
    /// per tick from a low edge, 15 s to the line). While its lane is busy
    /// alone, the tunnel's law holds its probes and takes the edge the
    /// lane's law measured as its own (it stayed at its old edge, where its
    /// window held two busy lanes again).
    #[test]
    fn a_lane_from_the_tunnel_s_edge_probes_early_and_its_edge_is_the_tunnel_s() {
        let device = "v1early";
        let maps = Arc::new(FakeMaps::default());
        let mut core = Core::new(maps.clone(), || "cubic".to_string());
        let seed = Seed {
            w_hi: 50_000.0,
            bhat: 2_500_000.0,
            t: unix_now(),
        };
        core.seeds.insert(device.to_string(), seed);
        let spec = PacerTunnel {
            lanes: two_lanes(),
            ..tunnel(device, IF)
        };
        core.follow(&BTreeMap::from([("default".to_string(), vec![spec])]));
        // The connection on lane 1, at its lane's allowance (every ACK), 60
        // KB in flight; once its probe runs, a tick that loses 5 of 87.
        let busy = Traffic {
            lim_acks: 1,
            ..transfer(0)
        };
        let lossy = Traffic {
            retrans: 5,
            retrans_ctl: 5,
            ..busy.clone()
        };
        let (mut sim, mut sims) = (Sim::default(), [Sim::default(), Sim::default()]);
        let (mut early, mut up, mut held) = (false, 0, true);
        for step in 0..80 {
            let traffic = if up == 3 { &lossy } else { &busy };
            let epoch = core.tunnels[device].epoch;
            maps.put_stat(IF, &sim.tick(epoch, traffic));
            maps.put_lane_stat(IF, 0, &sims[0].tick(epoch, &Traffic::default()));
            maps.put_lane_stat(IF, 1, &sims[1].tick(epoch, traffic));
            core.tick(at(step), 0);
            let tunnel = &core.tunnels[device];
            let Some(o) = tunnel.lanes[1].out.as_ref() else {
                continue;
            };
            early |= o.events.iter().any(|e| e == "early probe");
            if tunnel.alone == Some(1) && step > 10 {
                held &= tunnel.hold;
            }
            if o.phase == Phase::Up || up > 0 {
                up += 1;
            }
        }
        assert!(early, "lane 1's first probe was no early one");
        assert!(up > 3, "lane 1's probe never ran");
        let tunnel = &core.tunnels[device];
        assert!(held, "the tunnel's law took a turn beside lane 1");
        let lane = tunnel.lanes[1].law.as_ref().and_then(Law::seed);
        let lane = lane.map(|(w_hi, _, _)| w_hi).unwrap_or(0.0);
        assert!(lane > 50_000.0, "lane 1's edge {lane}");
        let edge = tunnel.out.as_ref().and_then(|o| o.w_hi);
        assert_eq!(edge, Some(lane), "the tunnel's edge");
    }

    /// A tunnel's law without a seed of its own starts from the sum of its
    /// lanes' seeds as old as the oldest of them: from seeds two hours old
    /// in STARTUP (it took them for fresh, and a lane's seed is kept for
    /// days).
    #[test]
    fn a_sum_of_old_lane_seeds_is_no_fresh_seed() {
        let device = "v1oldlanes";
        let maps = Arc::new(FakeMaps::default());
        let mut core = Core::new(maps.clone(), || "cubic".to_string());
        let old = Seed {
            w_hi: 200_000.0,
            bhat: 10_000_000.0,
            t: unix_now() - 7200.0,
        };
        core.seeds.insert(format!("{device}/0"), old);
        core.seeds.insert(format!("{device}/1@61423"), old);
        let spec = PacerTunnel {
            lanes: two_lanes(),
            ..tunnel(device, IF)
        };
        core.follow(&BTreeMap::from([("default".to_string(), vec![spec])]));
        let mut sim = Sim::default();
        run(&mut core, &maps, &mut sim, &mut 0, device, 3, &transfer(0));
        let phase = core.tunnels[device].out.as_ref().map(|o| o.phase);
        assert_eq!(phase, Some(Phase::Startup));
    }

    /// A cut of the programs in a second whose losses were a lane's is not
    /// the tunnel law's: its law begins a new generation, which that cut
    /// caps no more. A STARTUP over one busy lane met no loss of its own
    /// and kept its generation: the cut of the device's first burst held
    /// one connection at a fifth of the line for good.
    #[test]
    fn a_cut_for_a_lane_s_loss_caps_the_tunnel_s_window_no_more() {
        let device = "v1notours";
        let maps = Arc::new(FakeMaps::default());
        let mut core = Core::new(maps.clone(), || "cubic".to_string());
        let spec = PacerTunnel {
            lanes: vec![
                LaneFeed {
                    lane: 0,
                    port: 0,
                    live: true,
                },
                LaneFeed {
                    lane: 1,
                    port: 61423,
                    live: true,
                },
            ],
            ..tunnel(device, IF)
        };
        core.follow(&BTreeMap::from([("default".to_string(), vec![spec])]));
        let (mut sim, mut sims) = (Sim::default(), [Sim::default(), Sim::default()]);
        let mut tick = |core: &mut Core, step: u64, t: &Traffic| {
            let epoch = core.tunnels[device].epoch;
            maps.put_stat(IF, &sim.tick(epoch, t));
            maps.put_lane_stat(IF, 0, &sims[0].tick(epoch, &Traffic::default()));
            maps.put_lane_stat(IF, 1, &sims[1].tick(epoch, t));
            core.tick(at(step), 0);
        };
        for step in 0..5 {
            tick(&mut core, step, &transfer(0));
        }
        assert_eq!(maps.ctl(IF).unwrap().generation, 0);
        // The device's first burst lost on lane 1, and the programs cut
        // generation 0.
        maps.put_state(
            IF,
            &TunState {
                cut: (u64::from(CUT_TAG) << 32) | 40_000,
                cut_inflight: 60_000,
                cut_ns: at(5),
                ..TunState::default()
            },
        );
        let lossy = Traffic {
            retrans_ctl: 20,
            ..transfer(20)
        };
        tick(&mut core, 5, &lossy);
        let tunnel = &core.tunnels[device];
        assert!(tunnel.path_second);
        assert_eq!(
            tunnel.out.as_ref().map(|o| (o.phase, o.w_hi)),
            Some((Phase::Startup, None))
        );
        assert_ne!(
            maps.ctl(IF).unwrap().generation,
            0,
            "the cut for lane 1's loss caps the tunnel's window"
        );
    }

    fn core_of(maps: &Arc<FakeMaps>, tunnels: &[PacerTunnel]) -> Core {
        core(maps, tunnels)
    }

    fn tunnel_plain(device: &str) -> PacerTunnel {
        tunnel(device, IF)
    }

    /// The seed of a tunnel is the edge its law measured, from when it
    /// measured it: an hour and a minute without traffic later it is too
    /// old, and the law of the tunnel made anew starts in STARTUP. Before,
    /// each save stamped it with its own time (every 5 min while the law
    /// ran), and no edge ever aged out.
    #[test]
    fn a_seed_ages_from_its_edge() {
        let maps = Arc::new(FakeMaps::default());
        let device = "v1seed";
        let mut core = core(&maps, &[tunnel(device, IF)]);
        let (mut sim, mut step) = (Sim::default(), 0);
        // A transfer in a LAN whose slow start loses: STARTUP's edge.
        run(
            &mut core,
            &maps,
            &mut sim,
            &mut step,
            device,
            5,
            &in_a_lan(0),
        );
        run(
            &mut core,
            &maps,
            &mut sim,
            &mut step,
            device,
            1,
            &in_a_lan(20),
        );
        let o = core.tunnels[device].out.clone().unwrap();
        assert_eq!(o.phase, law::Phase::Down, "{:?}", o.events);
        let seed = core.tunnels[device].seed().expect("a seed");
        assert!((unix_now() - seed.t).abs() < 1.0, "t {}", seed.t);
        run(
            &mut core,
            &maps,
            &mut sim,
            &mut step,
            device,
            36_600,
            &Traffic::default(),
        );
        let seed = core.tunnels[device].seed().expect("a seed");
        let age = unix_now() - seed.t;
        assert!(age >= 3600.0, "{age} s old");
        let anew = tunnel(device, IF + 1);
        core.follow(&BTreeMap::from([("default".to_string(), vec![anew])]));
        let mut sim = Sim::default();
        for _ in 0..2 {
            let epoch = core.tunnels[device].epoch;
            maps.put_stat(IF + 1, &sim.tick(epoch, &in_a_lan(0)));
            core.tick(at(step), 0);
            step += 1;
        }
        let o = core.tunnels[device].out.clone().unwrap();
        assert_eq!(o.phase, law::Phase::Startup, "{:?}", o.events);
    }

    /// A seed that older versions kept of a near-idle tunnel (its edge
    /// 0.98 x 4 MSS at an MSS of 1346, its bandwidth 0 or 52 bytes per
    /// second, as the daemon showed them) is none: the law starts in
    /// STARTUP, not SEEDED at the floor, and the seed goes from the file.
    /// One of a transfer is kept.
    #[test]
    fn a_seed_of_a_near_idle_tunnel_is_none() {
        let maps = Arc::new(FakeMaps::default());
        let device = "v1floor";
        for (w_hi, bhat, kept) in [
            (5276.32, 0.0, false),
            (5276.32, 51.99, false),
            (250_000.0, 51.99, false),
            (250_000.0, 1.25e6, true),
        ] {
            let mut core = Core::new(maps.clone(), || "cubic".to_string());
            let seed = Seed {
                w_hi,
                bhat,
                t: unix_now() - 60.0,
            };
            core.seeds = BTreeMap::from([(device.to_string(), seed)]);
            let spec = PacerTunnel {
                mss: 1346,
                ..tunnel(device, IF)
            };
            core.follow(&BTreeMap::from([("default".to_string(), vec![spec])]));
            assert_eq!(core.tunnels[device].seed.is_some(), kept, "{seed:?}");
            assert_eq!(core.seeds.contains_key(device), kept, "{seed:?}");
            let mut sim = Sim::default();
            let mut step = 0;
            run(
                &mut core,
                &maps,
                &mut sim,
                &mut step,
                device,
                2,
                &in_a_lan(0),
            );
            let o = core.tunnels[device].out.clone().unwrap();
            let want = if kept {
                law::Phase::Seeded
            } else {
                law::Phase::Startup
            };
            assert_eq!(o.phase, want, "{seed:?}: {:?}", o.events);
        }
    }

    /// A map that fails: the status notes why, the thread goes on, the
    /// next tick that passes clears it; the numbers of the status.
    #[test]
    fn errors_are_noted_and_pass() {
        let maps = Arc::new(FakeMaps::default());
        let mut core = core(&maps, &[tunnel("v1a2b", IF)]);
        let mut sim = Sim::default();
        let mut step = 0;
        let mut tick = |core: &mut Core, t: &Traffic| {
            let epoch = core.tunnels["v1a2b"].epoch;
            maps.put_stat(IF, &sim.tick(epoch, t));
            core.tick(at(step), 0);
            step += 1;
        };
        let busy = Traffic {
            delivered: 1_250_000,
            sent_segs: 1000,
            retrans: 3,
            dsack: 1,
            late: 2,
            rtts: vec![0.020],
            fl: vec![200_000, 300_000],
            act: 3,
            act_own: 1,
            own: 300_000,
            nontcp: 50_000,
            ..Traffic::default()
        };
        tick(&mut core, &Traffic::default());
        for _ in 0..10 {
            tick(&mut core, &busy);
        }
        let status = core.status()["v1a2b"].clone();
        assert_eq!(status.note, None);
        assert_eq!(status.rate_bps, Some(100_000_000));
        assert_eq!(status.bandwidth_bps, Some(100_000_000));
        assert_eq!(status.in_flight_bytes, Some(250_000));
        assert_eq!(
            (status.connections, status.own_connections),
            (Some(3), Some(1))
        );
        assert_eq!(
            (
                status.retrans_segs_60s,
                status.dsack_segs_60s,
                status.late_segs_60s,
                status.sent_segs_60s
            ),
            (Some(30), Some(10), Some(20), Some(10_000))
        );
        assert!((status.retrans_percent_60s.unwrap() - 0.2).abs() < 1e-9);
        assert!((status.rtt_ms.unwrap() - 20.0).abs() < 0.01);
        let tcp = 1000.0 * 1448.0;
        let not_tcp = status.not_tcp_percent_60s.unwrap();
        assert!((not_tcp - 50_000.0 * 100.0 / (50_000.0 + tcp)).abs() < 1e-9);
        assert_eq!(status.class.as_deref(), Some("cubic"));
        maps.fail(Some("wl_tun_stat, interface 7: Operation not permitted"));
        tick(&mut core, &busy);
        tick(&mut core, &busy);
        let status = core.status()["v1a2b"].clone();
        assert_eq!(
            status.note.as_deref(),
            Some("wl_tun_stat, interface 7: Operation not permitted")
        );
        assert!(
            status
                .text()
                .ends_with("; wl_tun_stat, interface 7: Operation not permitted")
        );
        maps.fail(None);
        tick(&mut core, &busy);
        assert_eq!(core.status()["v1a2b"].note, None);
        // A reconcile that fails keeps the bias.
        core.tunnels.get_mut("v1a2b").unwrap().bias = 5;
        maps.fail(Some("no"));
        core.reconcile(at(0));
        assert_eq!(core.tunnels["v1a2b"].bias, 5);
        assert_eq!(core.reconcile_error.as_deref(), Some("no"));
    }

    /// The handle: the feed changes only where it differs; no maps, a note
    /// for every tunnel; the thread stops and clears what it measured.
    #[test]
    fn the_handle_feeds_and_stops_the_thread() {
        let pacer = spawn(Err("Operation not permitted".into()), None);
        assert_eq!(
            pacer.status("v1a2b").unwrap().text(),
            "none: no maps for the measuring: Operation not permitted"
        );
        assert!(pacer.stop().is_none());
        let maps = Arc::new(FakeMaps::default());
        let pacer = spawn(Ok(maps.clone()), None);
        let generation = || pacer.inner.feed.lock().unwrap().generation;
        pacer.feed("default", vec![tunnel("v1a2b", IF)]);
        pacer.feed("default", vec![tunnel("v1a2b", IF)]);
        pacer.feed("lab", Vec::new());
        assert_eq!(generation(), 1);
        let deadline = Instant::now() + Duration::from_secs(10);
        while pacer.status("v1a2b").is_none() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(pacer.status("v1a2b").is_some());
        assert_eq!(maps.ctl(IF).map(|c| c.flags), Some(CF_MEASURE));
        pacer.stop().unwrap().join().unwrap();
        assert!(pacer.stop().is_none());
        assert_eq!(maps.ctl(IF).map(|c| c.flags), Some(0));
        pacer.feed("default", Vec::new());
        assert!(pacer.inner.feed.lock().unwrap().networks.is_empty());
        assert_eq!(generation(), 2);
    }
}
