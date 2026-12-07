//! The pacer of the tunnels, in the daemon: one thread for every tunnel of
//! the box, which reads what the programs of each tunnel count and tells
//! them to go on (the daemon side of the prototype of the controller,
//! `ctl3.py`; the maps and their layouts are in
//! [`wanderlan_core::sys::pacer`]).
//!
//! In this version the pacer only measures. Every 100 ms the thread reads
//! the counters of each tunnel, keeps its estimators ([`estimate`]) and
//! writes the control of the tunnel once, the whole value: [`CF_MEASURE`],
//! a lease of 3 s, the next epoch and the bias of its sum in flight. The
//! programs count only while that lease lasts: a daemon that hangs or is
//! killed leaves no tunnel counted for long. A tunnel without TCP for a
//! second is read and written once a second; the lease outlasts that.
//! Every 5 s, right after a tick, it reads all connections at once and
//! corrects the sum in flight of each tunnel by what evictions took from
//! it (the bias), forgets the entries of interfaces that are no tunnel any
//! more and reads the TCP congestion control of the box again.
//!
//! The networks feed it their tunnels after each reconcile ([`Pacer::feed`]),
//! the status reads what it measured ([`Pacer::status`]); neither waits for
//! a map call, and nothing of it runs on the runtime. A tunnel made anew (a
//! new index of its interface) starts afresh; one gone from the feed is
//! forgotten. At the stop the thread clears the measuring of every tunnel.

mod estimate;
// (Only its tests use the law until the pacer steers with it.)
#[cfg_attr(not(test), allow(dead_code))]
mod law;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use tracing::{debug, info, warn};
use wanderlan_core::api::PacerStatus;
use wanderlan_core::config::LossBudget;
use wanderlan_core::sys::pacer::{
    CF_MEASURE, PH_MEASURE, PacerMaps, TUN_MAP_SIZE, TunCtl, missing, monotonic_ns,
};

use self::estimate::{Estimates, Estimator};

/// The tick (ns).
const TICK_NS: u64 = 100_000_000;
/// Ticks in a second.
const TICKS_PER_SECOND: u32 = 10;
/// How long the programs count after a write (ns).
const LEASE_NS: u64 = 3_000_000_000;
/// How often all connections are read (ns).
const RECONCILE_NS: u64 = 5_000_000_000;
/// A tunnel without TCP for this many ticks is read once a second.
const IDLE_TICKS: u32 = 10;
/// A tick this late puts the lease at risk (ns).
const LATE_NS: u64 = 1_000_000_000;
/// The window of the rate and the connections the status shows (ns).
const SECOND_NS: u64 = 1_000_000_000;
/// The window of the lag the status shows (ns).
const LAG_WINDOW_NS: u64 = 60_000_000_000;
/// How often the log has a line of each tunnel (debug, ns).
const DEBUG_EVERY_NS: u64 = 10_000_000_000;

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
/// any: why there are none).
pub fn spawn(maps: Result<Arc<dyn PacerMaps>, String>) -> Pacer {
    let feed = Arc::new(Mutex::new(Feed::default()));
    let shown = Arc::new(RwLock::new(Shown::new()));
    let (error, thread) = match maps {
        Err(why) => (Some(format!("no maps for the measuring: {why}")), None),
        Ok(maps) => {
            let (stop, stopped) = mpsc::channel();
            let core = Core::new(maps, crate::congestion::current);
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

    /// Stops the thread: it clears the measuring of every tunnel and ends.
    /// Its handle, to wait for that (`None`: none runs).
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
        if let Some(networks) = networks {
            core.follow(&networks);
        }
        core.tick(now, lag);
        if now >= reconcile_due {
            core.reconcile();
            reconcile_due = now.saturating_add(RECONCILE_NS);
        }
        let status = core.status();
        *shown.write().unwrap_or_else(PoisonError::into_inner) = status;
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
        }
    }

    /// The tunnels are those of `networks` now: one gone is forgotten (its
    /// entries go), one made anew starts afresh.
    fn follow(&mut self, networks: &BTreeMap<String, Vec<PacerTunnel>>) {
        let wanted: BTreeMap<&str, &PacerTunnel> = networks
            .values()
            .flatten()
            .map(|t| (t.device.as_str(), t))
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
                self.forget(tunnel.spec.ifindex);
            }
        }
        for (device, spec) in wanted {
            match self.tunnels.get_mut(device) {
                Some(tunnel) if tunnel.spec.ifindex == spec.ifindex => {
                    tunnel.spec = spec.clone();
                }
                Some(tunnel) => {
                    // What the programs keep of the old interface goes; its
                    // connections age out of the map.
                    let old = tunnel.spec.ifindex;
                    *tunnel = Tunnel::new(spec.clone());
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
                    self.tunnels
                        .insert(device.to_string(), Tunnel::new(spec.clone()));
                }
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
            let done = tunnel.tick(&*self.maps, now, &self.box_cc).map_err(|e| {
                if crowded {
                    format!("no counters: more than {TUN_MAP_SIZE} tunnels on this box")
                } else {
                    e
                }
            });
            tunnel.noted(device, done);
            tunnel.log(device, now, lag_ms);
        }
    }

    /// Every 5 s (`reconcile_once` of the prototype): the sum in flight of
    /// each tunnel from all its connections, its bias from that; the
    /// entries of interfaces that are no tunnel forgotten; the TCP of the
    /// box read again.
    fn reconcile(&mut self) {
        let started = Instant::now();
        let maps = &*self.maps;
        let inflight = |ifindex| maps.stat(ifindex).ok().flatten().map(|s| s.inflight);
        let before: Vec<Option<i64>> = self
            .tunnels
            .values()
            .map(|t| inflight(t.spec.ifindex))
            .collect();
        let conns = maps.conns();
        let after: Vec<Option<i64>> = self
            .tunnels
            .values()
            .map(|t| inflight(t.spec.ifindex))
            .collect();
        self.reconcile_ms = Some(started.elapsed().as_secs_f64() * 1e3);
        match conns {
            Ok(conns) => {
                let mut sums: BTreeMap<u32, i64> = BTreeMap::new();
                for (key, conn) in &conns {
                    let sum = sums.entry(key.ifindex).or_default();
                    *sum = sum.saturating_add(i64::from(conn.in_flight()));
                }
                let tunnels = self.tunnels.values_mut().zip(before.into_iter().zip(after));
                for (tunnel, sides) in tunnels {
                    // (One without counters keeps its bias.)
                    if let (Some(before), Some(after)) = sides {
                        let sum = sums.get(&tunnel.spec.ifindex).copied().unwrap_or(0);
                        tunnel.bias = bias(before, after, sum);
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

    /// The stop at `now`: the programs of every tunnel measure no more.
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

/// A tunnel the thread measures.
#[derive(Debug)]
struct Tunnel {
    spec: PacerTunnel,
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
}

impl Tunnel {
    fn new(spec: PacerTunnel) -> Self {
        Self {
            spec,
            est: Estimator::default(),
            epoch: 1,
            bias: 0,
            idle: 0,
            skip: 0,
            second: VecDeque::new(),
            seen: false,
            error: None,
            missing: None,
            logged: None,
        }
    }

    /// The control of its programs at `now`, with `flags`.
    fn ctl(&self, now: u64, flags: u32) -> TunCtl {
        TunCtl {
            lease_ns: now.saturating_add(LEASE_NS),
            bias: self.bias,
            flags,
            phase: PH_MEASURE,
            epoch: self.epoch.wrapping_add(1),
            ..TunCtl::default()
        }
    }

    /// One tick (`Tunnel.tick` of the prototype, without the law): the
    /// counters read, the estimators, one write of the control. Skipped
    /// while it is idle, but once a second.
    fn tick(&mut self, maps: &dyn PacerMaps, now: u64, box_cc: &str) -> Result<(), String> {
        if self.skip > 0 {
            self.skip -= 1;
            if !self.skip.is_multiple_of(TICKS_PER_SECOND) {
                return Ok(());
            }
        }
        // (None until its programs counted a frame: the control is written
        // all the same, they count only once it is there.)
        let stat = maps.stat(self.spec.ifindex)?;
        let estimates =
            stat.and_then(|st| self.est.update(now, &st, self.epoch, self.bias, box_cc));
        let ctl = self.ctl(now, CF_MEASURE);
        maps.set_ctl(self.spec.ifindex, &ctl)?;
        self.epoch = ctl.epoch;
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

    /// The stop: the control without [`CF_MEASURE`], the time of the stop
    /// in `off_ns`.
    fn stop(&mut self, maps: &dyn PacerMaps, now: u64) -> Result<(), String> {
        let ctl = TunCtl {
            off_ns: now,
            ..self.ctl(now, 0)
        };
        maps.set_ctl(self.spec.ifindex, &ctl)?;
        self.epoch = ctl.epoch;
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

    /// A line of the log every 10 s (debug).
    fn log(&mut self, device: &str, now: u64, lag_ms: f64) {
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
        debug!(
            "pacer {device}: {:.2} Mbit/s (best {:.2}), RTT {:.2} ms (min {:.2} over 10 s; tick mean {:.2}, min {:.2}), \
             in flight {:.0} B (peak {:.0}, sum {}, bias {}), {} connections ({} own, {} bulk), L {} ({} in 1 s), \
             retransmitted {:.3} % over 60 s ({:.3} % in all), class {}, lag {:.1} ms",
            e.r * 8e-6,
            e.bhat * 8e-6,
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
        );
    }

    /// What the status shows of it.
    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss
    )]
    fn status(&self, lag_ms: f64, reconcile_ms: Option<f64>) -> PacerStatus {
        let mut status = PacerStatus {
            note: self.error.clone(),
            budget_percent: self.spec.budget.percent(),
            lag_ms: Some(lag_ms),
            reconcile_ms,
            ..PacerStatus::default()
        };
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

    use wanderlan_core::sys::pacer::{Conn, ConnKey, FakeMaps, ST_DONE, TunStat};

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
    /// (2 first, as in the prototype), the bias; the rest zero.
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
                flags: CF_MEASURE,
                phase: PH_MEASURE,
                epoch: 2,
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
        // Before TCP went through, the status says so.
        let status = &core.status()["v1a2b"];
        assert_eq!(status.text(), "measuring; no TCP through it yet");
        assert_eq!(status.budget_percent, Some(0.5));
    }

    /// The values of `t_idle` of the prototype: a tunnel without TCP is
    /// read and written about once a second, never less often than its
    /// lease asks; with traffic again every tick within a second.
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
        for step in 41..=52 {
            core.tick(at(step), 0);
        }
        let tunnel = &core.tunnels["v1a2b"];
        assert!(tunnel.skip == 0 && tunnel.idle <= 3, "idle {}", tunnel.idle);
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
        core.reconcile();
        assert_eq!(core.tunnels["v1a2b"].bias, 7000);
        assert!(core.reconcile_ms.is_some());
        core.tick(at(0), 0);
        assert_eq!(maps.ctl(IF).unwrap().bias, 7000);
        // Evicted: its 4000 bytes stay in the sum of the programs.
        maps.evict(&first);
        core.reconcile();
        assert_eq!(core.tunnels["v1a2b"].bias, 11_000);
        // Toward zero, as the prototype's int().
        assert_eq!(bias(3, 0, 5), -3);
        assert_eq!(bias(-3, 0, 0), -1);
        // Without counters a tunnel keeps its bias.
        maps.forget(IF).unwrap();
        core.reconcile();
        assert_eq!(core.tunnels["v1a2b"].bias, 11_000);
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
        core.reconcile();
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

    /// The stop writes every tunnel's control without MEASURE.
    #[test]
    fn the_stop_clears_the_measuring() {
        let maps = Arc::new(FakeMaps::default());
        let mut core = core(&maps, &[tunnel("v1a2b", IF), tunnel("v1c3d", 8)]);
        core.tick(at(0), 0);
        core.stop(at(1));
        for ifindex in [IF, 8] {
            let ctl = maps.ctl(ifindex).unwrap();
            assert_eq!((ctl.flags, ctl.off_ns, ctl.epoch), (0, at(1), 3));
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
        core.reconcile();
        assert_eq!(core.tunnels["v1a2b"].bias, 5);
        assert_eq!(core.reconcile_error.as_deref(), Some("no"));
    }

    /// The handle: the feed changes only where it differs; no maps, a note
    /// for every tunnel; the thread stops and clears what it measured.
    #[test]
    fn the_handle_feeds_and_stops_the_thread() {
        let pacer = spawn(Err("Operation not permitted".into()));
        assert_eq!(
            pacer.status("v1a2b").unwrap().text(),
            "none: no maps for the measuring: Operation not permitted"
        );
        assert!(pacer.stop().is_none());
        let maps = Arc::new(FakeMaps::default());
        let pacer = spawn(Ok(maps.clone()));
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
