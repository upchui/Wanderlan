//! The send caps of the relay's legs: how much of the queue at the
//! bottleneck of a path the splits may take. A leg is one MPTCP connection
//! whose congestion control (BBR or CUBIC, per subflow) fills that queue
//! as any bulk TCP does: the legs bypass the tunnel's pacer, and on a
//! line of 100 Mbit/s a ping beside one split took 25 to 40 ms more.
//!
//! What bounds the bytes of an MPTCP connection on the way is its send
//! buffer: what a writer gave it stays charged to it until the peer
//! acknowledged it at the connection's level, and it takes more only below
//! its `sk_sndbuf` (6.12: `mptcp_send_limit`). `SO_SNDBUF` on the MPTCP
//! socket sets that, and the same on every subflow, on a live connection
//! and on the subflows that join later
//! ([`super::sock::set_send_buffer`]). The cheaper means do not do it on
//! 6.12: `SO_MAX_PACING_RATE` is refused on an MPTCP socket
//! (`EOPNOTSUPP`), and `TCP_NOTSENT_LOWAT` there bounds only what the
//! connection has not handed to a subflow yet (`write_seq - snd_nxt`), not
//! what is on the way.
//!
//! So per peer, at every tick of the relay ([`Caps::tick`]):
//! - its rate B̂: the most its legs delivered per second while backlogged
//!   over the last [`RATE_HOLD`]. A leg is backlogged while it takes less
//!   than its pipe holds (its send buffer is full: the path or the cap is
//!   the limit, not the LAN); what it takes then is what the other box
//!   acknowledged ([`super::splice::Counts`]). A tick counts where a leg
//!   was backlogged [`BUSY_MIN`] of it: the bytes of all the peer's legs
//!   over the longest backlog. A tick under the cap only ever raises B̂:
//!   what the legs deliver there is what the cap let through, and a rate
//!   taken from it would lower the cap, which lowers the rate (on a real
//!   line the legs went from 250 to 10 Mbit/s so). Their congestion
//!   control does not see it either: the MPTCP sender never marks its
//!   subflows' samples application-limited (6.12 calls
//!   `tcp_rate_check_app_limited` only from `tcp_sendmsg`), so BBR's
//!   bandwidth of a starved subflow falls with the cap as well. B̂ falls
//!   only by ticks without the cap and by the probes (below). None at all:
//!   the highest B̂ of the last [`PRIOR_HOLD`] (the path's rate as a
//!   transfer found it lately; a new transfer starts with it instead of
//!   filling the queue for its first second), else no cap: the legs send
//!   from their buffer as made, and a transfer is capped only after its
//!   second busy tick (its first ends before slow start does, and its rate
//!   alone is too low a cap to start from).
//! - its round trip floor R: per lane the lowest of its subflows
//!   ([`super::subflows::floors`]) over the last 150 to 300 s, the highest
//!   of the lanes that have subflows.
//! - the cap: about B̂ × (R + q) on the way together ([`relay::leg_cap`];
//!   q of the tunnel's `relay_queue` where it has one ([`Caps::set_queues`]),
//!   else of [`relay::QUEUE_ENV`], else [`relay::QUEUE_DEFAULT_MS`]; a
//!   quarter of R at least; a peer whose q is 0 is never capped and keeps
//!   no state here), in equal shares
//!   to its busy legs (backlogged [`BUSY_MIN`] of the last tick); one that
//!   is not busy gets the share it would have as one more, and so do the
//!   splits that began since the tick, all of them together ([`Caps::start`]:
//!   four at once take the share of four more, not each that of one).
//! - its gain, which only ever raises the cap. How much of its buffer a
//!   leg keeps on the way is the kernel's (one leg about 0.6 of it, four
//!   0.8), and the floor is the lowest round trip of five minutes: on a
//!   path whose packets wait a varying time (a cable modem's grants, a
//!   radio) it is far below the round trip of a ping (a real line: 16 ms
//!   floor, 28 to 33 ms ping), and B̂ × (R + q) is then less than the path
//!   needs. Two things steer the gain:
//!   - the probes, which see whether the cap holds the rate: after
//!     [`PROBE_FIRST`] ticks under the cap, then every twice as many up to
//!     [`PROBE_MAX`], a busy peer's legs get [`PROBE_GAIN`] of their cap
//!     for one tick, where the median of the ticks under the cap since the
//!     probe before is [`PROBE_COST`] percent below B̂ (else the cap costs
//!     nothing, and the probe is skipped: none adds its queue where the
//!     cap fits). Where they deliver [`PROBE_RISE`] percent more than that
//!     median, the cap was the limit: the gain rises by as many
//!     [`GAIN_STEP`]s as the rise was up to B̂ (at once, not a step a tick;
//!     a rise above B̂ raises B̂), the next probe comes after
//!     [`PROBE_FIRST`] again, and the gain never falls below that while the
//!     path keeps its rate. Else the path is the limit: B̂ is what the legs
//!     deliver now, and where that is [`PROBE_RISE`] percent less than B̂
//!     was (the path got slower), the gain the probes found no longer
//!     holds; the probes come less often. The median, not the most: the
//!     ticks of a path whose packets wait a varying time differ by a fifth
//!     and more, and their most is often all a probe can reach. Where the
//!     gain is at its most and a probe still finds the cap the limit, the
//!     legs to the peer send uncapped for [`STEP_ASIDE`]: a cap that cannot
//!     keep their rate is no cap to have. A probe costs a tick with about
//!     half the queue of q + R more.
//!   - the queue the legs keep (the median of the smoothed round trips of
//!     the subflows that send, [`super::subflows::sending`], over their
//!     lane's floor), in the ticks where they were capped and busy: below
//!     q in [`QUEUE_LOW`] such ticks in a row one [`GAIN_STEP`] up (a cap
//!     that costs a tenth of the rate on a clean path keeps little queue,
//!     and a probe cannot tell that from the ticks' noise), above 2 q one
//!     down, not below the gain the last probe that found the cap the
//!     limit set, within [`GAIN_STEPS`]. That round trip carries more than
//!     the bottleneck's queue (delayed acknowledgements of a leg the cap
//!     holds back, the wait of a varying path), so it alone is no measure
//!     to lower the cap by; and one tick of it is no measure to raise it
//!     by (on a clean path of 400 Mbit/s single ticks below q raised the
//!     gain to 2, a ping 18 ms more).
//! - The queue under the cap stays, and the subflows' lowest round trip
//!   (the kernel's of its last five minutes) would creep up with it in a
//!   transfer that never pauses, the cap with it. So where the current half
//!   of the floor's window has not seen a lane's floor again (within
//!   [`FLOOR_SEEN`]), a busy peer's legs drain once in its last
//!   [`DRAIN_LEAD`]: one tick with about 3/4 of B̂ × R on the way, the
//!   queue empties, the subflows see the floor (a quarter of a second of
//!   the rate in five minutes at most). A floor that truly rose (another
//!   route) is taken then.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use tracing::{debug, info};
use wanderlan_core::relay;

use super::splice::Counts;
use super::subflows::Rtts;

/// How long a rate sample counts.
pub const RATE_HOLD: Duration = Duration::from_secs(10);
/// How long the highest B̂ stands in for one where no sample counts (it
/// holds anew where a later B̂ comes within [`PRIOR_KEEP`] percent of it).
pub const PRIOR_HOLD: Duration = Duration::from_secs(600);
/// See [`PRIOR_HOLD`].
const PRIOR_KEEP: u64 = 90;
/// The backlog of a leg in a tick (of a second) from which it is busy and
/// the tick's rate counts.
pub const BUSY_MIN: Duration = Duration::from_millis(250);
/// Half the window of the round trip floor.
pub const FLOOR_HALF: Duration = Duration::from_secs(150);
/// How long before the end of a half the legs drain where a lane's floor
/// was not seen again in it.
pub const DRAIN_LEAD: Duration = Duration::from_secs(10);
/// A floor is seen again by a sample within this of it (µs).
pub const FLOOR_SEEN: u32 = 1000;
/// How often the log says the caps of a peer (at debug).
const TELL_EVERY: Duration = Duration::from_secs(10);
/// A step of the gain: 6/5.
pub const GAIN_STEP: (u64, u64) = (6, 5);
/// The most steps of the gain: 6/5 to the power of 7 (3.6).
pub const GAIN_STEPS: u8 = 7;
/// The ticks in a row whose queue is below q before the gain rises a step.
pub const QUEUE_LOW: u8 = 3;
/// The cap of a probe's tick: 3/2 of the cap.
pub const PROBE_GAIN: (u64, u64) = (3, 2);
/// The ticks under the cap before the first probe, and before the next one
/// after a probe that found the cap the limit.
pub const PROBE_FIRST: u32 = 3;
/// The ticks under the cap between two probes at most.
pub const PROBE_MAX: u32 = 24;
/// A probe whose legs deliver this much more (percent) than the median of
/// the ticks under the cap since the probe before found the cap the limit
/// (and a B̂ that falls by this much a slower path).
pub const PROBE_RISE: u64 = 15;
/// A cap whose ticks deliver this much less (percent) than B̂ costs the
/// legs' rate: where a probe finds it the limit, the gain rises.
pub const PROBE_COST: u64 = 5;
/// How long the legs to a peer send uncapped where the cap at its highest
/// gain still held their rate.
pub const STEP_ASIDE: Duration = Duration::from_secs(300);

/// A split as the caps see it: its id, its peer, its counts.
pub type Leg = (u64, Ipv4Addr, Arc<Counts>);

/// `rate` × the gain of `steps` ([`GAIN_STEP`]).
fn gained(rate: u64, steps: u8) -> u64 {
    let (up, down) = GAIN_STEP;
    (0..steps).fold(rate, |r, _| r.saturating_mul(up) / down)
}

/// The steps of the gain that raise `from` to `to` at least (1 at least;
/// one more than [`GAIN_STEPS`] at most).
fn steps_for(from: u64, to: u64) -> u8 {
    (1..=GAIN_STEPS)
        .find(|n| gained(from, *n) >= to)
        .unwrap_or(GAIN_STEPS + 1)
}

/// The queue allowance of `peer` (ms; 0: no cap): its own of `queues`,
/// else the box's `default`.
fn queue_of(queues: &BTreeMap<Ipv4Addr, u32>, default: u32, peer: Ipv4Addr) -> u32 {
    queues.get(&peer).copied().unwrap_or(default)
}

/// The median of what `rtts` (lane, µs) are above their lane's floor (µs).
fn queue(floor: &Floor, rtts: &[(u8, u32)]) -> Option<u32> {
    let mut over: Vec<u32> = rtts
        .iter()
        .filter_map(|(lane, us)| floor.of(*lane).map(|f| us.saturating_sub(f)))
        .collect();
    over.sort_unstable();
    over.get(over.len() / 2).copied()
}

/// What the status shows of a peer's caps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct View {
    /// The send buffers of its legs together (as set; [`relay::leg_cap`]).
    pub cap: u64,
    /// B̂ (bytes per second).
    pub rate: u64,
    /// R (µs).
    pub rtt_us: u32,
}

/// The caps of a run.
#[derive(Debug)]
pub struct Caps {
    /// q of the box (ms; 0: no cap): that of a peer without one of its own.
    queue_ms: u32,
    /// The peers' own q (ms; 0: no cap), by their tunnels' `relay_queue`.
    queues: BTreeMap<Ipv4Addr, u32>,
    /// The legs' buffer as set: the most a cap gives.
    max: u32,
    peers: BTreeMap<Ipv4Addr, Peer>,
    /// Per split: its backlog (ns, bytes) at the last tick.
    seen: HashMap<u64, (u64, u64)>,
}

#[derive(Debug, Default)]
struct Peer {
    /// The rate samples of the last [`RATE_HOLD`] (when, bytes per second).
    rates: VecDeque<(Instant, u64)>,
    /// The highest B̂ of the last [`PRIOR_HOLD`], with when it held last.
    prior: Option<(Instant, u64)>,
    floor: Floor,
    /// Its busy legs at the last tick.
    busy: usize,
    /// Its legs drain this tick.
    draining: bool,
    /// Its legs are capped this tick.
    capped: bool,
    /// The steps of its gain ([`GAIN_STEP`]).
    steps: u8,
    /// The queue its legs kept at the last tick (µs).
    queue: Option<u32>,
    /// The counts of its splits that began since the last tick.
    fresh: Vec<Arc<Counts>>,
    /// When the log said its caps last.
    told: Option<Instant>,
    /// Its legs have the cap of a probe this tick ([`PROBE_GAIN`]).
    probing: bool,
    /// This tick follows a probe or the first cap (the legs give back what
    /// was on the way beyond it): its rate is no rate under the cap.
    settling: bool,
    /// What its legs delivered in the ticks under the cap since the last
    /// probe (bytes per second).
    under: Vec<u64>,
    /// The ticks under the cap until the next probe, and the interval of
    /// the probes now (0: none yet).
    next_probe: u32,
    interval: u32,
    /// The least steps of the gain while the path keeps its rate: those of
    /// the last probe that found the cap the limit.
    safe: u8,
    /// Since when its legs send uncapped ([`STEP_ASIDE`]).
    aside: Option<Instant>,
    /// The ticks in a row (capped and busy) whose queue was below q.
    low: u8,
}

/// The round trip floor of a peer's lanes: the lowest of the current half
/// of its window and of the one before (µs).
#[derive(Debug, Default)]
struct Floor {
    since: Option<Instant>,
    current: BTreeMap<u8, u32>,
    before: BTreeMap<u8, u32>,
    /// The lanes with subflows at the last tick.
    lanes: BTreeSet<u8>,
    /// Its legs drained in the current half.
    drained: bool,
}

impl Floor {
    /// The samples of a tick (lane, µs).
    fn see(&mut self, now: Instant, samples: &BTreeMap<u8, u32>) {
        let since = *self.since.get_or_insert(now);
        if now.saturating_duration_since(since) >= FLOOR_HALF {
            self.before = std::mem::take(&mut self.current);
            self.since = Some(now);
            self.drained = false;
        }
        for (lane, us) in samples {
            let f = self.current.entry(*lane).or_insert(u32::MAX);
            *f = (*f).min(*us);
        }
        self.lanes = samples.keys().copied().collect();
    }

    /// The floor of `lane`.
    fn of(&self, lane: u8) -> Option<u32> {
        [self.current.get(&lane), self.before.get(&lane)]
            .into_iter()
            .flatten()
            .min()
            .copied()
    }

    /// The lanes that count: those with subflows now, else all it knows.
    fn counted(&self) -> Vec<u8> {
        if self.lanes.is_empty() {
            self.current
                .keys()
                .chain(self.before.keys())
                .copied()
                .collect()
        } else {
            self.lanes.iter().copied().collect()
        }
    }

    /// R: the highest floor of the lanes that count.
    fn rtt(&self) -> Option<u32> {
        self.counted().into_iter().filter_map(|l| self.of(l)).max()
    }

    /// Whether the legs should drain now: the end of the half is near and
    /// a lane that counts has not seen its floor again in it.
    fn wants_drain(&self, now: Instant) -> bool {
        let Some(since) = self.since else {
            return false;
        };
        if self.drained || now.saturating_duration_since(since) + DRAIN_LEAD < FLOOR_HALF {
            return false;
        }
        self.counted().into_iter().any(|l| {
            let floor = self.of(l).unwrap_or(u32::MAX);
            self.current
                .get(&l)
                .is_none_or(|c| *c > floor.saturating_add(FLOOR_SEEN))
        })
    }

    fn is_empty(&self) -> bool {
        self.current.is_empty() && self.before.is_empty()
    }
}

impl Peer {
    /// B̂ (bytes per second): of the samples, else the prior.
    fn rate(&self, now: Instant) -> Option<u64> {
        self.sampled().or_else(|| {
            self.prior
                .filter(|(at, _)| now.saturating_duration_since(*at) < PRIOR_HOLD)
                .map(|(_, r)| r)
        })
    }

    /// B̂ of the samples alone.
    fn sampled(&self) -> Option<u64> {
        self.rates.iter().map(|(_, r)| *r).max()
    }

    /// Its legs send uncapped now ([`STEP_ASIDE`]).
    fn aside(&self, now: Instant) -> bool {
        self.aside
            .is_some_and(|at| now.saturating_duration_since(at) < STEP_ASIDE)
    }

    /// What its legs delivered in a tick where they were backlogged
    /// [`BUSY_MIN`] of it (bytes per second). Without the cap it is the
    /// path's rate. Under the cap it only ever raises B̂, which holds
    /// meanwhile: what the cap let through says nothing of what the path
    /// gives. A probe's is judged.
    fn sample(&mut self, now: Instant, rate: u64, peer: Ipv4Addr) {
        if !self.capped {
            self.rates.push_back((now, rate));
        } else if self.probing {
            self.judge(now, rate, peer);
        } else {
            let held = self.rate(now).map_or(rate, |b| b.max(rate));
            self.rates.push_back((now, held));
            if !self.draining && !self.settling && self.under.len() < 64 {
                self.under.push(rate);
            }
        }
    }

    /// Whether the cap costs the legs' rate: the median of the ticks under
    /// it since the last probe is [`PROBE_COST`] percent below B̂.
    fn costs(&self, now: Instant) -> bool {
        let mut under = self.under.clone();
        under.sort_unstable();
        let (Some(median), Some(rate)) = (under.get(under.len() / 2), self.rate(now)) else {
            return false;
        };
        median.saturating_mul(100) < rate.saturating_mul(100 - PROBE_COST)
    }

    /// The rate of a probe's tick against those under the cap before it:
    /// whether the cap held the legs' rate.
    fn judge(&mut self, now: Instant, rate: u64, peer: Ipv4Addr) {
        self.under.sort_unstable();
        let Some(base) = self
            .under
            .get(self.under.len() / 2)
            .copied()
            .filter(|b| *b > 0)
        else {
            return;
        };
        self.under.clear();
        let rise = |to: u64| to.saturating_mul(100) >= base.saturating_mul(100 + PROBE_RISE);
        if rise(rate) {
            // (Where the probe raises B̂, the cap rises with it: the gain
            // takes what is left, up to B̂ as it was, where the cap cost
            // more than PROBE_COST of it.)
            let held = self.rate(now).unwrap_or(rate);
            let costs = base.saturating_mul(100) < held.saturating_mul(100 - PROBE_COST);
            let up = if costs {
                steps_for(base, rate.min(held))
            } else {
                0
            };
            if up > 0 && self.steps >= GAIN_STEPS {
                info!(
                    "Lane relay: the legs to {peer} send uncapped for {} min: at the highest gain their cap still held them at {:.1} Mbit/s where they delivered {:.1} with more",
                    STEP_ASIDE.as_secs() / 60,
                    base as f64 * 8e-6,
                    rate as f64 * 8e-6
                );
                self.aside = Some(now);
                self.steps = 0;
                self.safe = 0;
                self.interval = 0;
                self.next_probe = 0;
            } else {
                if up > 0 {
                    self.steps = self.steps.saturating_add(up).min(GAIN_STEPS);
                    self.safe = self.steps;
                }
                self.interval = PROBE_FIRST;
                self.next_probe = PROBE_FIRST;
            }
            self.rates.push_back((now, held.max(rate)));
            debug!(
                "Lane relay: a probe of the legs to {peer} delivered {:.1} Mbit/s, {:.1} under their cap: the gain goes {up} steps up",
                rate as f64 * 8e-6,
                base as f64 * 8e-6
            );
        } else {
            // (The path's rate now, also where it fell.)
            let was = self.rate(now).unwrap_or(0);
            let now_rate = rate.max(base);
            self.rates.clear();
            self.rates.push_back((now, now_rate));
            let fell = now_rate.saturating_mul(100 + PROBE_RISE) < was.saturating_mul(100);
            if fell {
                self.safe = 0;
            }
            self.interval = self
                .interval
                .saturating_mul(2)
                .clamp(PROBE_FIRST, PROBE_MAX);
            self.next_probe = self.interval;
            debug!(
                "Lane relay: a probe of the legs to {peer} delivered {:.1} Mbit/s, {:.1} under their cap: the path is the limit{}",
                rate as f64 * 8e-6,
                base as f64 * 8e-6,
                if fell { ", slower than it was" } else { "" }
            );
        }
    }

    /// The prior after a tick whose samples give `rate`.
    fn keep(&mut self, now: Instant, rate: u64) {
        let held = self
            .prior
            .filter(|(at, _)| now.saturating_duration_since(*at) < PRIOR_HOLD);
        self.prior = Some(match held {
            Some((at, p)) if rate.saturating_mul(100) < p.saturating_mul(PRIOR_KEEP) => (at, p),
            Some((_, p)) => (now, p.max(rate)),
            None => (now, rate),
        });
    }
}

impl Caps {
    /// The caps with the queue allowance `queue_ms` (0: none) and the legs'
    /// buffer `max` (as set).
    pub fn new(queue_ms: u32, max: u32) -> Self {
        Self {
            queue_ms,
            queues: BTreeMap::new(),
            max,
            peers: BTreeMap::new(),
            seen: HashMap::new(),
        }
    }

    /// The peers' own queue allowances (ms; 0: no cap), from their
    /// tunnels' `relay_queue`; the others take the box's. A change holds
    /// from the next tick on (a peer that is no longer capped gets its
    /// legs' buffers back there).
    pub fn set_queues(&mut self, queues: BTreeMap<Ipv4Addr, u32>) {
        if queues == self.queues {
            return;
        }
        let peers: BTreeSet<Ipv4Addr> = queues.keys().chain(self.queues.keys()).copied().collect();
        for peer in peers {
            let (was, now) = (
                queue_of(&self.queues, self.queue_ms, peer),
                queue_of(&queues, self.queue_ms, peer),
            );
            if was != now {
                info!(
                    "Lane relay: the legs to {peer}: {}",
                    match now {
                        0 => "no cap (throughput first)".to_string(),
                        q => format!("capped at about {q} ms of queue (latency first)"),
                    }
                );
            }
        }
        self.queues = queues;
    }

    /// The queue allowance of the legs to `peer` (ms; 0: no cap), and
    /// whether it is the peer's own.
    pub fn queue(&self, peer: Ipv4Addr) -> (u32, bool) {
        (
            queue_of(&self.queues, self.queue_ms, peer),
            self.queues.contains_key(&peer),
        )
    }

    /// One tick: the round trip floors of the subflows now (per peer and
    /// lane, µs), the smoothed round trips of those that send, the splits
    /// that run; their caps into their counts.
    pub fn tick(
        &mut self,
        now: Instant,
        floors: &BTreeMap<(Ipv4Addr, u8), u32>,
        rtts: &Rtts,
        legs: &[Leg],
    ) {
        let (queues, default) = (&self.queues, self.queue_ms);
        let capped = |peer: &Ipv4Addr| queue_of(queues, default, *peer) > 0;
        let mut samples: BTreeMap<Ipv4Addr, BTreeMap<u8, u32>> = BTreeMap::new();
        for ((peer, lane), us) in floors.iter().filter(|((peer, _), _)| capped(peer)) {
            samples.entry(*peer).or_default().insert(*lane, *us);
        }
        for (peer, s) in &samples {
            self.peers.entry(*peer).or_default().floor.see(now, s);
        }
        // The backlog of each split since the last tick (a new one: since
        // its start), per capped peer: the bytes, the longest, the busy
        // legs. (Seen of every split: one whose peer is capped later counts
        // from then.)
        let busy_ns = u64::try_from(BUSY_MIN.as_nanos()).unwrap_or(u64::MAX);
        let mut seen = HashMap::with_capacity(legs.len());
        let mut per: BTreeMap<Ipv4Addr, (u64, u64, usize)> = BTreeMap::new();
        let mut busy = HashMap::with_capacity(legs.len());
        for (id, peer, counts) in legs {
            let ns = counts.backlog_ns.load(Ordering::Relaxed);
            let bytes = counts.backlog_bytes.load(Ordering::Relaxed);
            let (ns0, bytes0) = self.seen.get(id).copied().unwrap_or_default();
            seen.insert(*id, (ns, bytes));
            if !capped(peer) {
                continue;
            }
            let dns = ns.saturating_sub(ns0);
            let e = per.entry(*peer).or_default();
            e.0 += bytes.saturating_sub(bytes0);
            e.1 = e.1.max(dns);
            e.2 += usize::from(dns >= busy_ns);
            busy.insert(*id, dns >= busy_ns);
        }
        self.seen = seen;
        for (peer, (bytes, ns, n)) in &per {
            let p = self.peers.entry(*peer).or_default();
            if *ns >= busy_ns {
                let rate = u128::from(*bytes) * 1_000_000_000 / u128::from(*ns);
                p.sample(now, u64::try_from(rate).unwrap_or(u64::MAX), *peer);
            }
            p.busy = *n;
        }
        let max = self.max;
        self.peers.retain(|peer, p| {
            let queue_ms = queue_of(queues, default, *peer);
            if queue_ms == 0 {
                return false;
            }
            p.fresh.clear();
            if !per.contains_key(peer) {
                p.busy = 0;
            }
            while p
                .rates
                .front()
                .is_some_and(|(at, _)| now.saturating_duration_since(*at) >= RATE_HOLD)
            {
                p.rates.pop_front();
            }
            if let Some(rate) = p.sampled() {
                p.keep(now, rate);
            }
            let aside = p.aside(now);
            if !aside {
                p.aside = None;
            }
            // (A transfer without a B̂ of before is capped from its second
            // busy tick on: its first is its start.)
            let started = p.capped || p.rates.len() != 1;
            let estimate = p
                .rate(now)
                .zip(p.floor.rtt())
                .filter(|_| !aside && started);
            // The gain, where the legs were capped (not drained, probed or
            // settling) and busy.
            p.queue = rtts.get(peer).and_then(|r| queue(&p.floor, r));
            if let Some(((rate, rtt), queue)) = estimate.zip(p.queue)
                && p.capped
                && !p.draining
                && !p.probing
                && !p.settling
                && p.busy > 0
            {
                let target = (queue_ms.saturating_mul(1000)).max(rtt / 4);
                let room = relay::leg_cap(gained(rate, p.steps), rtt, queue_ms, 1, u32::MAX)
                    < max.saturating_mul(u32::try_from(p.busy).unwrap_or(u32::MAX));
                if queue < target && room {
                    p.low += 1;
                    if p.low >= QUEUE_LOW {
                        p.low = 0;
                        p.steps = (p.steps + 1).min(GAIN_STEPS);
                    }
                } else {
                    p.low = 0;
                    if queue > target.saturating_mul(2) {
                        p.steps = p.steps.saturating_sub(1).max(p.safe);
                    }
                }
            }
            // The next tick: settling after a probe or the first cap; a
            // drain; a probe after so many busy ticks under the cap.
            let capped = estimate.is_some();
            let busy = p.busy > 0;
            p.settling = p.probing || (capped && !p.capped);
            p.probing = false;
            p.capped = capped;
            if !busy {
                p.under.clear();
            }
            p.draining = busy && capped && p.floor.wants_drain(now);
            if capped && busy && !p.draining && !p.settling {
                if p.interval == 0 {
                    p.interval = PROBE_FIRST;
                    p.next_probe = PROBE_FIRST;
                }
                if p.next_probe > 0 {
                    p.next_probe -= 1;
                } else if p.costs(now) {
                    p.probing = true;
                } else {
                    p.under.clear();
                    p.interval = p.interval.saturating_mul(2).clamp(PROBE_FIRST, PROBE_MAX);
                    p.next_probe = p.interval;
                }
            }
            if p.draining {
                p.floor.drained = true;
                debug!(
                    "Lane relay: the legs to {peer} drain for a tick (the floor of a lane's round trip was not seen again)"
                );
            }
            if let Some((rate, rtt)) = estimate.filter(|_| p.busy > 0)
                && p.told.is_none_or(|t| now.saturating_duration_since(t) >= TELL_EVERY)
            {
                p.told = Some(now);
                debug!(
                    "Lane relay: the legs to {peer}: {:.1} Mbit/s, round trip floor {:.1} ms, queue {}, gain {:.2} (at least {:.2}), probes every {} ticks, {} busy, send buffers {} bytes together",
                    rate as f64 * 8e-6,
                    f64::from(rtt) / 1000.0,
                    p.queue
                        .map_or("unknown".to_string(), |q| format!("{:.1} ms", f64::from(q) / 1000.0)),
                    gained(1_000_000, p.steps) as f64 / 1e6,
                    gained(1_000_000, p.safe) as f64 / 1e6,
                    p.interval,
                    p.busy,
                    relay::leg_cap(gained(rate, p.steps), rtt, queue_ms, 1, u32::MAX)
                );
            }
            per.contains_key(peer)
                || aside
                || !p.rates.is_empty()
                || (!p.floor.is_empty() && samples.contains_key(peer))
                || p.prior
                    .is_some_and(|(at, _)| now.saturating_duration_since(at) < PRIOR_HOLD)
        });
        for (id, peer, counts) in legs {
            let cap = self.cap(*peer, busy.get(id).copied().unwrap_or(false), now);
            counts.cap.store(cap, Ordering::Relaxed);
        }
    }

    /// The cap of a leg to `peer` (as set; 0: none), `busy` or not.
    fn cap(&self, peer: Ipv4Addr, busy: bool, now: Instant) -> u32 {
        let queue_ms = self.queue(peer).0;
        let Some(p) = self
            .peers
            .get(&peer)
            .filter(|p| queue_ms > 0 && p.capped && !p.aside(now))
        else {
            return 0;
        };
        let Some((rate, rtt)) = p.rate(now).zip(p.floor.rtt()) else {
            return 0;
        };
        let legs = p.busy + usize::from(!busy);
        let rate = gained(rate, p.steps);
        if p.draining {
            relay::leg_cap(rate, rtt / 2, 0, legs, self.max)
        } else if p.probing {
            let (up, down) = PROBE_GAIN;
            let rate = rate.saturating_mul(up) / down;
            relay::leg_cap(rate, rtt, queue_ms, legs, self.max)
        } else {
            relay::leg_cap(rate, rtt, queue_ms, legs, self.max)
        }
    }

    /// A new split to `peer` (its `counts`): its cap, and that of the
    /// others that began since the last tick, as shares of one more each.
    pub fn start(&mut self, peer: Ipv4Addr, counts: &Arc<Counts>, now: Instant) {
        let (queue_ms, max) = (self.queue(peer).0, self.max);
        let Some(p) = self
            .peers
            .get_mut(&peer)
            .filter(|p| queue_ms > 0 && p.capped && !p.aside(now))
        else {
            counts.cap.store(0, Ordering::Relaxed);
            return;
        };
        let Some((rate, rtt)) = p.rate(now).zip(p.floor.rtt()) else {
            counts.cap.store(0, Ordering::Relaxed);
            return;
        };
        p.fresh.push(counts.clone());
        let legs = p.busy + p.fresh.len();
        let cap = relay::leg_cap(gained(rate, p.steps), rtt, queue_ms, legs, max);
        for c in &p.fresh {
            c.cap.store(cap, Ordering::Relaxed);
        }
    }

    /// What the status shows of the caps of `peer`: where they hold.
    pub fn view(&self, peer: Ipv4Addr, now: Instant) -> Option<View> {
        let queue_ms = self.queue(peer).0;
        let p = self
            .peers
            .get(&peer)
            .filter(|p| queue_ms > 0 && p.capped && !p.aside(now))?;
        let (rate, rtt_us) = p.rate(now).zip(p.floor.rtt())?;
        Some(View {
            cap: u64::from(relay::leg_cap(
                gained(rate, p.steps),
                rtt_us,
                queue_ms,
                1,
                u32::MAX,
            )),
            rate,
            rtt_us,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wanderlan_core::identity::SiteId;

    const PEER: Ipv4Addr = Ipv4Addr::new(240, 0, 0, 2);

    fn leg(id: u64) -> Leg {
        (id, PEER, Arc::new(Counts::default()))
    }

    /// `leg` was backlogged `ms` more and took `bytes` more.
    fn backlog(leg: &Leg, ms: u64, bytes: u64) {
        leg.2
            .backlog_ns
            .fetch_add(ms * 1_000_000, Ordering::Relaxed);
        leg.2.backlog_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    fn cap(leg: &Leg) -> u32 {
        leg.2.cap.load(Ordering::Relaxed)
    }

    fn floors(us: u32) -> BTreeMap<(Ipv4Addr, u8), u32> {
        (0..4)
            .map(|l| ((PEER, l), us + u32::from(l) * 100))
            .collect()
    }

    #[test]
    fn a_busy_leg_is_capped_at_its_rate_times_the_floor_and_queue() {
        let mut caps = Caps::new(10, relay::LEG_SNDBUF);
        let t0 = Instant::now();
        let a = leg(1);
        // No rate yet: no cap.
        caps.tick(t0, &floors(30_000), &Rtts::new(), std::slice::from_ref(&a));
        assert_eq!(cap(&a), 0);
        let fresh = leg(9);
        fresh.2.cap.store(7, Ordering::Relaxed);
        caps.start(PEER, &fresh.2, t0);
        assert_eq!(cap(&fresh), 0);
        // 100 Mbit/s for a second: not capped yet (the start of a
        // transfer); from the second on, at the highest lane's floor, 30.3
        // ms.
        backlog(&a, 1000, 12_500_000);
        caps.tick(
            t0 + Duration::from_secs(1),
            &floors(30_000),
            &Rtts::new(),
            std::slice::from_ref(&a),
        );
        assert_eq!(cap(&a), 0);
        assert_eq!(caps.view(PEER, t0 + Duration::from_secs(1)), None);
        backlog(&a, 1000, 12_500_000);
        let t1 = t0 + Duration::from_secs(2);
        caps.tick(t1, &floors(30_000), &Rtts::new(), std::slice::from_ref(&a));
        let one = relay::leg_cap(12_500_000, 30_300, 10, 1, relay::LEG_SNDBUF);
        assert_eq!(cap(&a), one);
        assert_eq!(
            caps.view(PEER, t1),
            Some(View {
                cap: u64::from(one),
                rate: 12_500_000,
                rtt_us: 30_300
            })
        );
        // A second leg comes: the share of one more; a third in the same
        // tick: both the share of two more. Once the two are busy, halves
        // of the same (the lower rate of the tick does not lower B̂).
        let b = leg(2);
        caps.start(PEER, &b.2, t1);
        assert_eq!(cap(&b), one / 2);
        let c = leg(3);
        caps.start(PEER, &c.2, t1);
        assert_eq!((cap(&b), cap(&c)), (one / 3, one / 3));
        backlog(&a, 1000, 6_000_000);
        backlog(&b, 1000, 5_000_000);
        let legs = [a, b];
        caps.tick(
            t1 + Duration::from_secs(1),
            &floors(30_000),
            &Rtts::new(),
            &legs,
        );
        assert_eq!((cap(&legs[0]), cap(&legs[1])), (one / 2, one / 2));
        // A leg that is not busy (a short backlog) gets the share of one
        // more; its bytes count for the rate.
        backlog(&legs[0], 1000, 11_000_000);
        backlog(&legs[1], 100, 1_000_000);
        caps.tick(
            t1 + Duration::from_secs(2),
            &floors(30_000),
            &Rtts::new(),
            &legs,
        );
        assert_eq!((cap(&legs[0]), cap(&legs[1])), (one, one / 2));
        // Under the cap a lower rate does not lower B̂ (it is what the cap
        // let through), past the 10 s of a sample too: B̂ holds while the
        // legs are capped and busy.
        let t2 = t1 + RATE_HOLD + Duration::from_secs(3);
        backlog(&legs[0], 1000, 2_000_000);
        caps.tick(t2, &floors(30_000), &Rtts::new(), &legs);
        assert_eq!(cap(&legs[0]), one);
        assert_eq!(caps.view(PEER, t2).unwrap().rate, 12_500_000);
        // Without a busy tick for 10 s the highest of the last ten minutes
        // stands in (a new transfer starts with it); then nothing is
        // capped.
        caps.tick(t2 + RATE_HOLD, &floors(30_000), &Rtts::new(), &legs);
        assert_eq!((cap(&legs[0]), cap(&legs[1])), (one, one));
        let late = t2 + PRIOR_HOLD + Duration::from_secs(1);
        caps.tick(late, &floors(30_000), &Rtts::new(), &legs);
        assert_eq!((cap(&legs[0]), cap(&legs[1])), (0, 0));
        assert_eq!(caps.view(PEER, late), None);
    }

    /// The peers of `caps` probe no more.
    fn without_probes(caps: &mut Caps) {
        for p in caps.peers.values_mut() {
            p.interval = u32::MAX;
            p.next_probe = u32::MAX;
        }
    }

    #[test]
    fn a_rate_under_the_cap_never_lowers_it() {
        let mut caps = Caps::new(10, relay::LEG_SNDBUF);
        let t0 = Instant::now();
        let s = Duration::from_secs(1);
        let a = leg(1);
        // 100 Mbit/s without the cap, then ever less under it (a cap that
        // was too low, a floor far below the round trip): the cap holds.
        for i in 0..2 {
            backlog(&a, 1000, 12_500_000);
            caps.tick(
                t0 + s * i,
                &floors(16_000),
                &Rtts::new(),
                std::slice::from_ref(&a),
            );
        }
        without_probes(&mut caps);
        let first = cap(&a);
        assert_eq!(
            first,
            relay::leg_cap(12_500_000, 16_300, 10, 1, relay::LEG_SNDBUF)
        );
        let mut rate = 12_500_000;
        for i in 2..100 {
            rate = rate * 9 / 10;
            backlog(&a, 1000, rate);
            caps.tick(
                t0 + s * i,
                &floors(16_000),
                &Rtts::new(),
                std::slice::from_ref(&a),
            );
            assert!(cap(&a) >= first, "at {i} s: {} < {first}", cap(&a));
            assert_eq!(caps.view(PEER, t0 + s * i).unwrap().rate, 12_500_000);
        }
        // A rate above it raises it at once.
        backlog(&a, 1000, 15_000_000);
        caps.tick(
            t0 + s * 100,
            &floors(16_000),
            &Rtts::new(),
            std::slice::from_ref(&a),
        );
        assert_eq!(caps.view(PEER, t0 + s * 100).unwrap().rate, 15_000_000);
    }

    /// One tick of `caps` for `a` (its peer's lanes at the floor of 30 ms),
    /// which delivered `rate` in it.
    fn run(caps: &mut Caps, a: &Leg, at: Instant, rate: u64) -> u32 {
        backlog(a, 1000, rate);
        caps.tick(at, &floors(30_000), &Rtts::new(), std::slice::from_ref(a));
        cap(a)
    }

    #[test]
    fn a_probe_that_finds_more_raises_the_gain_and_one_that_does_not_takes_the_paths_rate() {
        let mut caps = Caps::new(10, relay::LEG_SNDBUF);
        let start = Instant::now();
        let s = Duration::from_secs(1);
        let a = leg(1);
        assert_eq!(run(&mut caps, &a, start, 12_500_000), 0);
        let t0 = start + s;
        let base =
            |steps| relay::leg_cap(gained(12_500_000, steps), 30_300, 10, 1, relay::LEG_SNDBUF);
        let probe = |steps| {
            relay::leg_cap(
                gained(12_500_000, steps) * 3 / 2,
                30_300,
                10,
                1,
                relay::LEG_SNDBUF,
            )
        };
        // The path's 100 Mbit/s, then a tick to settle under the cap, three
        // at 60 Mbit/s under it; then the probe's tick at 3/2 of the cap.
        assert_eq!(run(&mut caps, &a, t0, 12_500_000), base(0));
        assert_eq!(run(&mut caps, &a, t0 + s, 9_000_000), base(0));
        for i in 2..4 {
            assert_eq!(run(&mut caps, &a, t0 + s * i, 7_500_000), base(0));
        }
        assert_eq!(run(&mut caps, &a, t0 + s * 4, 7_500_000), probe(0));
        // It delivered 90 Mbit/s, half again as much: the cap was the limit.
        // The gain rises by that (6/5 three times: 1.73) at once.
        assert_eq!(run(&mut caps, &a, t0 + s * 5, 11_250_000), base(3));
        assert_eq!(caps.peers[&PEER].safe, 3);
        // A probe after three ticks more (one settling) that finds no more:
        // the path is the limit at the rate the legs deliver now, and the
        // probes come less often. It kept its rate (within 15 %): the gain
        // the probe before found holds.
        for i in 6..9 {
            assert_eq!(run(&mut caps, &a, t0 + s * i, 11_000_000), base(3));
        }
        assert_eq!(caps.peers[&PEER].interval, PROBE_FIRST);
        let at =
            |rate, steps| relay::leg_cap(gained(rate, steps), 30_300, 10, 1, relay::LEG_SNDBUF);
        assert_eq!(run(&mut caps, &a, t0 + s * 9, 11_000_000), probe(3));
        assert_eq!(
            run(&mut caps, &a, t0 + s * 10, 11_200_000),
            at(11_200_000, 3)
        );
        assert_eq!(caps.view(PEER, t0 + s * 10).unwrap().rate, 11_200_000);
        assert_eq!(caps.peers[&PEER].interval, 2 * PROBE_FIRST);
        assert_eq!(caps.peers[&PEER].safe, 3);
        // The queue the legs keep lowers the gain no further than that.
        let queue: Rtts = [(PEER, vec![(0, 70_000)])].into();
        let tick = |caps: &mut Caps, i: u32, rate: u64| {
            backlog(&a, 1000, rate);
            caps.tick(
                t0 + s * i,
                &floors(30_000),
                &queue,
                std::slice::from_ref(&a),
            );
            cap(&a)
        };
        for i in 11..18 {
            tick(&mut caps, i, 8_000_000);
        }
        assert_eq!(caps.peers[&PEER].steps, 3);
        assert!(caps.peers[&PEER].probing);
        // A probe that finds the path slower than B̂ by more than that: the
        // gain is the queue's to steer again.
        assert_eq!(tick(&mut caps, 18, 8_100_000), at(8_100_000, 3));
        assert_eq!(caps.peers[&PEER].safe, 0);
        for i in 19..23 {
            tick(&mut caps, i, 8_000_000);
        }
        assert_eq!(caps.peers[&PEER].steps, 0);
    }

    #[test]
    fn a_cap_that_costs_no_rate_is_not_probed() {
        let mut caps = Caps::new(10, relay::LEG_SNDBUF);
        let t0 = Instant::now();
        let s = Duration::from_secs(1);
        let a = leg(1);
        let base = relay::leg_cap(12_500_000, 30_300, 10, 1, relay::LEG_SNDBUF);
        assert_eq!(run(&mut caps, &a, t0, 12_500_000), 0);
        // Under the cap 97 % of B̂: no probe, ever less often looked at.
        for i in 1..60 {
            assert_eq!(run(&mut caps, &a, t0 + s * i, 12_100_000), base, "at {i} s");
        }
        assert_eq!(caps.peers[&PEER].interval, PROBE_MAX);
        // 80 %: a probe.
        let probing = (60..90).any(|i| {
            run(&mut caps, &a, t0 + s * i, 10_000_000);
            caps.peers[&PEER].probing
        });
        assert!(probing);
    }

    #[test]
    fn a_cap_that_still_holds_the_rate_at_the_highest_gain_steps_aside() {
        let mut caps = Caps::new(10, relay::LEG_SNDBUF);
        let t0 = Instant::now();
        let s = Duration::from_secs(1);
        let a = leg(1);
        // A path whose legs deliver under any cap 60 % of what they would
        // with it raised by half: every probe finds the cap the limit.
        let mut t = t0;
        let mut aside = None;
        run(&mut caps, &a, t, 12_500_000);
        for _ in 0..60 {
            t += s;
            let probing = caps.peers[&PEER].probing;
            let c = run(
                &mut caps,
                &a,
                t,
                if probing { 10_000_000 } else { 6_000_000 },
            );
            if c == 0 {
                aside = Some(t);
                break;
            }
        }
        let at = aside.expect("the cap stepped aside");
        assert_eq!(caps.view(PEER, at), None);
        // Uncapped for five minutes (new splits too), then capped again,
        // from no gain.
        let fresh = leg(9);
        caps.start(PEER, &fresh.2, at + s);
        assert_eq!(cap(&fresh), 0);
        assert_eq!(run(&mut caps, &a, at + STEP_ASIDE - s, 12_500_000), 0);
        assert_eq!(
            run(&mut caps, &a, at + STEP_ASIDE, 12_500_000),
            relay::leg_cap(12_500_000, 30_300, 10, 1, relay::LEG_SNDBUF)
        );
    }

    /// A path of `rate` (bytes per second) whose round trip is `rtt_us`
    /// (with `queue_us` of queue per byte on the way beyond its pipe) while
    /// the legs keep `share` of their send buffers on the way: what they
    /// deliver in a tick under the cap `cap` (as set; the kernel doubles
    /// it), and the round trip then (µs).
    fn path(rate: u64, rtt_us: u32, share: f64, cap: u32) -> (u64, u32) {
        let on_way = 2.0 * f64::from(cap) * share;
        let pipe = rate as f64 * f64::from(rtt_us) / 1e6;
        if cap == 0 || on_way >= pipe {
            let queue = if cap == 0 { pipe } else { on_way - pipe };
            (rate, rtt_us + (queue / rate as f64 * 1e6) as u32)
        } else {
            ((on_way / f64::from(rtt_us) * 1e6) as u64, rtt_us)
        }
    }

    #[test]
    fn on_a_path_whose_floor_is_far_below_its_round_trip_the_cap_finds_its_rate() {
        // A real line: the subflows' floor 16 ms, a ping 30 ms; 0.6 of the
        // buffers on the way. Under the cap of B̂ × (R + q) the legs
        // deliver about half the rate; the queue the subflows keep looks
        // like 14 ms (above q), so that alone never raises the gain.
        let mut caps = Caps::new(10, relay::LEG_SNDBUF);
        let t0 = Instant::now();
        let s = Duration::from_secs(1);
        let a = leg(1);
        let c = 12_500_000;
        let mut got = Vec::new();
        let mut capped = 0;
        for i in 0..60u32 {
            let (rate, rtt) = path(c, 30_000, 0.6, capped);
            got.push(rate);
            backlog(&a, 1000, rate);
            let queue: Rtts = [(PEER, vec![(0, rtt)])].into();
            caps.tick(
                t0 + s * i,
                &floors(16_000),
                &queue,
                std::slice::from_ref(&a),
            );
            capped = cap(&a);
        }
        // Never below what the first cap let through, and from 15 s on
        // 95 % of the path's rate at least, on average and in every tick.
        let first = got[2];
        assert!(first * 100 < c * 85, "{got:?}");
        assert!(got[2..].iter().all(|r| *r >= first), "{got:?}");
        let late = &got[15..];
        assert!(late.iter().all(|r| *r * 100 >= c * 95), "{got:?}");
        // Where the floor is the round trip, the cap stays at B̂ × (R + q):
        // no probe finds more.
        let mut caps = Caps::new(10, relay::LEG_SNDBUF);
        let mut capped = 0;
        let mut rtts = Vec::new();
        for i in 0..60u32 {
            let (rate, rtt) = path(c, 30_000, 0.6, capped);
            backlog(&a, 1000, rate);
            let queue: Rtts = [(PEER, vec![(0, rtt)])].into();
            caps.tick(
                t0 + s * i,
                &floors(30_000),
                &queue,
                std::slice::from_ref(&a),
            );
            capped = cap(&a);
            rtts.push(rtt);
        }
        assert_eq!(caps.peers[&PEER].safe, 0, "{:?}", caps.peers[&PEER]);
        let mut late = rtts[20..].to_vec();
        late.sort_unstable();
        assert!(late[late.len() / 2] <= 50_000, "{rtts:?}");
    }

    #[test]
    fn the_queue_the_legs_keep_steers_their_gain() {
        let mut caps = Caps::new(10, relay::LEG_SNDBUF);
        let t0 = Instant::now();
        let a = leg(1);
        let s = Duration::from_secs(1);
        // The queue over lane 0's floor (30 ms), of its subflow that sends,
        // and of one at lane 2 (30.2 ms).
        let sending = |ms: u32| -> Rtts {
            [(PEER, vec![(0, 30_000 + ms * 1000), (2, 30_200 + ms * 1000)])].into()
        };
        let at =
            |steps| relay::leg_cap(gained(12_500_000, steps), 30_300, 10, 1, relay::LEG_SNDBUF);
        // (The start of the transfer, not capped.)
        backlog(&a, 1000, 12_500_000);
        caps.tick(t0, &floors(30_000), &sending(1), std::slice::from_ref(&a));
        let mut tick = |i: u32, ms: u32| {
            backlog(&a, 1000, 12_500_000);
            caps.tick(
                t0 + s * (i + 1),
                &floors(30_000),
                &sending(ms),
                std::slice::from_ref(&a),
            );
            without_probes(&mut caps);
            cap(&a)
        };
        // Not before the legs were capped a tick, and not in the first tick
        // under the cap (what was on the way beyond it drains). A queue
        // below q: a step up every three ticks in a row (not one between).
        assert_eq!(tick(0, 1), at(0));
        assert_eq!(tick(1, 1), at(0));
        assert_eq!(tick(2, 1), at(0));
        assert_eq!(tick(3, 9), at(0));
        assert_eq!(tick(4, 1), at(1));
        assert_eq!(tick(5, 10), at(1));
        // (A gain the probes found, the most.)
        let p = caps.peers.get_mut(&PEER).unwrap();
        p.steps = GAIN_STEPS;
        p.safe = 2;
        let mut tick = |i: u32, ms: u32| {
            backlog(&a, 1000, 12_500_000);
            caps.tick(
                t0 + s * (i + 1),
                &floors(30_000),
                &sending(ms),
                std::slice::from_ref(&a),
            );
            without_probes(&mut caps);
            cap(&a)
        };
        assert!(at(2) > at(1) && at(1) > at(0));
        // Within 2 q: held; above: a step down a tick, down to what the
        // probe found.
        assert_eq!(tick(6, 1), at(GAIN_STEPS));
        assert_eq!(tick(7, 20), at(GAIN_STEPS));
        assert_eq!(tick(8, 21), at(GAIN_STEPS - 1));
        for i in 9..30 {
            tick(i, 40);
        }
        assert_eq!(tick(30, 40), at(2));
        // No subflow sends: held.
        backlog(&a, 1000, 12_500_000);
        caps.tick(
            t0 + s * 33,
            &floors(30_000),
            &Rtts::new(),
            std::slice::from_ref(&a),
        );
        assert_eq!(cap(&a), at(2));
        assert_eq!(gained(1_000_000, 1), 1_200_000);
        assert_eq!(gained(1_000_000, 0), 1_000_000);
    }

    #[test]
    fn a_tick_with_a_short_backlog_gives_no_rate() {
        let mut caps = Caps::new(10, relay::LEG_SNDBUF);
        let t0 = Instant::now();
        let a = leg(1);
        // (A burst of 200 ms at 1 Gbit/s: the LAN was the limit else.)
        backlog(&a, 200, 25_000_000);
        caps.tick(t0, &floors(30_000), &Rtts::new(), std::slice::from_ref(&a));
        assert_eq!(cap(&a), 0);
        // Without a floor no cap either.
        backlog(&a, 1000, 12_500_000);
        let other = [((Ipv4Addr::new(240, 0, 0, 3), 0), 5000)].into();
        let mut caps = Caps::new(10, relay::LEG_SNDBUF);
        caps.tick(t0, &other, &Rtts::new(), std::slice::from_ref(&a));
        assert_eq!(cap(&a), 0);
        // Off: never.
        let mut caps = Caps::new(0, relay::LEG_SNDBUF);
        backlog(&a, 1000, 12_500_000);
        caps.tick(t0, &floors(30_000), &Rtts::new(), std::slice::from_ref(&a));
        caps.tick(
            t0 + Duration::from_secs(1),
            &floors(30_000),
            &Rtts::new(),
            std::slice::from_ref(&a),
        );
        assert_eq!(cap(&a), 0);
        assert_eq!(caps.view(PEER, t0), None);
    }

    #[test]
    fn the_floor_holds_five_minutes_and_a_busy_peer_drains_where_it_was_not_seen_again() {
        let mut caps = Caps::new(10, relay::LEG_SNDBUF);
        let t0 = Instant::now();
        let a = leg(1);
        let s = Duration::from_secs(1);
        // The floor of the start, then a queue of 10 ms under the load.
        caps.tick(t0, &floors(30_000), &Rtts::new(), std::slice::from_ref(&a));
        let mut drained = Vec::new();
        for i in 1..=400u32 {
            let t = t0 + s * i;
            backlog(&a, 1000, 12_500_000);
            // (The drain's tick: the floor is seen again.)
            let seen = if caps.peers[&PEER].draining {
                30_000
            } else {
                40_000
            };
            caps.tick(t, &floors(seen), &Rtts::new(), std::slice::from_ref(&a));
            if caps.peers[&PEER].draining {
                drained.push(i);
                assert_eq!(
                    cap(&a),
                    relay::leg_cap(12_500_000, 30_300 / 2, 0, 1, relay::LEG_SNDBUF)
                );
            } else if i > 1 {
                assert_eq!(caps.view(PEER, t).unwrap().rtt_us, 30_300, "at {i} s");
            }
        }
        // Not in the first half (the floor of the start is in it); in the
        // second, which has not seen it again, 10 s before its end; not in
        // the third, which has the drain's sample (and the floor holds
        // throughout).
        assert_eq!(drained, vec![290]);
        // Without load no drain: a floor that rose is taken.
        let mut caps = Caps::new(10, relay::LEG_SNDBUF);
        caps.tick(t0, &floors(30_000), &Rtts::new(), &[]);
        caps.tick(t0 + FLOOR_HALF, &floors(40_000), &Rtts::new(), &[]);
        caps.tick(t0 + FLOOR_HALF * 2, &floors(40_000), &Rtts::new(), &[]);
        assert_eq!(caps.peers[&PEER].floor.rtt(), Some(40_300));
    }

    #[test]
    fn a_tunnels_own_queue_wins_over_the_boxs_and_holds_from_the_next_tick() {
        // The box caps nothing (its variable says 0); the tunnel to PEER
        // asks for 10 ms.
        let mut caps = Caps::new(0, relay::LEG_SNDBUF);
        let other = Ipv4Addr::new(240, 0, 0, 3);
        caps.set_queues([(PEER, 10)].into());
        assert_eq!(caps.queue(PEER), (10, true));
        assert_eq!(caps.queue(other), (0, false));
        let t0 = Instant::now();
        let a = leg(1);
        let b: Leg = (2, other, Arc::new(Counts::default()));
        let mut both = floors(30_000);
        both.extend((0..4).map(|l| ((other, l), 30_000)));
        let mut t = t0;
        for _ in 0..3 {
            backlog(&a, 1000, 12_500_000);
            backlog(&b, 1000, 12_500_000);
            t += Duration::from_secs(1);
            caps.tick(t, &both, &Rtts::new(), &[a.clone(), b.clone()]);
        }
        let one = relay::leg_cap(12_500_000, 30_300, 10, 1, relay::LEG_SNDBUF);
        assert_eq!((cap(&a), cap(&b)), (one, 0));
        assert!(
            !caps.peers.contains_key(&other),
            "an uncapped peer keeps no state"
        );
        // Off for that tunnel too, live: its legs get their buffers back at
        // the next tick, its state goes.
        caps.set_queues([(PEER, 0)].into());
        assert_eq!(caps.queue(PEER), (0, true));
        backlog(&a, 1000, 12_500_000);
        caps.tick(
            t + Duration::from_secs(1),
            &both,
            &Rtts::new(),
            std::slice::from_ref(&a),
        );
        assert_eq!(cap(&a), 0);
        assert!(caps.peers.is_empty());
        assert_eq!(caps.view(PEER, t + Duration::from_secs(1)), None);
        // A box with 10 ms whose tunnel says off: not capped.
        let mut caps = Caps::new(10, relay::LEG_SNDBUF);
        caps.set_queues([(PEER, 0)].into());
        assert_eq!(
            (caps.queue(PEER), caps.queue(other)),
            ((0, true), (10, false))
        );
    }

    #[test]
    fn a_tunnel_that_sets_nothing_on_a_box_without_the_variable_is_capped_at_10_ms() {
        // The daemon's settings where its environment sets no queue (or an
        // empty one), and what the network feeds of a tunnel whose
        // local.toml sets no relay_queue (daemon::lanes, split.rs).
        let settings = super::super::Settings::from_vars(|_| None).unwrap();
        assert_eq!((settings.queue_ms, settings.queue_env), (10, false));
        let empty = super::super::Settings::from_vars(|name| {
            (name == relay::QUEUE_ENV).then(|| " ".to_string())
        })
        .unwrap();
        assert_eq!((empty.queue_ms, empty.queue_env), (10, false));
        let local = wanderlan_core::config::Local::default();
        let own = local.relay_queue(SiteId::provisional("lab")).ms();
        assert_eq!(own, None, "auto: the box's");
        let mut caps = Caps::new(settings.queue_ms, relay::LEG_SNDBUF);
        caps.set_queues(own.map(|q| (PEER, q)).into_iter().collect());
        assert_eq!(caps.queue(PEER), (10, false));
        // A transfer gets the cap of 10 ms of queue from its second busy
        // tick on.
        let t0 = Instant::now();
        let a = leg(1);
        let mut t = t0;
        for _ in 0..2 {
            backlog(&a, 1000, 12_500_000);
            t += Duration::from_secs(1);
            caps.tick(t, &floors(30_000), &Rtts::new(), std::slice::from_ref(&a));
        }
        let one = relay::leg_cap(12_500_000, 30_300, 10, 1, relay::LEG_SNDBUF);
        assert_eq!(cap(&a), one);
        assert!(one < relay::LEG_SNDBUF, "{one}");
        // The variable at 0: no cap where a tunnel sets none.
        let off = super::super::Settings::from_vars(|name| {
            (name == relay::QUEUE_ENV).then(|| "0".to_string())
        })
        .unwrap();
        assert_eq!((off.queue_ms, off.queue_env), (0, true));
        assert_eq!(
            Caps::new(off.queue_ms, relay::LEG_SNDBUF).queue(PEER),
            (0, false)
        );
    }
}
