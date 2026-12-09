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
//!   over the longest backlog. None such: the highest B̂ of the last
//!   [`PRIOR_HOLD`] (the path's rate as a transfer found it lately; a new
//!   transfer starts with it instead of filling the queue for its first
//!   second), else no cap: the legs send from their buffer as made.
//! - its round trip floor R: per lane the lowest of its subflows
//!   ([`super::subflows::floors`]) over the last 150 to 300 s, the highest
//!   of the lanes that have subflows.
//! - the cap: about B̂ × (R + q) on the way together ([`relay::leg_cap`];
//!   q of [`relay::QUEUE_ENV`], a quarter of R at least), in equal shares
//!   to its busy legs (backlogged [`BUSY_MIN`] of the last tick); one that
//!   is not busy gets the share it would have as one more, and so do the
//!   splits that began since the tick, all of them together ([`Caps::start`]:
//!   four at once take the share of four more, not each that of one). With
//!   the cap the legs to a peer keep a queue of about q (one leg less, four
//!   more: [`relay::leg_cap`]): they grow by about (R + q) / R a tick where
//!   the path has room, and a sample above B̂ raises it at once.
//! - its gain, which only ever raises the cap: how much of its buffer a leg
//!   keeps on the way is the kernel's, and it differs (one leg about 0.6 of
//!   it, four 0.8). So each tick where its legs were capped and busy, the
//!   queue they keep (the median of the smoothed round trips of the
//!   subflows that send, [`super::subflows::sending`], over their lane's
//!   floor) steers it: below q one [`GAIN_STEP`] up (the cap, not the
//!   path, was the limit), above 2 q one down, within [`GAIN_STEPS`]. That
//!   round trip carries more than the bottleneck's queue (delayed
//!   acknowledgements of a leg the cap holds back: one leg's subflows saw
//!   7 to 23 ms where a ping beside it saw 0 to 5), so it is no measure to
//!   lower the cap by; it only finds the room that is surely there.
//! - The queue under the cap stays, and the subflows' lowest round trip
//!   (the kernel's of its last five minutes) would creep up with it in a
//!   transfer that never pauses, the cap with it. So where the current half
//!   of the floor's window has not seen a lane's floor again (within
//!   [`FLOOR_SEEN`]), a busy peer's legs drain once in its last
//!   [`PROBE_LEAD`]: one tick with about 3/4 of B̂ × R on the way, the
//!   queue empties, the subflows see the floor (a quarter of a second of
//!   the rate in five minutes at most). A floor that truly rose (another
//!   route) is taken then.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use tracing::debug;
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
pub const PROBE_LEAD: Duration = Duration::from_secs(10);
/// A floor is seen again by a sample within this of it (µs).
pub const FLOOR_SEEN: u32 = 1000;
/// How often the log says the caps of a peer (at debug).
const TELL_EVERY: Duration = Duration::from_secs(10);
/// A step of the gain: 6/5.
pub const GAIN_STEP: (u64, u64) = (6, 5);
/// The most steps of the gain: 6/5 to the power of 7 (3.6).
pub const GAIN_STEPS: u8 = 7;

/// A split as the caps see it: its id, its peer, its counts.
pub type Leg = (u64, Ipv4Addr, Arc<Counts>);

/// `rate` × the gain of `steps` ([`GAIN_STEP`]).
fn gained(rate: u64, steps: u8) -> u64 {
    let (up, down) = GAIN_STEP;
    (0..steps).fold(rate, |r, _| r.saturating_mul(up) / down)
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
    /// q (ms; 0: no caps).
    queue_ms: u32,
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
    probed: bool,
}

impl Floor {
    /// The samples of a tick (lane, µs).
    fn see(&mut self, now: Instant, samples: &BTreeMap<u8, u32>) {
        let since = *self.since.get_or_insert(now);
        if now.saturating_duration_since(since) >= FLOOR_HALF {
            self.before = std::mem::take(&mut self.current);
            self.since = Some(now);
            self.probed = false;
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
    fn wants_probe(&self, now: Instant) -> bool {
        let Some(since) = self.since else {
            return false;
        };
        if self.probed || now.saturating_duration_since(since) + PROBE_LEAD < FLOOR_HALF {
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
            max,
            peers: BTreeMap::new(),
            seen: HashMap::new(),
        }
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
        if self.queue_ms == 0 {
            return;
        }
        let mut samples: BTreeMap<Ipv4Addr, BTreeMap<u8, u32>> = BTreeMap::new();
        for ((peer, lane), us) in floors {
            samples.entry(*peer).or_default().insert(*lane, *us);
        }
        for (peer, s) in &samples {
            self.peers.entry(*peer).or_default().floor.see(now, s);
        }
        // The backlog of each split since the last tick (a new one: since
        // its start), per peer: the bytes, the longest, the busy legs.
        let busy_ns = u64::try_from(BUSY_MIN.as_nanos()).unwrap_or(u64::MAX);
        let mut seen = HashMap::with_capacity(legs.len());
        let mut per: BTreeMap<Ipv4Addr, (u64, u64, usize)> = BTreeMap::new();
        let mut busy = HashMap::with_capacity(legs.len());
        for (id, peer, counts) in legs {
            let ns = counts.backlog_ns.load(Ordering::Relaxed);
            let bytes = counts.backlog_bytes.load(Ordering::Relaxed);
            let (ns0, bytes0) = self.seen.get(id).copied().unwrap_or_default();
            seen.insert(*id, (ns, bytes));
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
                p.rates
                    .push_back((now, u64::try_from(rate).unwrap_or(u64::MAX)));
            }
            p.busy = *n;
        }
        let (queue_ms, max) = (self.queue_ms, self.max);
        self.peers.retain(|peer, p| {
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
            let estimate = p.rate(now).zip(p.floor.rtt());
            // The gain, where the legs were capped (not drained) and busy.
            p.queue = rtts.get(peer).and_then(|r| queue(&p.floor, r));
            if let Some(((rate, rtt), queue)) = estimate.zip(p.queue)
                && p.capped
                && !p.draining
                && p.busy > 0
            {
                let target = (queue_ms.saturating_mul(1000)).max(rtt / 4);
                let room = relay::leg_cap(gained(rate, p.steps), rtt, queue_ms, 1, u32::MAX)
                    < max.saturating_mul(u32::try_from(p.busy).unwrap_or(u32::MAX));
                if queue < target && room {
                    p.steps = (p.steps + 1).min(GAIN_STEPS);
                } else if queue > target.saturating_mul(2) {
                    p.steps = p.steps.saturating_sub(1);
                }
            }
            p.capped = estimate.is_some();
            p.draining = p.busy > 0 && estimate.is_some() && p.floor.wants_probe(now);
            if p.draining {
                p.floor.probed = true;
                debug!(
                    "Lane relay: the legs to {peer} drain for a tick (the floor of a lane's round trip was not seen again)"
                );
            }
            if let Some((rate, rtt)) = estimate.filter(|_| p.busy > 0)
                && p.told.is_none_or(|t| now.saturating_duration_since(t) >= TELL_EVERY)
            {
                p.told = Some(now);
                debug!(
                    "Lane relay: the legs to {peer}: {:.1} Mbit/s, round trip floor {:.1} ms, queue {}, gain {:.2}, {} busy, send buffers {} bytes together",
                    rate as f64 * 8e-6,
                    f64::from(rtt) / 1000.0,
                    p.queue
                        .map_or("unknown".to_string(), |q| format!("{:.1} ms", f64::from(q) / 1000.0)),
                    gained(1_000_000, p.steps) as f64 / 1e6,
                    p.busy,
                    relay::leg_cap(gained(rate, p.steps), rtt, queue_ms, 1, u32::MAX)
                );
            }
            per.contains_key(peer)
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
        let Some(p) = self.peers.get(&peer).filter(|_| self.queue_ms > 0) else {
            return 0;
        };
        let Some((rate, rtt)) = p.rate(now).zip(p.floor.rtt()) else {
            return 0;
        };
        let legs = p.busy + usize::from(!busy);
        let rate = gained(rate, p.steps);
        if p.draining {
            relay::leg_cap(rate, rtt / 2, 0, legs, self.max)
        } else {
            relay::leg_cap(rate, rtt, self.queue_ms, legs, self.max)
        }
    }

    /// A new split to `peer` (its `counts`): its cap, and that of the
    /// others that began since the last tick, as shares of one more each.
    pub fn start(&mut self, peer: Ipv4Addr, counts: &Arc<Counts>, now: Instant) {
        let (queue_ms, max) = (self.queue_ms, self.max);
        let Some(p) = self.peers.get_mut(&peer).filter(|_| queue_ms > 0) else {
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
        let p = self.peers.get(&peer).filter(|_| self.queue_ms > 0)?;
        let (rate, rtt_us) = p.rate(now).zip(p.floor.rtt())?;
        Some(View {
            cap: u64::from(relay::leg_cap(
                gained(rate, p.steps),
                rtt_us,
                self.queue_ms,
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
        // 100 Mbit/s for a second: the highest lane's floor, 30.3 ms.
        backlog(&a, 1000, 12_500_000);
        let t1 = t0 + Duration::from_secs(1);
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
        // B̂ holds for 10 s; then the highest of the last ten minutes
        // stands in where no sample counts (a new transfer starts with
        // it), not a lower one (a slow receiver's); then nothing is
        // capped.
        let t2 = t1 + RATE_HOLD + Duration::from_secs(3);
        backlog(&legs[0], 1000, 2_000_000);
        caps.tick(t2, &floors(30_000), &Rtts::new(), &legs);
        let slow = relay::leg_cap(2_000_000, 30_300, 10, 1, relay::LEG_SNDBUF);
        assert_eq!(cap(&legs[0]), slow);
        caps.tick(t2 + RATE_HOLD, &floors(30_000), &Rtts::new(), &legs);
        assert_eq!((cap(&legs[0]), cap(&legs[1])), (one, one));
        let late = t1 + PRIOR_HOLD + Duration::from_secs(3);
        caps.tick(late, &floors(30_000), &Rtts::new(), &legs);
        assert_eq!((cap(&legs[0]), cap(&legs[1])), (0, 0));
        assert_eq!(caps.view(PEER, late), None);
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
        let mut tick = |i: u32, ms: u32| {
            backlog(&a, 1000, 12_500_000);
            caps.tick(
                t0 + s * i,
                &floors(30_000),
                &sending(ms),
                std::slice::from_ref(&a),
            );
            cap(&a)
        };
        // Not before the legs were capped a tick.
        assert_eq!(tick(0, 1), at(0));
        // A queue below q: a step up a tick, up to the most.
        assert_eq!(tick(1, 1), at(1));
        assert_eq!(tick(2, 9), at(2));
        assert!(at(2) > at(1) && at(1) > at(0));
        for i in 3..12 {
            tick(i, 1);
        }
        assert_eq!(tick(12, 1), at(GAIN_STEPS));
        // Within q and 2 q: held; above: a step down a tick, down to none
        // (the cap of B̂ alone).
        assert_eq!(tick(13, 10), at(GAIN_STEPS));
        assert_eq!(tick(14, 20), at(GAIN_STEPS));
        assert_eq!(tick(15, 21), at(GAIN_STEPS - 1));
        for i in 16..30 {
            tick(i, 40);
        }
        assert_eq!(tick(30, 40), at(0));
        // No subflow sends: held.
        backlog(&a, 1000, 12_500_000);
        caps.tick(
            t0 + s * 31,
            &floors(30_000),
            &Rtts::new(),
            std::slice::from_ref(&a),
        );
        assert_eq!(cap(&a), at(0));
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
            } else {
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
}
