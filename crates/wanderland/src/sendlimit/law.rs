//! How `shape = "auto"` learns the send limit of an encrypted tunnel, in
//! running traffic and without a speed test: the rate just below the one
//! above which the path drops.
//!
//! While a tunnel is busy the daemon asks the peer every 100 ms what its
//! WireGuard devices got from here. The question travels the path of the
//! packets: what was sent into the tunnel before it and is not there when
//! it arrives is lost ([`Sample`]), the time it took says how long the
//! queue on the way is, and what arrives per second is what the path
//! carries. From that:
//!
//! * **Nothing known**: no limit. Loss over the one the path always has
//!   ([`SPANS`]) is an overload until shown otherwise: the limit becomes
//!   [`BELOW`] of what arrived while the path dropped.
//! * **The check** ([`State::Check`]): the loss must go with that. Where it
//!   does, the limit is found. Where it stays the same at a lower rate it
//!   does not come from the rate (a mobile cell): the limit goes back to
//!   what it was, and that loss counts as the path's own from then on.
//!   Where most of it stays, the path carries still less: once more.
//! * **Holding**: at the limit and without loss for a while, the tunnel
//!   tries a little more ([`State::Probe`]): 2 %, then twice that with
//!   every step that arrives whole. The step that does not says what the
//!   path carries now, exactly, as it was full. At the edge the tries get
//!   rare (from [`PROBE_MIN`] to [`PROBE_MAX`] apart).
//! * **Several tunnels** on one upload drop together: what they got through
//!   together is shared out, the same to each that wants it, and one of
//!   them tries at a time. When one goes quiet, another tries at once what
//!   that one had.
//!
//! The delay alone never makes a limit (a deep buffer is for
//! `relay-queue`, which holds the relay's connections to a short queue).
//! It only counts against a try, and against a limit that is there: a
//! queue that stands at the limit says the path carries less than it.
//!
//! Nothing here knows the time, the maps or the peer: [`super`] calls it,
//! the tests run it against a path they make up. Rates are bytes per
//! second of IP packets on the path, times are seconds.

use std::collections::{BTreeMap, VecDeque};

/// The limit, as a share of what the path carried while it dropped.
pub const BELOW: f64 = 0.99;
/// The loss over what the path always loses that is an overload, by how
/// long it is looked at (s, share): much at once, little over longer.
const SPANS: [(f64, f64); 3] = [(0.3, 0.02), (1.0, 0.006), (3.0, 0.002)];
/// What two counters that are not read at the same moment may differ by (s
/// of the rate).
const SLACK: f64 = 0.003;
/// A full packet on the path, and the least number of them that is loss.
const PACKET: f64 = 1500.0;
const LOST_MIN: f64 = 8.0;
/// After a change of the limit: how long what left before it may still
/// wait in fq ([`wanderlan_core::sys::limit::WAIT_TCP_NS`]), and on the way.
const SETTLE: f64 = 0.15;
/// The shortest span a rate is read over (s): two questions. One over more
/// would have the start of a transfer in it, before the path was full.
const RATE_SPAN: f64 = 0.18;
/// A gap between two answers longer than this: the path was dead, nothing
/// is made of it (s).
const GAP: f64 = 2.0;
/// A tunnel without an answer for this long is quiet (s).
const QUIET: f64 = 1.0;
/// The samples kept (s).
const KEEP: f64 = 4.0;
/// A tunnel is at its limit from this share of it on.
const AT_LIMIT: f64 = 0.9;
/// The share of the loss before that says it did not go.
const STAYS: f64 = 0.6;
/// Cuts after which loss that stays is the path's own: light, heavy loss
/// (a path that fell to a fraction takes a few cuts).
const CUTS_LIGHT: u32 = 2;
const CUTS_HEAVY: u32 = 5;
const HEAVY: f64 = 0.05;
/// The first step of a try, and the most (shares of the limit).
const STEP: f64 = 0.02;
const STEP_MAX: f64 = 0.32;
/// ... and the first one after a limit was found where none was known: the
/// bursts a transfer starts with overflow a small buffer before the path is
/// full, so it may be far too low.
const STEP_NEW: f64 = 0.08;
/// How long a step is looked at (s), and how long it may take to get the
/// traffic for it.
const STEP_SPAN: f64 = 0.6;
const STEP_LONGEST: f64 = 2.0;
/// The time between two tries (s).
pub const PROBE_MIN: f64 = 5.0;
/// ... and after a limit was found (it may be a little low).
const PROBE_FIRST: f64 = 1.5;
pub const PROBE_MAX: f64 = 60.0;
/// The queue of a try that grows (s), at least.
const QUEUE_PROBE: f64 = 0.003;
/// The queue that stands at a limit (s) and says it is too high: well above
/// the one `relay-queue` aims at (30 ms).
const QUEUE_STANDS: f64 = 0.08;
/// While a queue drains the limit is this share of itself, at most as long
/// as that (s).
const DRAIN: f64 = 0.85;
const DRAIN_MAX: f64 = 2.5;
/// The least round trip creeps up by this per second: the clocks of two
/// boxes are not the same.
const FLOOR_CREEP: f64 = 5e-5;
/// The least limit (bytes/s: 256 kbit/s).
const LEAST: f64 = 32_000.0;
/// Two tunnels whose limits differ by more than this share theirs anew
/// when both want more.
const UNEVEN: f64 = 1.25;

/// What one question and its answer say.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Sample {
    /// When it was asked, here.
    pub sent: f64,
    /// What WireGuard had sent into the tunnel then (its bytes), and the
    /// programs (IP packets on the path).
    pub tx: f64,
    pub path: f64,
    /// What the peer's WireGuard had got when it counted.
    pub rx: f64,
    /// When the question arrived there, and when it counted, by the clock
    /// of the peer.
    pub came: f64,
    pub at: f64,
}

/// What a span of samples says.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
struct Span {
    /// Its length (s, here) and what was sent in it (IP bytes).
    secs: f64,
    sent: f64,
    /// The share of it that was lost.
    lost: f64,
}

impl Span {
    fn rate(&self) -> f64 {
        self.sent / self.secs.max(1e-3)
    }

    /// The least share lost that is loss at all in this span: the counters
    /// are not read at one moment, and a few packets are none.
    fn blur(&self) -> f64 {
        (SLACK / self.secs.max(1e-3)).max(LOST_MIN * PACKET / self.sent.max(1.0))
    }
}

/// What a tunnel is at.
#[derive(Debug, Clone, Copy, PartialEq)]
enum State {
    /// No limit known, or the one that holds.
    Hold,
    /// The limit was cut for a loss: does it go? `from`: the limit before,
    /// `share`: the loss before, `cuts`: how many there were.
    Check {
        from: Option<f64>,
        share: f64,
        cuts: u32,
    },
    /// A try: the limit before all steps, the step that runs, when it
    /// began, and the delay before it.
    Probe {
        from: f64,
        step: f64,
        began: f64,
        delay: Option<f64>,
    },
}

/// What a tunnel keeps for the next start.
#[derive(Debug, Clone, Copy, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Learned {
    /// The limit (bytes/s of IP packets on the path).
    pub rate: f64,
    /// The share the path loses whatever the rate.
    #[serde(default)]
    pub loss: f64,
    /// When that was last seen to hold (s since 1970).
    pub t: f64,
}

/// Something the log tells.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Said {
    /// The path drops above `carries`: the limit is `limit`.
    Cut { carries: f64, lost: f64, limit: f64 },
    /// The loss stays at any rate: it is the path's own.
    Random { lost: f64, limit: Option<f64> },
    /// The path carries more: the limit went from `from` to `limit`.
    Raised { from: f64, limit: f64 },
}

/// The limit of one tunnel, as it is learned.
#[derive(Debug, Clone)]
pub struct Tunnel {
    samples: VecDeque<Sample>,
    /// Samples sent before this do not count.
    since: f64,
    limit: Option<f64>,
    state: State,
    /// The share the path loses whatever the rate, and how much that
    /// changes.
    base: f64,
    blur: f64,
    /// The least delay (s, of two clocks), when it was told last, and how
    /// much one differs from the next.
    floor: Option<(f64, f64)>,
    jitter: f64,
    /// Until when a queue drains.
    drain: f64,
    /// When the next try is due, and the time between two.
    next: f64,
    every: f64,
    /// The limit was found just now, where none was known.
    new: bool,
    /// What the other tunnels sent when the limit was found.
    others: f64,
    /// When the limit was last seen to hold.
    seen: f64,
    said: Vec<Said>,
}

impl Tunnel {
    pub fn new(learned: Option<Learned>, now: f64) -> Self {
        Self {
            samples: VecDeque::new(),
            since: now,
            limit: learned.map(|l| l.rate.max(LEAST)),
            state: State::Hold,
            base: learned.map_or(0.0, |l| l.loss.clamp(0.0, 0.5)),
            blur: 0.0,
            floor: None,
            jitter: 0.0,
            drain: 0.0,
            next: now + PROBE_MIN,
            every: PROBE_MIN,
            new: false,
            others: 0.0,
            seen: now,
            said: Vec::new(),
        }
    }

    /// The limit that holds now.
    pub fn limit(&self, now: f64) -> Option<f64> {
        let limit = match self.state {
            State::Probe { from: _, step, .. } => self.limit.map(|l| l * (1.0 + step)),
            _ => self.limit,
        };
        limit.map(|l| if now < self.drain { l * DRAIN } else { l }.max(LEAST))
    }

    /// The limit as it was found (without what is tried or drained).
    pub fn learned(&self) -> Option<f64> {
        match self.state {
            State::Probe { from, .. } => Some(from),
            State::Check { from, .. } => from.or(self.limit),
            State::Hold => self.limit,
        }
    }

    /// The share the path loses whatever the rate.
    pub fn loss(&self) -> f64 {
        self.base
    }

    /// It tries more, or checks whether a loss went.
    pub fn checking(&self) -> bool {
        matches!(self.state, State::Check { .. })
    }

    pub fn trying(&self) -> bool {
        matches!(self.state, State::Probe { .. })
    }

    /// When the limit was last seen to hold.
    pub fn seen(&self) -> f64 {
        self.seen
    }

    /// Nothing of before counts any more (the tunnel was measured, the
    /// counters began anew, the path was dead): what it learned stays.
    pub fn restart(&mut self, now: f64) {
        self.samples.clear();
        self.since = now;
        self.drain = 0.0;
        match self.state {
            State::Probe { from, .. } => self.limit = Some(from),
            State::Check { from, .. } if from.is_some() => self.limit = from,
            _ => {}
        }
        self.state = State::Hold;
        self.next = self.next.max(now + 1.0);
    }

    /// Takes the answer to a question.
    pub fn sample(&mut self, s: Sample, now: f64) {
        if let Some(last) = self.samples.back() {
            if s.sent <= last.sent {
                return;
            }
            if s.tx < last.tx || s.path < last.path || s.rx < last.rx || s.at <= last.at {
                // (A device made anew, a box started again.)
                self.floor = None;
                self.restart(now);
            } else if s.sent - last.sent > GAP {
                let state = self.state;
                self.restart(now.min(s.sent));
                // A check goes on with what comes now.
                if let State::Check { .. } = state {
                    self.state = state;
                }
            }
        }
        // What came while it was about to count was sent after the
        // question.
        let mut s = s;
        if let Some(l) = self.samples.back()
            && s.at > l.at
        {
            let late = (s.at - s.came).clamp(0.0, 0.05);
            s.rx -= (s.rx - l.rx) / (s.at - l.at) * late.min(s.at - l.at);
            s.rx = s.rx.max(l.rx);
            s.at -= late;
            if s.at <= l.at {
                return;
            }
        }
        let delay = s.came - s.sent;
        let last = self.samples.back().map(|l| l.came - l.sent);
        if let Some(last) = last {
            self.jitter += ((delay - last).abs().min(0.05) - self.jitter) * 0.1;
        }
        self.floor = Some(match self.floor {
            Some((floor, t)) => {
                let crept = floor + (s.sent - t).max(0.0) * FLOOR_CREEP;
                (crept.min(delay), s.sent)
            }
            None => (delay, s.sent),
        });
        self.samples.push_back(s);
        while self.samples.front().is_some_and(|f| s.sent - f.sent > KEEP) {
            self.samples.pop_front();
        }
    }

    /// The samples that count, with what was lost up to each: the least of
    /// what was missing then and later (what only came late is not lost).
    fn lost(&self) -> Vec<(Sample, f64)> {
        let mut least = f64::INFINITY;
        let mut out: Vec<(Sample, f64)> = self
            .samples
            .iter()
            .rev()
            .take_while(|s| s.sent >= self.since)
            .map(|s| {
                least = least.min(s.tx - s.rx);
                (*s, least)
            })
            .collect();
        out.reverse();
        out
    }

    /// IP bytes on the path per byte of WireGuard.
    fn ratio(&self) -> f64 {
        match (self.samples.front(), self.samples.back()) {
            (Some(a), Some(b)) if b.tx - a.tx > 20.0 * PACKET => {
                ((b.path - a.path) / (b.tx - a.tx)).clamp(1.0, 2.0)
            }
            _ => 1.02,
        }
    }

    /// The last `secs` of what counts (`None`: not that much yet).
    fn span(&self, lost: &[(Sample, f64)], secs: f64) -> Option<Span> {
        let (b, lost_b) = lost.last()?;
        let (a, lost_a) = lost
            .iter()
            .rev()
            .find(|(s, _)| b.sent - s.sent >= secs * 0.95)?;
        let tx = b.tx - a.tx;
        if tx <= 0.0 {
            return None;
        }
        Some(Span {
            secs: b.sent - a.sent,
            sent: tx * self.ratio(),
            lost: ((lost_b - lost_a) / tx).clamp(0.0, 1.0),
        })
    }

    /// The share of `span` lost beyond what the path always loses, where it
    /// is an overload at the threshold `least`.
    fn excess(&self, span: &Span, least: f64) -> Option<f64> {
        let packets = (span.sent / PACKET).max(1.0);
        let usual = 4.0 * (self.base * (1.0 - self.base) / packets).sqrt() + 2.0 * self.blur;
        let over = span.lost - self.base;
        (over > least.max(span.blur()).max(usual)).then_some(over)
    }

    /// What is lost now beyond the usual, at `part` of the thresholds.
    fn overload(&self, lost: &[(Sample, f64)], part: f64) -> Option<Span> {
        SPANS.iter().find_map(|(secs, least)| {
            let span = self.span(lost, *secs)?;
            self.excess(&span, least * part).map(|_| span)
        })
    }

    /// What the path carried while it dropped: the most that arrived per
    /// second over a short span with loss in it (`None`: no such span).
    fn carried(&self, lost: &[(Sample, f64)], within: f64) -> Option<f64> {
        let newest = lost.last()?.0.sent;
        let mut best: Option<f64> = None;
        for (i, (a, lost_a)) in lost.iter().enumerate() {
            if newest - a.sent > within {
                continue;
            }
            let Some((b, lost_b)) = lost[i..].iter().find(|(s, _)| s.at - a.at >= RATE_SPAN) else {
                break;
            };
            if lost_b > lost_a {
                let rate = (b.rx - a.rx) / (b.at - a.at);
                best = Some(best.map_or(rate, |r: f64| r.max(rate)));
            }
        }
        best.map(|r| r * self.ratio())
    }

    /// What arrived per second since `from` (a time here).
    fn arrived(&self, from: f64) -> Option<f64> {
        let b = self.samples.back()?;
        let a = self.samples.iter().find(|s| s.sent >= from)?;
        (b.at - a.at >= RATE_SPAN * 0.9).then(|| (b.rx - a.rx) / (b.at - a.at) * self.ratio())
    }

    /// The mean delay over the least one of the samples between two times.
    fn queue(&self, from: f64, to: f64) -> Option<f64> {
        let (floor, _) = self.floor?;
        let mut n = 0.0;
        let mut sum = 0.0;
        for s in self
            .samples
            .iter()
            .filter(|s| s.sent >= from && s.sent <= to)
        {
            n += 1.0;
            sum += s.came - s.sent - floor;
        }
        (n > 0.0).then(|| sum / n)
    }

    /// The least delay over the least one since `from`.
    fn stands(&self, from: f64) -> Option<f64> {
        let (floor, _) = self.floor?;
        self.samples
            .iter()
            .filter(|s| s.sent >= from)
            .map(|s| s.came - s.sent - floor)
            .reduce(f64::min)
    }

    /// The rate it sent at over the last half second.
    fn sending(&self, now: f64) -> f64 {
        // (A quiet tunnel is not asked about.)
        let Some(b) = self.samples.back().filter(|b| now - b.sent < QUIET) else {
            return 0.0;
        };
        let Some(a) = self.samples.iter().rev().find(|s| b.sent - s.sent >= 0.45) else {
            return 0.0;
        };
        (b.path - a.path) / (b.sent - a.sent).max(1e-3)
    }

    /// It sends as much as its limit lets it.
    fn at_limit(&self, now: f64) -> bool {
        self.limit(now)
            .is_some_and(|l| self.sending(now) >= l * AT_LIMIT)
    }

    /// The limit is `limit` from now on; what left before does not count.
    fn set(&mut self, limit: Option<f64>, now: f64) {
        // A queue that stands is let go first: at the limit it would take
        // a hundred times as long as it is.
        let queue = self.queue(now - 0.35, now).unwrap_or(0.0);
        self.limit = limit.map(|l| l.max(LEAST));
        self.drain = if limit.is_some() && queue > QUEUE_PROBE.max(3.0 * self.jitter) {
            now + (queue / (1.0 - DRAIN)).min(DRAIN_MAX)
        } else {
            0.0
        };
        self.since = now.max(self.drain) + SETTLE;
    }

    /// Cuts the limit to `limit` for the loss `share`.
    fn cut(&mut self, limit: f64, share: f64, now: f64) {
        let (from, cuts, share) = match self.state {
            State::Check { from, cuts, .. } => (from, cuts + 1, share),
            State::Probe { from, .. } => (Some(from), 1, share),
            State::Hold => (self.limit, 1, share),
        };
        self.state = State::Check { from, share, cuts };
        #[cfg(test)]
        println!(
            "  {now:.2} cut {cuts} to {:.2} for {share:.4}",
            limit / 125e3
        );
        self.set(Some(limit), now);
    }

    /// The limit it has holds: the next try in `every`.
    fn hold(&mut self, every: f64, now: f64) {
        self.state = State::Hold;
        self.every = every.clamp(PROBE_MIN, PROBE_MAX);
        self.next = now + self.every;
        self.seen = now;
    }

    /// The check of a cut: whether the loss went. True where it did not
    /// and the limit has to be cut again.
    fn check(&mut self, now: f64) -> bool {
        let State::Check { from, share, cuts } = self.state else {
            return false;
        };
        let lost = self.lost();
        let (Some((first, _)), Some((last, _))) = (lost.first(), lost.last()) else {
            return false;
        };
        let secs = last.sent - first.sent;
        let Some(span) = self.span(&lost, secs) else {
            return false;
        };
        let before = share.max(1e-4);
        // Much is still lost: at once.
        if span.secs >= 0.28
            && span.lost > HEAVY.max(span.blur())
            && span.lost > self.base * 1.5
            && cuts < CUTS_HEAVY
        {
            return true;
        }
        let packets = span.sent / PACKET;
        let need = (4.0 * SLACK / before).clamp(0.5, 3.5);
        if span.secs < need || (packets * before < 25.0 && span.secs < 3.5) {
            return false;
        }
        if span.lost < before * STAYS || span.lost <= span.blur() {
            // It went. What is left may be the path's own, or the limit is
            // still a little high: a check of its own.
            if self.excess(&span, SPANS[1].1).is_some() {
                self.state = State::Check {
                    from: self.limit,
                    share: span.lost,
                    cuts: 0,
                };
                return true;
            }
            self.base = self.base.min(span.lost);
            let limit = self.limit.unwrap_or_default();
            self.said.push(Said::Cut {
                carries: limit / BELOW,
                lost: before,
                limit,
            });
            self.hold(PROBE_MIN, now);
            self.next = now + PROBE_FIRST;
            self.new = from.is_none();
            return false;
        }
        let enough = if before > HEAVY {
            CUTS_HEAVY
        } else {
            CUTS_LIGHT
        };
        if cuts < enough {
            return true;
        }
        // The same at any rate.
        self.blur = (span.lost - before).abs().max(span.lost * 0.15);
        self.base = span.lost;
        self.said.push(Said::Random {
            lost: span.lost,
            limit: from,
        });
        self.state = State::Hold;
        self.set(from, now);
        self.drain = 0.0;
        self.hold(PROBE_MIN, now);
        false
    }

    /// The loss the path has anyway goes down with what is seen (up it only
    /// goes with a check).
    fn settle_base(&mut self, lost: &[(Sample, f64)], now: f64) {
        let Some(span) = self.span(lost, 3.0) else {
            return;
        };
        if self.base > 0.0 && span.lost < self.base {
            self.base += (span.lost - self.base) * 0.02;
        }
        if span.sent > 100.0 * PACKET {
            self.seen = now;
        }
    }

    /// The step of a try: what it says once it is seen. `Some(true)`: it
    /// arrived whole, `Some(false)`: it did not.
    fn step(&self, now: f64) -> Option<(bool, f64)> {
        let State::Probe {
            step, began, delay, ..
        } = self.state
        else {
            return None;
        };
        let lost = self.lost();
        let rate = self.limit.unwrap_or_default() * (1.0 + step);
        let over = |span: &Span, least: f64| self.excess(span, least).is_some();
        // What came of a step too far is seen at once.
        if let Some(span) = self.span(&lost, 0.28)
            && over(&span, 0.02)
        {
            return Some((false, self.arrived(self.since).unwrap_or(rate)));
        }
        let span = self.span(&lost, STEP_SPAN)?;
        let from = self.since + STEP_SPAN * 0.5;
        if let (Some(before), Some(queue)) = (delay, self.queue(from, now))
            && queue - before > QUEUE_PROBE.max(3.0 * self.jitter)
        {
            return Some((false, self.arrived(self.since).unwrap_or(rate)));
        }
        if over(&span, 0.004) {
            return Some((false, self.arrived(self.since).unwrap_or(rate)));
        }
        // Only where the traffic took the step.
        if span.rate() >= rate / (1.0 + step) * (1.0 + step * 0.4) {
            return Some((true, rate));
        }
        (now - began > STEP_LONGEST).then_some((false, 0.0))
    }
}

/// The limits of every tunnel of the box that learns one.
#[derive(Debug)]
pub struct Law<K> {
    pub tunnels: BTreeMap<K, Tunnel>,
}

impl<K: Ord + Clone> Default for Law<K> {
    fn default() -> Self {
        Self {
            tunnels: BTreeMap::new(),
        }
    }
}

impl<K: Ord + Clone> Law<K> {
    /// Looks at every tunnel: what it said since.
    pub fn tick(&mut self, now: f64) -> Vec<(K, Said)> {
        let keys: Vec<K> = self.tunnels.keys().cloned().collect();
        let trying = keys.iter().find(|k| self.tunnels[*k].trying()).cloned();
        if let Some(key) = &trying {
            self.try_goes_on(key, now);
        } else {
            for key in &keys {
                self.look(key, now);
            }
            if !keys.iter().any(|k| self.tunnels[k].checking()) {
                self.next_try(&keys, now);
            }
        }
        self.tunnels
            .iter_mut()
            .flat_map(|(k, t)| t.said.drain(..).map(|s| (k.clone(), s)).collect::<Vec<_>>())
            .collect()
    }

    /// What the tunnels but `key` send now.
    fn others(&self, key: &K, now: f64) -> f64 {
        self.tunnels
            .iter()
            .filter(|(k, _)| *k != key)
            .map(|(_, t)| t.sending(now))
            .sum()
    }

    /// One tunnel: does it lose, or did the loss of a cut go?
    fn look(&mut self, key: &K, now: f64) {
        let Some(t) = self.tunnels.get_mut(key) else {
            return;
        };
        if t.checking() {
            if t.check(now) {
                self.share(key, now);
            } else if self.tunnels.get(key).is_some_and(|t| !t.checking()) {
                let others = self.others(key, now);
                if let Some(t) = self.tunnels.get_mut(key) {
                    t.others = others;
                }
            }
            return;
        }
        let lost = t.lost();
        if t.overload(&lost, 1.0).is_some() {
            self.share(key, now);
            return;
        }
        t.settle_base(&lost, now);
        // A queue that stands at the limit: the path carries less.
        if t.limit.is_some()
            && now - t.since > 0.6
            && t.at_limit(now)
            && t.stands(now - 0.6).is_some_and(|q| q > QUEUE_STANDS)
        {
            let carries = t.arrived(now - 1.2).unwrap_or_default();
            if carries > 0.0 && t.limit.is_some_and(|l| carries < l) {
                t.said.push(Said::Cut {
                    carries,
                    lost: 0.0,
                    limit: carries * BELOW,
                });
                t.set(Some(carries * BELOW), now);
            }
            // What stands after it was let go is the path.
            t.floor = t
                .samples
                .back()
                .map(|s| (s.came - s.sent, s.sent))
                .filter(|_| t.limit.is_some_and(|l| carries >= l))
                .or(t.floor);
            t.hold(PROBE_MIN, now);
        }
    }

    /// The path of `key` drops: what it and those that lose with it got
    /// through is shared out, the same to each that wants it.
    fn share(&mut self, key: &K, now: f64) {
        let mut got: Vec<(K, f64, f64, f64, bool)> = Vec::new();
        for (k, t) in &self.tunnels {
            let lost = t.lost();
            let span = if k == key {
                t.overload(&lost, 1.0).or_else(|| t.span(&lost, 0.28))
            } else {
                t.overload(&lost, 0.5)
            };
            let (Some(span), Some(carried)) = (span, t.carried(&lost, 1.5)) else {
                continue;
            };
            got.push((
                k.clone(),
                carried,
                span.lost,
                t.sending(now),
                t.at_limit(now),
            ));
        }
        let total: f64 = got.iter().map(|(_, c, ..)| c).sum::<f64>() * BELOW;
        if got.len() <= 1 {
            for (k, carried, lost, ..) in got {
                if let Some(t) = self.tunnels.get_mut(&k) {
                    t.cut(carried * BELOW, lost, now);
                }
            }
            return;
        }
        // Those that want less than their share first: the rest is for the
        // others. (One that was not at a limit may want more than it sent:
        // it gets up to an equal share.)
        #[allow(clippy::cast_precision_loss)]
        let equal = total / got.len() as f64;
        got.sort_by(|a, b| a.3.total_cmp(&b.3));
        let mut left = total;
        let mut n = got.len();
        for (k, _, lost, sending, at_limit) in got {
            #[allow(clippy::cast_precision_loss)]
            let fair = left / n as f64;
            let wants = if at_limit { f64::INFINITY } else { sending };
            let gets = fair.min(wants);
            left -= gets;
            n -= 1;
            if let Some(t) = self.tunnels.get_mut(&k) {
                t.cut(gets.max(equal), lost, now);
            }
        }
    }

    /// The next try, where one is due: the tunnel with the least limit of
    /// those at theirs.
    fn next_try(&mut self, keys: &[K], now: f64) {
        let mut best: Option<(K, f64, f64)> = None;
        for key in keys {
            let others = self.others(key, now);
            let Some(t) = self.tunnels.get_mut(key) else {
                continue;
            };
            let Some(limit) = t.limit else {
                continue;
            };
            if t.trying() || now < t.since + 0.5 || !t.at_limit(now) {
                continue;
            }
            // What others sent when the limit was found, and no longer do.
            let freed = t.others - others;
            t.others = t.others.max(others);
            let step = if freed > limit * 0.1 {
                freed / limit
            } else {
                0.0
            };
            if now < t.next && step == 0.0 {
                continue;
            }
            if best.as_ref().is_none_or(|(_, l, _)| limit < *l) {
                let least = if t.new { STEP_NEW } else { STEP };
                best = Some((key.clone(), limit, step.max(least)));
            }
        }
        let Some((key, _, step)) = best else {
            return;
        };
        let others = self.others(&key, now);
        if let Some(t) = self.tunnels.get_mut(&key) {
            t.others = others;
            t.new = false;
            let delay = t.queue(now - 0.4, now);
            t.state = State::Probe {
                from: t.limit.unwrap_or_default(),
                step,
                began: now,
                delay,
            };
            t.since = now + SETTLE;
        }
    }

    /// The try of `key` goes on, or is over.
    fn try_goes_on(&mut self, key: &K, now: f64) {
        let Some(t) = self.tunnels.get_mut(key) else {
            return;
        };
        let State::Probe {
            from,
            step,
            began,
            delay,
        } = t.state
        else {
            return;
        };
        let gone = now - began > STEP_LONGEST + 1.0;
        let Some((whole, rate)) = t.step(now).or(gone.then_some((false, 0.0))) else {
            return;
        };
        #[cfg(test)]
        println!(
            "  {now:.2} step {step} of {:.2}: {whole} {:.2}; queue {:?} before {delay:?}, jitter {:.5}, lost {:?}",
            t.limit.unwrap_or_default() / 125e3,
            rate / 125e3,
            t.queue(t.since + STEP_SPAN * 0.5, now),
            t.jitter,
            t.span(&t.lost(), 0.28),
        );
        if whole {
            t.limit = Some(rate);
            t.state = State::Probe {
                from,
                step: (step * 2.0).clamp(STEP, STEP_MAX),
                began: now,
                delay,
            };
            t.since = now + SETTLE;
            t.seen = now;
            return;
        }
        let before = t.limit.unwrap_or_default();
        if rate > 0.0 {
            // It was full: what arrived is what it carries.
            let limit = (rate * BELOW).clamp(from.min(before) * 0.97, before * (1.0 + step));
            t.set(Some(limit), now);
        } else {
            // The traffic did not take the step.
            t.set(Some(before), now);
        }
        let limit = t.limit.unwrap_or_default();
        let more = limit > from * 1.03;
        if more {
            t.said.push(Said::Raised { from, limit });
        }
        if rate > 0.0 {
            t.hold(if more { PROBE_MIN } else { t.every * 2.0 }, now);
        } else {
            // (Nothing was lost on it: again soon, the traffic may grow.)
            t.hold(t.every, now);
            t.next = now + PROBE_FIRST;
        }
        // The others at their limit that lost with it have the same path.
        let since = t.since;
        let mut partner: Option<(K, f64)> = None;
        for (k, o) in &mut self.tunnels {
            if k == key {
                continue;
            }
            let lost = o.lost();
            let same = rate > 0.0
                && (o.overload(&lost, 0.5).is_some()
                    || o.queue(now - 0.3, now)
                        .zip(o.queue(began - 0.4, began))
                        .is_some_and(|(q, b)| q - b > QUEUE_PROBE.max(3.0 * o.jitter) * 0.7));
            if same
                && o.at_limit(now)
                && let Some(l) = o.limit
                && l > limit * UNEVEN
                && partner.as_ref().is_none_or(|(_, best)| l > *best)
            {
                partner = Some((k.clone(), l));
            }
            // What they lost came of the try.
            o.since = o.since.max(since);
        }
        if let Some((k, l)) = partner {
            let each = f64::midpoint(l, limit);
            for k in [key, &k] {
                if let Some(t) = self.tunnels.get_mut(k) {
                    t.set(Some(each), now);
                    t.hold(PROBE_MIN, now);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
