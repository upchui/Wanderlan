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
//! * **Several tunnels** on one upload: what they got through together is
//!   shared out, the same to each that wants it, and one of them tries at a
//!   time. A step of it that the others gave way to found nothing: it is
//!   taken back. What the others leave for some seconds ([`FREE`]) is tried
//!   in one step. What a tunnel wants is only known from a time with room
//!   on the path ([`Tunnel::wants`]): a connection that loses sends less.
//!   Mostly one alone loses. Where that is a smaller one (the even stream
//!   of one at its limit leaves the bursts of a new one no room), the
//!   greatest of the others lends it some ([`Law::lend`]): where the loss
//!   goes, they share an upload; where it stays, it has that back at once,
//!   and is left alone for a while ([`APART`]). Where the greatest finds the
//!   path full and a smaller one may want more, both get the same
//!   ([`Law::crowded`]).
//!
//! * **An outage** (nothing comes back from the peer any more, no answer and
//!   no packet): where the tunnel was at its limit, or lost before it, that
//!   was too much, and the limit is less from then on. Whatever it was, the
//!   path gets [`GENTLE`] of the last good rate for the first seconds after
//!   it, then more up to all of it ([`Outage`]); that is in place before
//!   the path is back.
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
/// ... and at most what is made good where a box was held up between its
/// counter and the question (s): a sample with more says nothing.
const LATE: f64 = 0.06;
/// What is left of that shows, as what is missing never gets less: this
/// much of the greatest step back counts with every sample after it.
const FADES: f64 = 0.98;
/// A full packet on the path, and the least number of them that is loss.
const PACKET: f64 = 1500.0;
const LOST_MIN: f64 = 8.0;
/// After a change of the limit: how long what left before it may still
/// wait in fq, and on the way, at least ([`Tunnel::settles`]).
const SETTLE: f64 = 0.15;
/// The shortest span a rate is read over (s): two questions. One over more
/// would have the start of a transfer in it, before the path was full.
const RATE_SPAN: f64 = 0.18;
/// How long after its first loss a path only just began to drop (s).
const YOUNG: f64 = 0.45;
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
pub const PROBE_MAX: f64 = 20.0;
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
/// The least limit (bytes/s: 1 Mbit/s).
const LEAST: f64 = 125_000.0;
/// Packets that wait this long for their time (s): the tunnel is at its
/// limit, though at a low one the rate seen may be less.
const WAITS: f64 = 0.02;
/// What a tunnel wants is known once it sent for this long (s).
const STEADY: f64 = 2.0;
/// What the others leave of the path is free once they left it for this
/// long (s): a connection that lost sends less for a few seconds only. Where
/// they send next to nothing a moment does.
const FREE: f64 = 4.0;
const FREE_QUIET: f64 = 1.0;
/// What arrives of what is sent into a path that is just full, at least.
const ARRIVES: f64 = 0.97;
/// Two tunnels whose limits differ by more than this share theirs anew
/// when both want more.
const UNEVEN: f64 = 1.25;
/// How long two tunnels that turned out to have nothing in common on the
/// path stay so (s). A test costs the other a part of its rate for a second.
const APART: f64 = 120.0;

/// Nothing came back for this long, and so many questions had no answer: an
/// outage (s).
const DEAD: f64 = 0.5;
const DEAD_ASKS: u32 = 4;
/// What it leaves of a limit the tunnel was at (from this share of it on).
const AFTER: f64 = 0.95;
const LOADED: f64 = 0.8;
/// One within this time of another is one of the rate, also without a loss
/// before it (s).
const AGAIN: f64 = 60.0;
/// The share of the last good rate right after it, for how long, and when
/// it is all of it again (s).
const GENTLE: f64 = 0.7;
const GENTLE_FOR: f64 = 2.0;
const GENTLE_END: f64 = 4.0;
/// How long a dead path is asked whether it is back (s).
const ASKED_FOR: f64 = 60.0;

/// An outage of the path: the last good rate, since when it is, and since
/// when the path is back.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Outage {
    good: f64,
    began: f64,
    back: Option<f64>,
}

impl Outage {
    /// The most that goes onto the path now.
    fn limit(&self, now: f64) -> f64 {
        let on = self.back.map_or(0.0, |back| {
            ((now - back - GENTLE_FOR) / (GENTLE_END - GENTLE_FOR)).clamp(0.0, 1.0)
        });
        self.good * (GENTLE + (1.0 - GENTLE) * on)
    }
}

/// What one question and its answer say.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Sample {
    /// When it was asked, here.
    pub sent: f64,
    /// What WireGuard had sent into the tunnel (its bytes), and the programs
    /// (IP packets on the path), when that was read, a little earlier.
    pub tx: f64,
    pub path: f64,
    pub read: f64,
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
    /// What its counters may be off by (s of its rate).
    slack: f64,
}

impl Span {
    fn rate(&self) -> f64 {
        self.sent / self.secs.max(1e-3)
    }

    /// The least share lost that is loss at all in this span: the counters
    /// are not read at one moment, and a few packets are none.
    fn blur(&self) -> f64 {
        (self.slack / self.secs.max(1e-3)).max(LOST_MIN * PACKET / self.sent.max(1.0))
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
    /// It shares the upload with another: the limit is `limit`.
    Shared { limit: f64 },
    /// The path was dead: it starts again at `gently`, and the limit is
    /// `limit` then.
    Outage { gently: f64, limit: Option<f64> },
}

/// The limit of one tunnel, as it is learned.
#[derive(Debug, Clone)]
pub struct Tunnel {
    samples: VecDeque<Sample>,
    /// The last sample as it came, and what the counters were off by lately
    /// (s of the rate).
    raw: Option<Sample>,
    off: f64,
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
    /// How long the packets wait for their time here now (s).
    waits: f64,
    /// Until when a queue drains.
    drain: f64,
    /// When the next try is due, and the time between two.
    next: f64,
    every: f64,
    /// The limit was found where none was known, and no try met the edge
    /// yet.
    new: bool,
    /// What the path carried beside this limit, for the other tunnels
    /// (`None`: not known, the limit is from an earlier run), and since when
    /// they leave a part of that.
    along: Option<f64>,
    free: Option<f64>,
    /// What it sent while it had room and lost nothing: what it wants; and
    /// the most it sent since another gave it some.
    used: Option<f64>,
    most: f64,
    /// The first question without an answer since the last one, and how
    /// many there are; how long one takes.
    open: Option<f64>,
    asks: u32,
    trip: f64,
    /// What WireGuard here had from the peer, and when that last was more.
    came: f64,
    heard: f64,
    outage: Option<Outage>,
    /// When the last outage began.
    fell: Option<f64>,
    /// When the limit was last seen to hold.
    seen: f64,
    said: Vec<Said>,
}

impl Tunnel {
    pub fn new(learned: Option<Learned>, now: f64) -> Self {
        Self {
            samples: VecDeque::new(),
            raw: None,
            off: 0.0,
            since: now,
            limit: learned.map(|l| l.rate.max(LEAST)),
            state: State::Hold,
            base: learned.map_or(0.0, |l| l.loss.clamp(0.0, 0.5)),
            blur: 0.0,
            floor: None,
            jitter: 0.0,
            waits: 0.0,
            drain: 0.0,
            next: now + PROBE_MIN,
            every: PROBE_MIN,
            new: false,
            along: None,
            free: None,
            used: None,
            most: 0.0,
            open: None,
            asks: 0,
            trip: 0.0,
            came: 0.0,
            heard: now,
            outage: None,
            fell: None,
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
        let limit = limit.map(|l| if now < self.drain { l * DRAIN } else { l });
        match (limit, self.outage.map(|o| o.limit(now))) {
            (Some(l), Some(gentle)) => Some(l.min(gentle)),
            (l, gentle) => l.or(gentle),
        }
        .map(|l| l.max(LEAST))
    }

    /// The limit as it was found (without what is tried or drained).
    pub fn learned(&self) -> Option<f64> {
        match self.state {
            State::Probe { from, .. } => Some(from),
            State::Check { from, .. } => from.or(self.limit),
            State::Hold => self.limit,
        }
    }

    /// The limit as it stands, also while it is checked.
    #[cfg(test)]
    fn learned_now(&self) -> Option<f64> {
        self.limit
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

    /// The path is dead, or was a moment ago.
    pub fn after_outage(&self) -> bool {
        self.outage.is_some()
    }

    /// A question has no answer yet, though what came since could have
    /// brought one: asked on even without traffic, so that an outage shows
    /// and ends.
    pub fn unanswered(&self, now: f64) -> bool {
        self.open.is_some_and(|q| now - q < ASKED_FOR)
    }

    /// A question went out; `came`: what WireGuard here had from the peer.
    pub fn asked(&mut self, came: f64, now: f64) {
        if came != self.came {
            self.came = came;
            self.heard = now;
        }
        self.open.get_or_insert(now);
        self.asks = self.asks.saturating_add(1);
    }

    /// Whether the path died, is back, or had its gentle start.
    fn follow(&mut self, now: f64) {
        match self.outage {
            None => {
                let dead = DEAD.max(2.0 * self.trip + 0.2);
                if self.asks >= DEAD_ASKS
                    && self.open.is_some_and(|q| now - q > dead)
                    && now - self.heard > dead
                    && !self.samples.is_empty()
                {
                    self.died(now);
                }
            }
            Some(o) if o.back.is_none() => {
                if self.heard > o.began {
                    self.restart(now);
                    self.outage = Some(Outage {
                        back: Some(now),
                        ..o
                    });
                }
            }
            Some(o) => {
                if o.back.is_some_and(|back| now - back > GENTLE_END) {
                    self.outage = None;
                    self.next = now + if self.new { PROBE_MIN } else { self.every };
                }
            }
        }
    }

    /// The path died just now: what it carried before says what it gets
    /// when it is back.
    fn died(&mut self, now: f64) {
        let lost = self.lost();
        let of_rate =
            self.overload(&lost, 0.5).is_some() || self.fell.is_some_and(|fell| now - fell < AGAIN);
        let (sent, arrived) = self.busiest();
        let known = self.learned();
        let limit = match known {
            Some(l) if sent >= l * LOADED => Some(l * AFTER),
            None if of_rate && arrived > LEAST => Some(arrived * BELOW),
            l => l,
        };
        self.new |= known.is_none();
        self.state = State::Hold;
        self.limit = limit.map(|l| l.max(LEAST));
        self.drain = 0.0;
        self.samples.clear();
        self.since = now;
        self.fell = Some(now);
        let good = self.limit.unwrap_or(arrived);
        if good < LEAST {
            self.open = None;
            self.asks = 0;
            return;
        }
        self.outage = Some(Outage {
            good,
            began: now,
            back: None,
        });
        self.said.push(Said::Outage {
            gently: good * GENTLE,
            limit: self.limit,
        });
    }

    /// The most that was sent and that arrived per second over half a
    /// second of the last ones.
    fn busiest(&self) -> (f64, f64) {
        let Some(newest) = self.samples.back().map(|s| s.sent) else {
            return (0.0, 0.0);
        };
        let ratio = self.ratio();
        let mut most = (0.0_f64, 0.0_f64);
        for (i, a) in self.samples.iter().enumerate() {
            if newest - a.sent > 2.0 {
                continue;
            }
            if let Some(b) = self.samples.range(i..).find(|b| b.sent - a.sent >= 0.45) {
                most.0 = most.0.max((b.path - a.path) / (b.sent - a.sent));
                most.1 = most.1.max((b.rx - a.rx) / (b.at - a.at).max(0.1) * ratio);
            }
        }
        most
    }

    /// When the limit was last seen to hold.
    pub fn seen(&self) -> f64 {
        self.seen
    }

    /// How long the packets that had to wait for their time waited (s).
    pub fn waits(&mut self, secs: f64) {
        self.waits = secs;
    }

    /// How long it takes until all that leaves had its time by the limit
    /// that holds now.
    fn settles(&self) -> f64 {
        SETTLE.max(self.waits * 1.5 + 0.05)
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
        self.open = None;
        self.asks = 0;
        self.heard = now;
        self.trip = (now - s.sent).clamp(0.0, 2.0);
        if let Some(last) = self.raw {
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
        self.raw = Some(s);
        if s.sent - s.read > LATE || s.at - s.came > LATE {
            return;
        }
        // Both counters as of the question itself: what left between the
        // reading and it was sent before it, what came until the peer
        // counted after it.
        let mut s = s;
        if let Some(l) = self.samples.back() {
            if s.read > l.sent {
                let late = (s.sent - s.read).max(0.0) / (s.read - l.sent);
                s.tx += (s.tx - l.tx).max(0.0) * late;
                s.path += (s.path - l.path).max(0.0) * late;
            }
            if s.came <= l.at {
                return;
            }
            let late = (s.at - s.came).max(0.0) / (s.at - l.at);
            s.rx -= (s.rx - l.rx).max(0.0) * late;
            s.at = s.came;
            (s.tx, s.path, s.rx) = (s.tx.max(l.tx), s.path.max(l.path), s.rx.max(l.rx));
            let back = (l.tx - l.rx) - (s.tx - s.rx);
            let rate = (s.tx - l.tx) / (s.sent - l.sent);
            let off = if rate > 0.0 {
                (back / rate).clamp(0.0, LATE)
            } else {
                0.0
            };
            self.off = (self.off * FADES).max(off);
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
            slack: self.off.max(SLACK),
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
    /// second over a short span with loss in it (`None`: no such span yet).
    /// Where nothing is known yet, a path that only just began to drop is
    /// full from the first loss on: a span that began before has the start
    /// of the transfer in it.
    fn carried(&self, lost: &[(Sample, f64)], within: f64) -> Option<f64> {
        let newest = lost.last()?.0.sent;
        let gone = |i: usize| i > 0 && lost[i].1 - lost[i - 1].1 > LOST_MIN * PACKET / 2.0;
        let first = (0..lost.len()).find(|i| gone(*i));
        let young = self.limit.is_none() && first.is_some_and(|i| newest - lost[i].0.sent < YOUNG);
        let mut best: Option<f64> = None;
        for (i, (a, lost_a)) in lost.iter().enumerate() {
            if newest - a.sent > within || (young && !gone(i)) {
                continue;
            }
            let least = if young { RATE_SPAN / 2.0 } else { RATE_SPAN };
            let to = |secs: f64| lost[i..].iter().find(|(s, _)| s.at - a.at >= secs);
            let Some((b, lost_b)) = to(RATE_SPAN).or_else(|| to(least)) else {
                break;
            };
            if lost_b > lost_a {
                let rate = (b.rx - a.rx) / (b.at - a.at);
                best = Some(best.map_or(rate, |r: f64| r.max(rate)));
            }
        }
        // (Over so short a span the clocks' jitter counts.)
        let sure = if young { 0.98 } else { 1.0 };
        best.map(|r| r * self.ratio() * sure)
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
        let least = if self.waits > WAITS { 0.5 } else { AT_LIMIT };
        self.limit(now)
            .is_some_and(|l| self.sending(now) >= l * least)
    }

    /// The most it wants of what the path has: a little more than it sent
    /// while it had room. Nothing says so where it did not, or sends more by now (a
    /// connection that loses sends less than it wants).
    fn wants(&self, now: f64) -> f64 {
        match self.used {
            Some(used) if !self.at_limit(now) && self.sending(now) < used * 1.3 => used * 1.5,
            _ => f64::INFINITY,
        }
    }

    /// A queue stands on its path: that is full.
    fn path_is_full(&self, now: f64) -> bool {
        self.stands(now - 1.0)
            .is_some_and(|q| q > QUEUE_PROBE.max(3.0 * self.jitter))
    }

    /// Notes what it sends while it has room: here, and on the path.
    fn note_use(&mut self, full: bool, now: f64) {
        self.most = self.most.max(self.sending(now));
        if self.sending(now) <= 0.0 || self.at_limit(now) {
            self.used = None;
        } else if full {
            // (It may send less than it wants.)
        } else if let Some(span) = self.span(&self.lost(), STEADY)
            && self.excess(&span, 0.0).is_none()
        {
            self.used = Some(span.rate());
        }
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
        self.since = now.max(self.drain) + self.settles();
        self.free = None;
    }

    /// Cuts the limit to `limit` for the loss `share`.
    fn cut(&mut self, limit: f64, share: f64, now: f64) {
        let (from, cuts, share) = match self.state {
            State::Check { from, cuts, .. } => (from, cuts + 1, share),
            State::Probe { from, .. } => (Some(from), 1, share),
            State::Hold => (self.limit, 1, share),
        };
        self.state = State::Check { from, share, cuts };
        self.new |= self.limit.is_none();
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
        let need = (4.0 * self.off.max(SLACK) / before).clamp(0.5, 3.5);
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
        if self.new {
            self.next = now + PROBE_FIRST;
        }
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
        if span.rate() >= rate / (1.0 + step) * (1.0 + step * 0.4) || self.waits > WAITS {
            return Some((true, rate));
        }
        (now - began > STEP_LONGEST).then_some((false, 0.0))
    }
}

/// The limits of every tunnel of the box that learns one.
#[derive(Debug)]
pub struct Law<K> {
    pub tunnels: BTreeMap<K, Tunnel>,
    lent: Option<Lent<K>>,
    /// Which tunnel lent which some, when, and what that carried before.
    lends: BTreeMap<(K, K), (f64, f64)>,
    /// Until when a loss of the first is not for the second to mend.
    apart: BTreeMap<(K, K), f64>,
}

/// What a tunnel gave of its limit for the loss of another.
#[derive(Debug, Clone)]
struct Lent<K> {
    to: K,
    by: K,
    /// The limit it had.
    had: Option<f64>,
}

impl<K: Ord + Clone> Default for Law<K> {
    fn default() -> Self {
        Self {
            tunnels: BTreeMap::new(),
            lent: None,
            lends: BTreeMap::new(),
            apart: BTreeMap::new(),
        }
    }
}

impl<K: Ord + Clone> Law<K> {
    /// Looks at every tunnel: what it said since.
    pub fn tick(&mut self, now: f64) -> Vec<(K, Said)> {
        let keys: Vec<K> = self.tunnels.keys().cloned().collect();
        for t in self.tunnels.values_mut() {
            t.follow(now);
        }
        let full = self.tunnels.values().any(|t| t.path_is_full(now));
        for t in self.tunnels.values_mut() {
            t.note_use(full, now);
        }
        self.note_free(&keys, now);
        let trying = keys.iter().find(|k| self.tunnels[*k].trying()).cloned();
        if let Some(key) = &trying {
            self.try_goes_on(key, now);
        } else {
            for key in &keys {
                self.look(key, now);
            }
            // (A check of a quiet one waits for its traffic, the others do
            // not.)
            let checks = |t: &Tunnel| t.checking() && t.sending(now) > 0.0;
            if !self.tunnels.values().any(checks) {
                self.lent = None;
                if !keys.iter().any(|k| self.full_for(k, now)) {
                    self.next_try(&keys, now);
                }
            }
        }
        self.tunnels
            .iter_mut()
            .flat_map(|(k, t)| t.said.drain(..).map(|s| (k.clone(), s)).collect::<Vec<_>>())
            .collect()
    }

    /// What the tunnels but `key` send now, as far as their limits let them
    /// (one that was cut a moment ago sent more, and that is not free now).
    fn others(&self, key: &K, now: f64) -> f64 {
        self.tunnels
            .iter()
            .filter(|(k, _)| *k != key)
            .map(|(_, t)| t.sending(now).min(t.limit.unwrap_or(f64::INFINITY)))
            .sum()
    }

    /// What arrives of the tunnels but `key` since then: what a try pushes
    /// out of the buffer may well be theirs.
    fn others_get(&self, key: &K, since: f64, now: f64) -> f64 {
        self.tunnels
            .iter()
            .filter(|(k, _)| *k != key)
            .map(|(_, t)| {
                let sends = t.sending(now).min(t.limit.unwrap_or(f64::INFINITY));
                t.arrived(since).map_or(sends, |got| got.min(sends))
            })
            .sum()
    }

    /// Notes since when the others leave a part of what the path has beside
    /// each.
    fn note_free(&mut self, keys: &[K], now: f64) {
        for key in keys {
            let others = self.others(key, now);
            if let Some(t) = self.tunnels.get_mut(key) {
                // (At the limit without a queue or loss: the path carries
                // what the others send, too.)
                if t.state == State::Hold
                    && now > t.since + 0.5
                    && t.at_limit(now)
                    && t.queue(now - 0.3, now)
                        .is_some_and(|q| q < QUEUE_PROBE.max(3.0 * t.jitter))
                    && t.overload(&t.lost(), 1.0).is_none()
                {
                    t.along = Some(t.along.map_or(others, |a| a.max(others)));
                }
                let free = t
                    .limit
                    .zip(t.along)
                    .is_some_and(|(l, along)| along - others > l * 0.1);
                t.free = t.free.or(Some(now)).filter(|_| free && !t.trying());
            }
        }
    }

    /// One tunnel: does it lose, or did the loss of a cut go?
    fn look(&mut self, key: &K, now: f64) {
        let Some(t) = self.tunnels.get_mut(key) else {
            return;
        };
        if t.checking() {
            if t.check(now) {
                // (Most of it went, the rest is a check of its own.)
                let rest = matches!(t.state, State::Check { cuts: 0, .. });
                if rest && self.keep_lent(key) {
                    self.alone(key, now);
                } else {
                    self.share(key, now);
                }
            } else if self.tunnels.get(key).is_some_and(|t| !t.checking()) {
                self.keep_lent(key);
                let others = self.others(key, now);
                if let Some(t) = self.tunnels.get_mut(key) {
                    t.along = Some(t.along.map_or(others, |a| a.max(others)));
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
        let mut got: Vec<(K, f64, f64, f64)> = Vec::new();
        // The first loss of `key`: one that lost a moment ago, and looks
        // whether that went, lost for the same reason. What both have is
        // what that had found (what `key` got through may have filled the
        // buffer only).
        let first = self.tunnels.get(key).is_some_and(|t| !t.checking());
        let mut most = f64::INFINITY;
        for (k, t) in &self.tunnels {
            if first
                && k != key
                && let (State::Check { share, .. }, Some(limit)) = (t.state, t.limit)
                && t.sending(now) > 0.0
            {
                most = t.along.map_or(most, |along| most.min(limit + along));
                got.push((k.clone(), limit / BELOW, share, t.wants(now)));
                continue;
            }
            let lost = t.lost();
            let span = if k == key {
                t.overload(&lost, 1.0).or_else(|| t.span(&lost, 0.28))
            } else {
                t.overload(&lost, 0.5)
            };
            let (Some(span), Some(carried)) = (span, t.carried(&lost, 1.5)) else {
                continue;
            };
            most = t.limit.zip(t.along).map_or(most, |(l, a)| most.min(l + a));
            got.push((k.clone(), carried, span.lost, t.wants(now)));
        }
        let total = most.min(got.iter().map(|(_, c, ..)| c).sum::<f64>() * BELOW);
        if got.len() <= 1 {
            for (k, carried, lost, ..) in got {
                self.give_back(&k, now);
                if !self.lend(&k, carried, lost, now) && !self.crowded(&k, now) {
                    self.alone(&k, now);
                }
            }
            return;
        }
        self.lent = None;
        // Those that want less than their share first: the rest is for the
        // others.
        got.sort_by(|a, b| a.3.total_cmp(&b.3));
        let mut left = total;
        let mut n = got.len();
        for (k, _, lost, wants) in got {
            #[allow(clippy::cast_precision_loss)]
            let gets = wants.min(left / n as f64);
            left -= gets;
            n -= 1;
            if let Some(t) = self.tunnels.get_mut(&k) {
                t.cut(gets, lost, now);
                t.along = Some(total - gets);
            }
        }
    }

    /// `key` is at its limit and a queue stands: another takes what the
    /// limit leaves, and would take more.
    fn full_for(&mut self, key: &K, now: f64) -> bool {
        let full = self.tunnels.get(key).is_some_and(|t| {
            t.outage.is_none() && now > t.since + 1.0 && t.at_limit(now) && t.path_is_full(now)
        });
        full && self.crowded(key, now)
    }

    /// The path is full at what `key` sends, and a smaller one sends too of
    /// which nothing says how much it wants (one connection that comes to a
    /// full path gets next to nothing, and loses too little to show): both
    /// have the same from now on. What it does not take is free again
    /// after [`FREE`]. False: there is none, or it took no more the last
    /// time.
    fn crowded(&mut self, key: &K, now: f64) -> bool {
        self.apart.retain(|_, until| now < *until);
        let Some(t) = self.tunnels.get(key) else {
            return false;
        };
        let sends = t.sending(now);
        let least = self
            .tunnels
            .iter()
            .filter(|(k, o)| {
                *k != key
                    && o.outage.is_none()
                    && o.wants(now).is_infinite()
                    && !self.apart.contains_key(&((*k).clone(), key.clone()))
            })
            .map(|(k, o)| (k.clone(), o.sending(now)))
            .filter(|(_, s)| *s > 0.0 && *s * UNEVEN < sends)
            .min_by(|a, b| a.1.total_cmp(&b.1));
        let Some((other, small)) = least else {
            return false;
        };
        let rest = self.others(key, now) - small;
        // (What both send now arrives, but for the little that shows as a
        // queue.)
        let has = t
            .limit
            .zip(t.along)
            .map_or(0.0, |(l, along)| l + (along - rest).max(0.0))
            .max((sends + small) * ARRIVES);
        let pair = (other.clone(), key.clone());
        let before = self.lends.insert(pair.clone(), (now, small));
        let took = self.tunnels.get(&other).map_or(0.0, |o| o.most);
        if before.is_some_and(|(t, c)| now - t < APART && took < c * 1.5) {
            self.apart.insert(pair, now + APART);
            return false;
        }
        for k in [key, &other] {
            if let Some(t) = self.tunnels.get_mut(k) {
                t.most = 0.0;
                t.new |= t.limit.is_none();
                t.set(Some(has / 2.0), now);
                t.hold(PROBE_MIN, now);
                t.along = Some(has / 2.0 + rest);
                t.said.push(Said::Shared { limit: has / 2.0 });
            }
        }
        true
    }

    /// Cuts `key` to what it carried while it lost, whatever the others do.
    fn alone(&mut self, key: &K, now: f64) {
        let others = self.others(key, now);
        if let Some(t) = self.tunnels.get_mut(key) {
            let lost = t.lost();
            if let (Some(span), Some(carried)) = (
                t.overload(&lost, 1.0).or_else(|| t.span(&lost, 0.28)),
                t.carried(&lost, 1.5),
            ) {
                t.cut(carried * BELOW, span.lost, now);
                t.along = Some(others);
            }
        }
    }

    /// The loss of `key` went with what another lent it: they share the
    /// path, and it stays so. False: none did.
    fn keep_lent(&mut self, key: &K) -> bool {
        let Some(lent) = self.lent.take_if(|l| l.to == *key) else {
            return false;
        };
        if let Some(by) = self.tunnels.get_mut(&lent.by) {
            let limit = by.limit.unwrap_or_default();
            by.said.push(Said::Shared { limit });
        }
        true
    }

    /// `key` loses alone, at `carried`: the greatest of the others that
    /// sends more lends it as much again, or what it wants, up to the half
    /// of both. False:
    /// there is none, or it was tried and changed nothing.
    fn lend(&mut self, key: &K, carried: f64, lost: f64, now: f64) -> bool {
        if self
            .tunnels
            .get(key)
            .is_none_or(|t| matches!(t.state, State::Check { cuts: 1.., .. }))
        {
            return false;
        }
        self.apart.retain(|_, until| now < *until);
        let Some((by, sends)) = self
            .tunnels
            .iter()
            .filter(|(k, t)| {
                *k != key
                    && !t.checking()
                    && (t.limit.is_none() || t.at_limit(now))
                    && !self.apart.contains_key(&(key.clone(), (*k).clone()))
            })
            .map(|(k, t)| (k.clone(), t.sending(now)))
            .filter(|(_, sends)| *sends > carried * UNEVEN)
            .max_by(|a, b| a.1.total_cmp(&b.1))
        else {
            return false;
        };
        let pair = (key.clone(), by.clone());
        // It had some before and carries no more: that was not it.
        let before = self.lends.insert(pair.clone(), (now, carried));
        if before.is_some_and(|(t, c)| now - t < APART && carried < c * 1.1) {
            self.apart.insert(pair, now + APART);
            return false;
        }
        // (If they share an upload, it carries what that found, and not what
        // both seem to get through now: a part of it fills the buffer, and
        // with more than there is the loss would stay.)
        let seems = (carried + sends) * BELOW;
        let total = self
            .tunnels
            .get(&by)
            .and_then(|t| Some(seems.min(t.limit? + t.along?)))
            .unwrap_or(seems);
        let wants = self.tunnels.get(key).map_or(0.0, |t| t.wants(now));
        let gets = wants.min(total / 2.0);
        self.split(key, &by, (gets, total - gets), lost, now);
        true
    }

    /// `by` has the second of `limits` from now on, `key` the first, with a
    /// check whether its loss goes.
    fn split(&mut self, key: &K, by: &K, limits: (f64, f64), lost: f64, now: f64) {
        if let Some(t) = self.tunnels.get_mut(key) {
            t.cut(limits.0, lost, now);
            t.along = Some(limits.1);
        }
        if let Some(t) = self.tunnels.get_mut(by) {
            self.lent = Some(Lent {
                to: key.clone(),
                by: by.clone(),
                had: t.limit,
            });
            t.new |= t.limit.is_none();
            t.set(Some(limits.1), now);
            t.hold(PROBE_MIN, now);
            t.along = Some(limits.0);
        }
    }

    /// The loss of `key` stayed though another lent it some: that has its
    /// limit again.
    fn give_back(&mut self, key: &K, now: f64) {
        let Some(lent) = self.lent.take_if(|l| l.to == *key) else {
            return;
        };
        if let Some(t) = self.tunnels.get_mut(&lent.by) {
            t.set(lent.had, now);
            t.drain = 0.0;
            t.hold(PROBE_MIN, now);
        }
        // (What was looked at so far was not its own rate.)
        if let Some(t) = self.tunnels.get_mut(key)
            && let State::Check { cuts, .. } = &mut t.state
        {
            *cuts = 0;
        }
        self.apart.insert((lent.to, lent.by), now + APART);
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
            if t.trying() || t.outage.is_some() || now < t.since + 0.5 || !t.at_limit(now) {
                continue;
            }
            // What the others leave: it is free after a while, until then
            // they may come back for it.
            let mut step = 0.0;
            if let (Some(since), Some(along)) = (t.free, t.along) {
                let quiet = others < along * 0.1;
                if now - since < if quiet { FREE_QUIET } else { FREE } {
                    continue;
                }
                step = (along - others) / limit;
            } else if now < t.next {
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
            t.along = Some(others);
            let delay = t.queue(now - 0.4, now);
            t.state = State::Probe {
                from: t.limit.unwrap_or_default(),
                step,
                began: now,
                delay,
            };
            t.since = now + t.settles();
        }
    }

    /// The try of `key` goes on, or is over.
    fn try_goes_on(&mut self, key: &K, now: f64) {
        let since = self.tunnels.get(key).map_or(now, |t| t.since);
        let others = self.others_get(key, since, now);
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
        // Others that give way to it say that the path is full, too.
        let had = t.along.unwrap_or(others);
        let gave = had - others > (had * 0.05).max((rate - from) * 0.1);
        if whole && !gave {
            t.limit = Some(rate);
            t.state = State::Probe {
                from,
                step: (step * 2.0).clamp(STEP, STEP_MAX),
                began: now,
                delay,
            };
            t.since = now + t.settles();
            t.seen = now;
            return;
        }
        let before = t.limit.unwrap_or_default();
        if rate > 0.0 {
            // It was full: what arrived is what it carries, and what the
            // others gave way with is theirs.
            let all = (rate + others) * BELOW;
            let limit = (rate * BELOW)
                .min((all - had).max(from))
                .clamp(from.min(before) * 0.97, before * (1.0 + step));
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
            // (The edge: from here on a little at a time.)
            t.new = false;
            t.hold(if more { PROBE_MIN } else { t.every * 2.0 }, now);
        } else {
            // (Nothing was lost on it: again soon, the traffic may grow.)
            t.hold(t.every, now);
            t.next = now + PROBE_FIRST;
        }
        // The others at their limit that lost with it have the same path;
        // whether one that sends more and did not has it too, shows.
        let since = t.since;
        let lost = t.span(&t.lost(), 0.28).map_or(0.0, |s| s.lost);
        let mut partner: Option<(K, f64, bool)> = None;
        for (k, o) in &mut self.tunnels {
            if k == key {
                continue;
            }
            let lost = o.lost();
            let same = o.overload(&lost, 0.5).is_some()
                || o.queue(now - 0.3, now)
                    .zip(o.queue(began - 0.4, began))
                    .is_some_and(|(q, b)| q - b > QUEUE_PROBE.max(3.0 * o.jitter) * 0.7);
            let apart = self.apart.get(&(key.clone(), k.clone()));
            if rate > 0.0
                && (same || apart.is_none_or(|until| now >= *until))
                && o.at_limit(now)
                && let Some(l) = o.limit
                && l > limit * UNEVEN
                && partner.as_ref().is_none_or(|(_, best, _)| l > *best)
            {
                partner = Some((k.clone(), l, same));
            }
            // What they lost came of the try.
            o.since = o.since.max(since);
        }
        if let Some((k, l, same)) = partner {
            let each = f64::midpoint(l, limit);
            if !same {
                self.lends.insert((key.clone(), k.clone()), (now, limit));
                self.split(key, &k, (each, each), lost, now);
                return;
            }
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
