//! How `lanes = auto` finds the number of WireGuard lanes a tunnel sends
//! on, in running traffic and without a speed test: as many as bring
//! something on the line as it is now.
//!
//! What a line carries changes by itself, a mobile cell by half within
//! seconds. So two numbers of lanes are never compared by what each did at
//! some time, but in turns: a *block* of [`BLOCK`] with the one, then one
//! with the other, in an order by chance ([`Trial`]). Two such blocks next to
//! each other are a *pair*, and its value is how much more the larger number
//! carried, as a logarithm. The median of the pairs and how far they lie
//! apart say whether the larger number brings something, nothing, or
//! whether that is open ([`Bounds`]).
//!
//! Counted are only the bytes the other box acknowledged on the connections
//! of the lane relay. Loss, late packets and reordering are not looked at:
//! what arrives late is acknowledged late, and counts.
//!
//! * **Steps**: 2, 4, 8, 16 lanes ([`STEPS`]). One lane more at eight is
//!   12 % at best, less than a cell moves by itself; twice as many show up to
//!   100 %.
//! * **It starts** with the cores of the box with fewer of them, or with
//!   what it found the last time, and tests the smaller number first.
//! * **A change** needs two trials in a row that say the same
//!   ([`AGAIN`]). After it the next step the same way is tested at once,
//!   the way back after a while.
//! * **Between the tests** it waits 5 minutes, twice as long after each one
//!   that changes nothing, up to an hour ([`HOLD`], [`HOLD_MAX`]), each way by
//!   itself; or as long as is set ([`LaneRetest`]).
//! * **Below [`LANES_REST`] lanes** the bounds are stricter and the trials
//!   longer: what a few percent are worth there is the speed of every
//!   transfer, and the two lanes saved cost next to nothing.
//! * **The cores** count above their number only: no step up while a core
//!   is nearly full, and where one is full the smaller number is tested at
//!   once ([`Law::cores`]).
//!
//! A trial needs a transfer that fills the line for 10 s in one go. It can
//! be interrupted: pairs add up over [`KEEP`]. Between its blocks, and
//! while it waits for the next transfer, the number found last holds.
//!
//! Nothing here knows the clock, the lanes or the relay: the daemon calls
//! [`Law::tick`] once a second and puts [`Law::lanes`] into force, the tests
//! run it against lines they make up. Times are seconds, rates bytes per
//! second.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use wanderlan_core::config::{LaneAuto, LaneRetest, LaneStart};
use wanderlan_core::lanes::{LANES_LOW, LANES_MAX, LANES_REST};

/// The numbers of lanes it goes by. The least and the most that are set
/// take the place of a step where they lie between two.
const STEPS: [u8; 4] = [2, 4, 8, 16];
/// Maximum median increase of the round trip in paired blocks (µs).
const PING_MORE: f64 = 5_000.0;
/// A block (s), and how much of its start does not count (s): the
/// connections take a moment to find the rate of the new number (BBR takes
/// about 25 round trips to twice its rate).
const BLOCK: f64 = 5.0;
const SETTLE: f64 = 2.0;
/// So many seconds of a block may say nothing ([`Second::counts`]); with one
/// more its pair is dropped.
const BAD_MOST: u32 = 1;
/// Pairs of a trial that was interrupted count this long (s).
const KEEP: f64 = 30.0 * 60.0;
/// The load before the first trial, all together (s), and how long a
/// transfer has to fill the line before a pair begins (s).
const FIRST: f64 = 20.0;
const RESUME: f64 = 3.0;
/// After a result that asks for a change: so long (s) until the trial that
/// has to confirm it. The same after a change, until the next step.
const AGAIN: f64 = 20.0;
/// The time (s) to the next test after one that changed nothing: the first,
/// twice as long each time, and the longest.
const HOLD: f64 = 5.0 * 60.0;
const HOLD_MAX: f64 = 60.0 * 60.0;
/// A core that becomes full brings the test of fewer lanes forward at most
/// this often (s).
const FULL_EVERY: f64 = 5.0 * 60.0;
/// Seconds that say something: data waited for the connections this share of
/// the time, they carried this share of what the tunnel sent, at this
/// rate (2 Mbit/s).
const BACKLOG: f64 = 0.8;
const RELAYED: f64 = 0.7;
const LEAST: f64 = 250_000.0;
/// The line counts as another one where the rate over this time (s) of load
/// is this many times the usual one, or that fraction of it, twice in a
/// row (a cell does it once now and then). It is looked at from so many such
/// times on, the usual one is the mean of the last of them, and this is the
/// least time between two (s).
const LINE_SPAN: f64 = 30.0;
const LINE_TIMES: f64 = 2.0;
const LINE_FIRST: u32 = 3;
const LINE_MEAN: u32 = 20;
const LINE_EVERY: f64 = 5.0 * 60.0;
/// The pairs of a trial: from the least on it ends as soon as it is clear, at
/// the most it ends as open. Below [`LANES_REST`] lanes: the second two.
const PAIRS: (usize, usize) = (4, 12);
const PAIRS_LOW: (usize, usize) = (8, 24);
/// Pairs are never taken for closer together than this (as logarithm).
const APART: f64 = 0.01;
/// One-sided bounds of Student's t distribution by the number of values:
/// 97.5 % and 90 %.
const T975: [f64; 25] = [
    0.0, 0.0, 0.0, 4.30, 3.18, 2.78, 2.57, 2.45, 2.36, 2.31, 2.26, 2.23, 2.20, 2.18, 2.16, 2.14,
    2.13, 2.12, 2.11, 2.10, 2.09, 2.09, 2.08, 2.07, 2.07,
];
const T90: [f64; 25] = [
    0.0, 0.0, 0.0, 1.89, 1.64, 1.53, 1.48, 1.44, 1.41, 1.40, 1.38, 1.37, 1.36, 1.36, 1.35, 1.35,
    1.34, 1.34, 1.33, 1.33, 1.33, 1.33, 1.32, 1.32, 1.32,
];

/// What a law goes by: the settings of the tunnel and what both boxes can.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Limits {
    /// The least and the most lanes.
    min: u8,
    max: u8,
    start: LaneStart,
    /// The cores of the box with fewer of them.
    cores: u8,
    /// More lanes than cores only while no core is full.
    cpu: bool,
    retest: LaneRetest,
    /// The gain from which on more lanes stay (0.1: 10 %).
    gain: f64,
}

impl Limits {
    /// The settings `auto` of a tunnel whose boxes both can `can` lanes and
    /// have `cores` cores, the one with fewer of them. (`can` is what they can
    /// for good: a lane that failed, or a relay that restarts, is no reason
    /// for other limits.)
    pub fn new(auto: &LaneAuto, can: u8, cores: u8) -> Self {
        let max = auto.max.unwrap_or(can).min(can).clamp(1, LANES_MAX);
        Self {
            min: auto.min.max(LANES_LOW).min(max),
            max,
            start: auto.start,
            cores: cores.max(1),
            cpu: auto.cpu,
            retest: auto.retest,
            gain: f64::from(auto.gain) / 100.0,
        }
    }

    /// The number to start with.
    fn first(&self) -> u8 {
        let n = match self.start {
            // Reserve the last step for a measured gain even on a large box.
            LaneStart::Cores => self.cores.min(8),
            LaneStart::Lanes(n) => n,
        };
        n.clamp(self.min, self.max)
    }

    /// The next step above `n` lanes and the one below (`None`: there is none).
    fn above(&self, n: u8) -> Option<u8> {
        let step = STEPS.into_iter().find(|step| *step > n);
        (n < self.max).then(|| step.map_or(self.max, |step| step.min(self.max)))
    }

    fn below(&self, n: u8) -> Option<u8> {
        let step = STEPS.into_iter().rev().find(|step| *step < n);
        (n > self.min).then(|| step.map_or(self.min, |step| step.max(self.min)))
    }

    /// The cores let the tunnel try `n` lanes, with `room` on all of them or
    /// not.
    fn cores_let(&self, n: u8, room: bool) -> bool {
        !self.cpu || room || (n <= self.cores && n < LANES_MAX)
    }
}

/// What the last second of the tunnel showed, of what this box sends.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Second {
    /// How long it was (s).
    pub span: f64,
    /// The bytes acknowledged on the connections of the lane relay.
    pub bytes: u64,
    /// The share of the time data waited for them.
    pub backlog: f64,
    /// Their share of what the tunnel sent.
    pub relayed: f64,
    /// A receiver that takes no more held them back.
    pub receiver: bool,
    /// The local grant or remote window was the limit.
    pub memory_bound: bool,
    /// A fresh reply of this second, in microseconds.
    pub ping_us: Option<u32>,
    /// A send limit with a fixed rate held them back.
    pub shaped: bool,
    /// The fewest subflows of a connection that carried much of it: it
    /// can use no more lanes than that.
    pub spread: u8,
    /// The lanes that are there and run.
    pub there: u8,
    /// A core of one of the boxes is full with network work, for a while.
    pub full: bool,
    /// All cores of both boxes have room, for a while.
    pub room: bool,
    /// No other part of the daemon tries something on this line (the cap of
    /// the relay's connections, the send limit, another tunnel, the peer).
    pub free: bool,
}

impl Second {
    fn rate(&self) -> f64 {
        self.bytes as f64 / self.span.max(0.001)
    }

    /// It says something about the line.
    fn counts(&self) -> bool {
        (0.5..=2.0).contains(&self.span)
            && self.rate() >= LEAST
            && self.relayed >= RELAYED
            && !self.receiver
            && !self.memory_bound
            && !self.shaped
    }

    /// ... and the line was the limit.
    fn loaded(&self) -> bool {
        self.counts() && self.backlog >= BACKLOG
    }

    /// Its connections can use `n` lanes.
    fn fits(&self, n: u8) -> bool {
        self.spread.min(self.there) >= n
    }
}

/// Which number is tested against the one that holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Way {
    /// The next smaller one.
    Down,
    /// The next larger one.
    Up,
}

/// What a trial says of the larger number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    /// It carries more.
    Gain,
    /// It does not.
    Nothing,
    /// Open after the most pairs.
    Open,
}

/// From where on a trial is clear. All of it goes by the gain that is set: at
/// 10 % the larger number brings something from a median of 10 % with a
/// lower bound of 4 %, and nothing at less than 4 % with an upper bound of
/// 10 %. Below [`LANES_REST`] lanes: 5 % and 2 %, 2 % and 5 %.
///
/// The bound that takes speed away where it is wrong is the sure one
/// there: "nothing" at 97.5 %, "gain" at 90 %. Above, where a step up needs
/// a real gain, it is the other way round.
#[derive(Debug, Clone, Copy)]
struct Bounds {
    /// Median, lower bound and its certainty for [`Verdict::Gain`].
    gain: (f64, f64, &'static [f64; 25]),
    /// Median, upper bound and its certainty for [`Verdict::Nothing`].
    nothing: (f64, f64, &'static [f64; 25]),
    pairs: (usize, usize),
}

impl Bounds {
    /// For a trial of `low` lanes against more, with the gain `gain` set.
    fn of(low: u8, gain: f64) -> Self {
        let share = |part: f64| (gain * part).ln_1p();
        if low < LANES_REST {
            Self {
                gain: (share(0.5), share(0.2), &T90),
                nothing: (share(0.2), share(0.5), &T975),
                pairs: PAIRS_LOW,
            }
        } else {
            Self {
                gain: (share(1.0), share(0.4), &T975),
                nothing: (share(0.4), share(1.0), &T90),
                pairs: PAIRS,
            }
        }
    }

    /// What the values of the pairs say so far (`None`: go on), and their
    /// median.
    fn judge(&self, values: &[f64]) -> (Option<Verdict>, f64) {
        let middle = median(values);
        let n = values.len();
        if n < self.pairs.0 {
            return (None, middle);
        }
        let off: Vec<f64> = values.iter().map(|v| (v - middle).abs()).collect();
        // How far the median may be off, from how far the values lie apart.
        let error = 1.2533 * (1.4826 * median(&off)).max(APART) / (n as f64).sqrt();
        let sure = |t: &[f64; 25]| t[n.min(t.len() - 1)] * error;
        let verdict = if middle > self.gain.0 && middle - sure(self.gain.2) > self.gain.1 {
            Some(Verdict::Gain)
        } else if middle < self.nothing.0 && middle + sure(self.nothing.2) < self.nothing.1 {
            Some(Verdict::Nothing)
        } else {
            (n >= self.pairs.1).then_some(Verdict::Open)
        };
        (verdict, middle)
    }
}

/// The median (0 of nothing).
fn median(values: &[f64]) -> f64 {
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    let half = sorted.len() / 2;
    match (sorted.get(half), sorted.len() % 2) {
        (None, _) => 0.0,
        (Some(upper), 0) => (sorted[half - 1] + upper) / 2.0,
        (Some(middle), _) => *middle,
    }
}

/// A block: what a number of lanes carried.
#[derive(Debug, Clone, Default)]
struct Block {
    /// Since its start (s).
    time: f64,
    /// Seconds that said nothing.
    bad: u32,
    /// Counted.
    bytes: f64,
    secs: f64,
    /// Counted seconds in which too little waited to fill the line.
    short: u32,
    pings: Vec<f64>,
}

impl Block {
    fn add(&mut self, s: &Second, high: u8) {
        let settled = self.time >= SETTLE - 0.25;
        self.time += s.span;
        if !s.counts() || !s.fits(high) {
            self.bad += 1;
        } else if settled {
            if let Some(us) = s.ping_us {
                self.pings.push(f64::from(us));
            }
            self.bytes += s.bytes as f64;
            self.secs += s.span;
            self.short += u32::from(s.backlog < BACKLOG);
        }
    }

    fn over(&self) -> bool {
        self.time >= BLOCK - 0.5
    }

    /// The line was the limit.
    fn loaded(&self) -> bool {
        self.short <= BAD_MOST
    }

    fn rate(&self) -> f64 {
        self.bytes / self.secs.max(0.001)
    }
}

/// Two blocks next to each other, the first one where it is done.
#[derive(Debug, Clone, Default)]
struct Pair {
    first: Option<Block>,
    block: Block,
}

/// A comparison of two numbers of lanes that runs.
#[derive(Debug, Clone)]
struct Trial {
    way: Way,
    low: u8,
    high: u8,
    /// When each pair ended, and ln(rate with `high` / rate with `low`).
    /// The third value is the difference of the two median pings (high
    /// minus low, µs). A missing block cannot establish a safe change.
    pairs: Vec<(f64, f64, Option<f64>)>,
    /// The order of the next pair (or of the one that runs): the other way
    /// round after each, the first by chance.
    high_first: bool,
    /// The pair that runs; `None`: it waits for a transfer.
    pair: Option<Pair>,
}

impl Trial {
    /// The number of lanes of the block that runs.
    fn lanes(&self) -> Option<u8> {
        let pair = self.pair.as_ref()?;
        Some(if self.high_first == pair.first.is_none() {
            self.high
        } else {
            self.low
        })
    }

    /// Takes a second in, and begins a pair where the line is `ready`. True
    /// where one is done.
    fn second(&mut self, now: f64, s: &Second, ready: bool) -> bool {
        let Some(mut pair) = self.pair.take() else {
            self.pair = ready.then(Pair::default);
            return false;
        };
        pair.block.add(s, self.high);
        if pair.block.bad > BAD_MOST {
            return false;
        }
        if !pair.block.over() {
            self.pair = Some(pair);
            return false;
        }
        let Some(first) = pair.first else {
            self.pair = Some(Pair {
                first: Some(pair.block),
                block: Block::default(),
            });
            return false;
        };
        let (high, low) = if self.high_first {
            (first, pair.block)
        } else {
            (pair.block, first)
        };
        // Where one of the two carried all there was, it can carry at least
        // that: a source slower than the line with more lanes, and faster
        // than the one with fewer. Where both did, the pair says nothing.
        if !high.loaded() && !low.loaded() {
            return false;
        }
        if high.secs == 0.0 || low.secs == 0.0 {
            return false;
        }
        let ping = (!high.pings.is_empty() && !low.pings.is_empty())
            .then(|| median(&high.pings) - median(&low.pings));
        self.pairs.retain(|(at, ..)| now - at <= KEEP);
        self.pairs
            .push((now, (high.rate() / low.rate()).ln(), ping));
        self.high_first = !self.high_first;
        self.pair = Some(Pair::default());
        true
    }
}

/// When one way is tested next.
#[derive(Debug, Clone, Copy)]
struct Due {
    /// Not before.
    at: f64,
    /// How long after the next test that changes nothing.
    hold: f64,
    /// One trial asked for the change; the next one has to confirm it.
    once: bool,
}

impl Due {
    const fn from(at: f64) -> Self {
        Self {
            at,
            hold: HOLD,
            once: false,
        }
    }

    /// After a test that changed nothing, or (`clear`) a result.
    fn rest(&mut self, now: f64, retest: LaneRetest, clear: bool) {
        self.once = false;
        self.at = match retest {
            LaneRetest::Every(every) => now + every.as_secs_f64(),
            LaneRetest::Never if clear => f64::INFINITY,
            LaneRetest::Auto | LaneRetest::Never => {
                let at = now + self.hold;
                self.hold = (self.hold * 2.0).min(HOLD_MAX);
                at
            }
        };
    }
}

/// Why the number of lanes is what it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// It started with it.
    Start,
    /// It was found the last time the daemon ran.
    Kept,
    /// More lanes carry more.
    Gain,
    /// The lanes above it brought nothing.
    NoGain,
    /// ... and a core was full.
    CpuFull,
    /// The settings, or what both boxes can.
    Set,
}

impl Why {
    /// As the JSON of the status says it.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Kept => "kept",
            Self::Gain => "gain",
            Self::NoGain => "no-gain",
            Self::CpuFull => "cpu-full",
            Self::Set => "set",
        }
    }
}

/// A change of the number of lanes.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Change {
    /// When.
    pub at: f64,
    pub from: u8,
    pub to: u8,
    pub why: Why,
    /// What the larger of the two carried more (0.1: 10 %) and over how many
    /// pairs, where that was measured.
    pub measured: Option<(f64, usize)>,
}

impl Change {
    /// As the events say it: `8 instead of 4 (they carry 23 % more, by 6
    /// comparisons)`.
    pub fn text(&self) -> String {
        let (from, to) = (self.from, self.to);
        let measured = self.measured.map(|(gain, pairs)| {
            let more = format!("{:.0} % more, by {pairs} comparisons", gain * 100.0);
            if to > from {
                format!("they carry {more}")
            } else {
                format!("{from} carry {more}")
            }
        });
        if self.why == Why::Start || self.why == Why::Kept {
            let found = if self.why == Why::Kept {
                "found before the daemon started"
            } else {
                "to start with, nothing is measured yet"
            };
            return format!("{to} ({found})");
        }
        let why = match (self.why, measured) {
            (Why::CpuFull, Some(m)) => format!("a core is full, and {m}"),
            (Why::CpuFull, None) => "a core is full".to_string(),
            (Why::Set, _) => "the settings, or what both ends can".to_string(),
            (_, m) => m.unwrap_or_default(),
        };
        format!("{to} instead of {from} ({why})")
    }
}

/// The numbers found, over a restart of the daemon (`lanes-auto.json`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FoundFile {
    /// By the peer's identity (its fingerprint).
    #[serde(default)]
    peers: BTreeMap<String, Found>,
}

/// A number that was found, on which line, and when (seconds since 1970).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Found {
    lanes: u8,
    line: String,
    t: u64,
}

/// A number found counts for a start this long (s).
const FOUND_FOR: u64 = 7 * 24 * 60 * 60;

impl FoundFile {
    /// The number for `peer` on `line`, where it is young enough at `now`.
    pub fn get(&self, peer: &str, line: &str, now: u64) -> Option<u8> {
        let found = self.peers.get(peer)?;
        let young = now.saturating_sub(found.t) < FOUND_FOR;
        (young && found.line == line).then_some(found.lanes)
    }

    /// Puts `lanes` for `peer` on `line`, found at `now`; those that are too
    /// old go.
    pub fn put(&mut self, peer: &str, lanes: u8, line: String, now: u64) {
        self.peers
            .retain(|_, f| now.saturating_sub(f.t) < FOUND_FOR);
        let found = Found {
            lanes,
            line,
            t: now,
        };
        self.peers.insert(peer.to_string(), found);
    }
}

/// What the next test waits for.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Test {
    /// There is none: no other number is allowed, or never again.
    Off,
    /// It runs: `low` against `high` lanes, after so many pairs.
    Running { low: u8, high: u8, pairs: usize },
    /// So long at least (s).
    Waiting(f64),
    /// For a transfer through the lane relay that fills the line.
    NoLoad,
    /// For lanes that are not there yet, or a connection that uses them.
    Lanes,
    /// For room on the cores.
    Cores,
    /// A candidate had missing or slower replies.
    Ping,
    /// A leg was limited by available memory.
    Memory,
    /// For another part that tries something.
    Other,
}

impl Test {
    /// As the JSON of the status says it.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Running { .. } => "running",
            Self::Waiting(_) => "waiting",
            Self::NoLoad => "no-load",
            Self::Lanes => "lanes",
            Self::Cores => "cores",
            Self::Ping => "ping",
            Self::Memory => "memory",
            Self::Other => "other",
        }
    }
}

/// What the tunnel usually carries with the number that holds.
#[derive(Debug, Clone, Copy, Default)]
struct Usual {
    rate: f64,
    /// The spans of [`LINE_SPAN`] it is the mean of.
    spans: u32,
    /// The last span was far off.
    off: bool,
    /// The bytes and seconds of the span that runs.
    bytes: f64,
    secs: f64,
}

/// The law of one tunnel, for what this box sends.
#[derive(Debug, Clone)]
pub struct Law {
    limits: Limits,
    active: u8,
    last: Change,
    down: Due,
    up: Due,
    trial: Option<Trial>,
    /// Fewer lanes than now did not show that they carry as much: a step up
    /// comes next. `ahead`: it gets its lanes, before its trial, from the
    /// first second on in which the cores let it be tried. They stay then:
    /// connections that began with them end only by themselves.
    proved: bool,
    ahead: bool,
    /// The last test had a result.
    clear: bool,
    /// A change was withheld for lack of stable round trips.
    ping_blocked: bool,
    /// The load since the start (s), and the one without a break (s).
    load: f64,
    row: f64,
    /// A core was full in the last second, and since when the next one that
    /// becomes full counts again.
    full: bool,
    full_at: f64,
    usual: Usual,
    /// From when on another line is looked for again.
    line_at: f64,
    /// The last second.
    seen: Option<Second>,
    /// For the order of the first pairs.
    chance: u64,
}

impl Law {
    /// A law that starts now, with `kept`, the number the last one of this
    /// peer found on this line, unless one to start with is set. `chance`:
    /// any number.
    pub fn new(limits: Limits, kept: Option<u8>, now: f64, chance: u64) -> Self {
        let kept = kept.filter(|_| limits.start == LaneStart::Cores);
        // A saved result is a hint. Recheck above the current CPU budget
        // and before using the last step on a new run.
        let ceiling = if limits.cpu {
            limits.first()
        } else {
            limits.max.min(8)
        };
        let active = kept.map_or(limits.first(), |n| {
            n.clamp(limits.min, ceiling.max(limits.min))
        });
        Self {
            limits,
            active,
            last: Change {
                at: now,
                from: active,
                to: active,
                why: if kept.is_some() {
                    Why::Kept
                } else {
                    Why::Start
                },
                measured: None,
            },
            down: Due::from(now),
            up: Due::from(now),
            trial: None,
            proved: false,
            ahead: false,
            clear: false,
            ping_blocked: false,
            load: 0.0,
            row: 0.0,
            full: false,
            full_at: now,
            usual: Usual::default(),
            line_at: now,
            seen: None,
            chance,
        }
    }

    /// The number of lanes that holds: what new flows outside the relay are
    /// spread over, also during a trial, as they stay where they begin.
    pub const fn active(&self) -> u8 {
        self.active
    }

    /// The number of lanes the subflows of the relay take now: that of the
    /// block that runs, else the one that holds.
    pub fn lanes(&self) -> u8 {
        self.trial
            .as_ref()
            .and_then(Trial::lanes)
            .unwrap_or(self.active)
    }

    /// The lanes that should be there: [`LANES_REST`] at least, so that a
    /// step down and back needs no new ones, and those of the next step up
    /// where it may come to that (a connection keeps the subflows it
    /// began with, so only those that began with the lanes there can test
    /// them).
    pub fn wants(&self) -> u8 {
        let rest = self.active.max(LANES_REST.min(self.limits.max));
        let least = self.limits.below(self.active).is_none();
        match self.limits.above(self.active) {
            Some(next) if (self.ahead || least) && self.up.at.is_finite() => rest.max(next),
            _ => rest,
        }
    }

    /// The last change, or the start.
    pub const fn last(&self) -> &Change {
        &self.last
    }

    /// A trial is under way, also one that waits for the next transfer.
    pub const fn trying(&self) -> bool {
        self.trial.is_some()
    }

    /// Two numbers are compared right now: [`Self::lanes`] goes back and forth.
    pub fn running(&self) -> bool {
        self.trial.as_ref().is_some_and(|t| t.pair.is_some())
    }

    /// The number that holds was measured on this line, and not only taken to
    /// start with: worth keeping for the next start.
    pub fn found(&self) -> bool {
        self.clear
    }

    /// What the next test waits for, for the status.
    pub fn test(&self, now: f64) -> Test {
        if self.seen.is_some_and(|s| !s.free) {
            return Test::Other;
        }
        if self.seen.is_some_and(|s| s.memory_bound) {
            return Test::Memory;
        }
        if let Some(trial) = &self.trial {
            return match trial.pair {
                Some(_) => Test::Running {
                    low: trial.low,
                    high: trial.high,
                    pairs: trial.pairs.len(),
                },
                None => Test::NoLoad,
            };
        }
        let ways: Vec<(Way, f64, u8)> = [(Way::Down, self.down.at), (Way::Up, self.up.at)]
            .into_iter()
            .filter_map(|(way, at)| Some((way, at, self.numbers(way)?.1)))
            .collect();
        let next = ways
            .iter()
            .map(|(_, at, _)| *at)
            .fold(f64::INFINITY, f64::min);
        if self.ping_blocked && next > now {
            return Test::Ping;
        }
        if next.is_infinite() {
            return Test::Off;
        }
        if next > now {
            return Test::Waiting(next - now);
        }
        let Some(s) = self
            .seen
            .filter(|_| self.load >= FIRST && self.row >= RESUME)
        else {
            return Test::NoLoad;
        };
        let full = |high: u8| !self.limits.cores_let(high, s.room && !s.full);
        if ways
            .iter()
            .any(|(way, at, high)| *way == Way::Up && *at <= now && full(*high))
        {
            Test::Cores
        } else {
            Test::Lanes
        }
    }

    /// Other settings, or other numbers of what both boxes can. A number
    /// outside of them changes at once, and where nothing was measured yet the
    /// start counts again (the cores of the other box arrive with its first
    /// note). What was measured went by the old ones: the tests begin anew.
    pub fn set_limits(&mut self, now: f64, limits: Limits) -> Option<Change> {
        if limits == self.limits {
            return None;
        }
        self.limits = limits;
        self.trial = None;
        self.ping_blocked = false;
        self.clear = false;
        self.ahead = false;
        self.down = Due::from(now);
        self.up = Due::from(now);
        let (to, why) = if self.last.why == Why::Start {
            (limits.first(), Why::Start)
        } else {
            (self.active.clamp(limits.min, limits.max), Why::Set)
        };
        (to != self.active).then(|| {
            let change = self.change(now, to, why, None);
            // Nothing was measured: both ways are open.
            self.down = Due::from(now);
            self.up = Due::from(now);
            self.proved = false;
            change
        })
    }

    /// The line is another one (a new address of the uplink, another path):
    /// what was found holds until the tests, which begin anew, say
    /// otherwise. Where a time between two tests is set, they keep to it.
    pub fn new_line(&mut self, now: f64) {
        self.trial = None;
        self.clear = false;
        self.ping_blocked = false;
        self.load = 0.0;
        self.usual = Usual::default();
        if !matches!(self.limits.retest, LaneRetest::Every(_)) {
            self.down = Due::from(now);
            self.up = Due::from(now);
        }
    }

    /// Drop the partial comparison if the relay has no current counts.
    pub fn interrupt(&mut self) {
        self.row = 0.0;
        if let Some(trial) = &mut self.trial {
            trial.pair = None;
        }
    }

    /// Takes the last second in, and says where the number of lanes that holds
    /// is another one now. [`Self::lanes`] may be another one after each
    /// call.
    pub fn tick(&mut self, now: f64, s: &Second) -> Option<Change> {
        if s.loaded() {
            self.row += s.span;
            self.load += s.span;
        } else {
            self.row = 0.0;
        }
        self.seen = Some(*s);
        self.line(now, s);
        self.cores(now, s);
        let next = self.limits.above(self.active).filter(|_| self.proved);
        self.ahead |= next.is_some_and(|next| self.limits.cores_let(next, s.room && !s.full));
        // Another part goes first, and changes what the line does: the pair
        // that runs says nothing. Those before it stay: each compares two
        // blocks next to each other, whatever the line did then (the caps of
        // the relay's connections try something at the start of every
        // transfer, and a trial may take several).
        if !s.free || s.memory_bound || !(0.5..=2.0).contains(&s.span) {
            self.interrupt();
            return None;
        }
        let ready = self.row >= RESUME;
        if self.trial.is_none() && ready && self.load >= FIRST {
            self.trial = self.next(now, s);
        }
        let trial = self.trial.as_mut()?;
        if trial.pair.is_none() && s.there < trial.high {
            self.trial = None;
            return None;
        }
        let high = trial.high;
        if !trial.second(now, s, ready && s.fits(high)) {
            return None;
        }
        let values: Vec<f64> = trial.pairs.iter().map(|(_, value, _)| *value).collect();
        let (verdict, middle) = Bounds::of(trial.low, self.limits.gain).judge(&values);
        self.end(now, verdict?, middle)
    }

    /// The two numbers a test that way compares.
    fn numbers(&self, way: Way) -> Option<(u8, u8)> {
        match way {
            Way::Down => Some((self.limits.below(self.active)?, self.active)),
            Way::Up => Some((self.active, self.limits.above(self.active)?)),
        }
    }

    /// The trial to begin now: the one of fewer lanes first. The one of more
    /// waits while that one has to be confirmed.
    fn next(&mut self, now: f64, s: &Second) -> Option<Trial> {
        let (way, low, high) = [Way::Down, Way::Up].into_iter().find_map(|way| {
            let (low, high) = self.numbers(way)?;
            let due = match way {
                Way::Down => now >= self.down.at,
                Way::Up => {
                    now >= self.up.at
                        && !self.down.once
                        && self.limits.cores_let(high, s.room && !s.full)
                }
            };
            (due && s.fits(high)).then_some((way, low, high))
        })?;
        Some(Trial {
            way,
            low,
            high,
            pairs: Vec::new(),
            high_first: self.coin(),
            pair: None,
        })
    }

    /// The end of the trial.
    fn end(&mut self, now: f64, verdict: Verdict, middle: f64) -> Option<Change> {
        let trial = self.trial.take()?;
        let (due, change) = match trial.way {
            Way::Down => (&mut self.down, Verdict::Nothing),
            Way::Up => (&mut self.up, Verdict::Gain),
        };
        self.ping_blocked = false;
        if verdict == change {
            // Compare the candidate with the current number in the same
            // pairs. A missing reply is never a zero millisecond ping.
            let pings: Option<Vec<_>> = trial.pairs.iter().map(|p| p.2).collect();
            let sign = if trial.way == Way::Up { 1.0 } else { -1.0 };
            if pings.is_none_or(|v| sign * median(&v) > PING_MORE) {
                due.rest(now, self.limits.retest, false);
                self.ping_blocked = true;
                self.clear = false;
                return None;
            }
        }
        self.clear = verdict != Verdict::Open;
        if verdict != change {
            due.rest(now, self.limits.retest, verdict != Verdict::Open);
            self.proved |= trial.way == Way::Down;
            return None;
        }
        if !due.once {
            due.once = true;
            due.at = now + AGAIN;
            return None;
        }
        let (to, why) = match trial.way {
            Way::Down if self.full && self.active > self.limits.cores => (trial.low, Why::CpuFull),
            Way::Down => (trial.low, Why::NoGain),
            Way::Up => (trial.high, Why::Gain),
        };
        Some(self.change(now, to, why, Some((middle.exp_m1(), trial.pairs.len()))))
    }

    /// Another number holds. The next step the same way is due soon, the way
    /// back after a while.
    fn change(&mut self, now: f64, to: u8, why: Why, measured: Option<(f64, usize)>) -> Change {
        let more = to > self.active;
        self.last = Change {
            at: now,
            from: self.active,
            to,
            why,
            measured,
        };
        self.active = to;
        self.usual = Usual::default();
        let on = Due::from(now + AGAIN);
        let mut back = Due::from(now);
        back.rest(now, self.limits.retest, true);
        (self.up, self.down) = if more { (on, back) } else { (back, on) };
        self.proved = more;
        self.ahead = false;
        self.last
    }

    /// The rule of the cores, above their number only. While one is full
    /// nothing more is tried (a trial of more ends), and the moment one
    /// becomes full, whether the lanes above the cores are worth it is
    /// tested at once. Not where the first result is to stay
    /// ([`LaneRetest::Never`]).
    fn cores(&mut self, now: f64, s: &Second) {
        let full = self.limits.cpu && s.full;
        let becomes = full && !self.full;
        self.full = full;
        let cores = self.limits.cores;
        if self
            .trial
            .as_ref()
            .is_some_and(|t| t.way == Way::Up && !self.limits.cores_let(t.high, s.room && !full))
        {
            self.trial = None;
            self.up = Due::from(now + AGAIN);
        }
        if !full {
            return;
        }
        if becomes
            && self.active > cores
            && now >= self.full_at
            && self.limits.retest != LaneRetest::Never
        {
            self.full_at = now + FULL_EVERY;
            self.down.at = self.down.at.min(now);
        }
    }

    /// Whether the line became another one by itself: what the tunnel
    /// carries under load with the number that holds is twice or half of
    /// the usual. Then both tests are due.
    fn line(&mut self, now: f64, s: &Second) {
        let tested = self.trial.as_ref().is_some_and(|t| t.pair.is_some());
        if tested || self.row < RESUME || self.limits.retest != LaneRetest::Auto {
            return;
        }
        let usual = &mut self.usual;
        usual.bytes += s.bytes as f64;
        usual.secs += s.span;
        if usual.secs < LINE_SPAN {
            return;
        }
        let rate = usual.bytes / usual.secs;
        let times = rate / usual.rate.max(1.0);
        let off = usual.spans >= LINE_FIRST
            && !(1.0 / LINE_TIMES..=LINE_TIMES).contains(&times)
            && now >= self.line_at;
        if off && !usual.off {
            (usual.off, usual.bytes, usual.secs) = (true, 0.0, 0.0);
            return;
        }
        if off {
            self.usual = Usual {
                rate,
                spans: 1,
                ..Usual::default()
            };
            self.line_at = now + LINE_EVERY;
            self.down = Due::from(now);
            self.up = Due::from(now);
            return;
        }
        let spans = (usual.spans + 1).min(LINE_MEAN);
        self.usual = Usual {
            rate: usual.rate + (rate - usual.rate) / f64::from(spans),
            spans,
            ..Usual::default()
        };
    }

    /// Heads or tails (splitmix64).
    fn coin(&mut self) -> bool {
        self.chance = self.chance.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.chance;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        (z ^ (z >> 31)) & 1 == 1
    }
}

#[cfg(test)]
mod tests;
