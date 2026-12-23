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
//! * **Between the tests** it waits half an hour after a clear result, twice
//!   as long after each one that changes nothing, up to 8 hours ([`HOLD`]);
//!   5 minutes to an hour after one that was open ([`HOLD_OPEN`]). Each way
//!   and each kind of result by itself; or as long as is set ([`LaneRetest`]).
//!   At once where the line became another one ([`Law::line`]). Where the line
//!   limits each lane its rate does not show that it carries more now: then
//!   more lanes are tested once an hour at least ([`HOLD_FULL`]).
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
//! The caps of the relay's connections and the send limit try something on
//! the line too, most of the time: on a line of 93 Mbit/s one of them did in
//! two of three seconds, and in eight minutes three pairs began, none of
//! which was finished. So they take turns. Where a test is due it asks them
//! to hold still ([`Law::needs`], for [`ASKED`] at most), and after
//! [`PAIRS_ROW`] pairs they have the line for [`TURN`]. What they do for the
//! ping they do whoever's turn it is: then the pair is dropped.
//!
//! The send limit holds during a comparison, for each of the two numbers one
//! of its own ([`Law::for_limit`]). (Without it 12 % of the pings were lost on
//! a line whose buffer is small, 1 % with it. That fewer lanes carry as much
//! shows below the limit too, and on more it rises by its own tries.)
//!
//! Nothing here knows the clock, the lanes or the relay: the daemon calls
//! [`Law::tick`] once a second and puts [`Law::lanes`] into force, the tests
//! run it against lines they make up. Times are seconds, rates bytes per
//! second.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use wanderlan_core::config::{LaneAuto, LaneRetest, LaneStart};
use wanderlan_core::lanes::{LANES_LOW, LANES_MAX, LANES_REST};

use crate::sendlimit::Lanes;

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
/// The others are asked to hold still at least this long before a pair begins
/// (s): without the send limit the window of the caps has to find the line
/// first, and what they try just then ends by itself. At most this long for
/// nothing, then they are left alone for a while: the first time, twice as
/// long each time, and the longest.
const ASKED: (f64, f64) = (5.0, 20.0);
const PAUSE: (f64, f64) = (30.0, 300.0);
/// After so many pairs in a row the others have their turn, this long (s).
/// (Meanwhile the window of the caps stays as it is, whatever the line does:
/// on a busy cell six in a row cost some transfers a tenth of its rate, three
/// none, in ten minutes each.)
const PAIRS_ROW: usize = 3;
const TURN: f64 = 10.0;
/// After a result that asks for a change: so long (s) until the trial that
/// has to confirm it. The same after a change, until the next step.
const AGAIN: f64 = 20.0;
/// The time (s) to the next test after one that changed nothing: the first,
/// twice as long after each more of its kind, and the longest. After a clear
/// result, and after one that was open.
const HOLD: (f64, f64) = (30.0 * 60.0, 8.0 * 60.0 * 60.0);
const HOLD_OPEN: (f64, f64) = (5.0 * 60.0, 60.0 * 60.0);
/// The longest time (s) to the next test of more lanes where each lane is full
/// ([`Law::lanes_full`]).
const HOLD_FULL: f64 = 60.0 * 60.0;
/// A core that becomes full brings the test of fewer lanes forward at most
/// this often (s).
const FULL_EVERY: f64 = 5.0 * 60.0;
/// Seconds that say something: data waited for the connections this share of
/// the time, they carried this share of what the tunnel sent, at this
/// rate (2 Mbit/s).
const BACKLOG: f64 = 0.8;
const RELAYED: f64 = 0.7;
const LEAST: f64 = 250_000.0;
/// ... and it is this long (s). (Two ticks where one was missed, a
/// millisecond or two more: seven such in 48 s of a real line were 2.0002 to
/// 2.0015 s long, and each ended what was compared.)
const SPAN: std::ops::RangeInclusive<f64> = 0.5..=2.5;
/// The line counts as another one where the rate over this time (s) of load
/// is this many times the usual one, or that fraction of it, twice in a
/// row (a cell does it once now and then). It is looked at from so many such
/// times on, the usual one is the median of the first of them after a test,
/// and this is the least time between two (s), twice as long after each, and
/// the longest: a cell becomes another line all the time.
const LINE_SPAN: f64 = 30.0;
const LINE_TIMES: f64 = 2.0;
const LINE_FIRST: usize = 3;
const LINE_MOST: usize = 20;
const LINE_EVERY: (f64, f64) = (5.0 * 60.0, 60.0 * 60.0);
/// ... and where the send limit was found several times at a place this many
/// times the one before, or that fraction: that varies far less than a rate.
const LIMIT_TIMES: f64 = 1.25;
/// Without a send limit a line that carries more shows in the rate only. From
/// so many spans on that much more is enough there too, where it is so many
/// times what the spans differ by themselves. (In 46 minutes of uploads over a
/// mobile cell and 84 of downloads that said nothing that twice the rate did
/// not say.) One that carries less has too many lanes at worst: that can wait.
const LINE_KNOWN: usize = 8;
const LINE_SURE: f64 = 3.0;
/// The pairs of a trial: from the least on it ends as soon as it is clear, at
/// the most it ends as open. Below [`LANES_REST`] lanes: the second two.
const PAIRS: (usize, usize) = (4, 12);
const PAIRS_LOW: (usize, usize) = (8, 24);
/// A trial of fewer lanes ends after so many where those clearly carry less
/// ([`Bounds::loses`]).
const PAIRS_LOSE: usize = 3;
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
    /// A fresh reply of this second, in microseconds, and what the caps of
    /// the relay's connections aim at (`None`: they have none).
    pub ping_us: Option<u32>,
    pub aim_us: Option<u32>,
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
    /// The line is this box's and this test's alone: no upload of another
    /// beside it, no test of another tunnel, of the peer or of the box.
    pub free: bool,
    /// The caps of the relay's connections or the send limit try something
    /// on it: they hold still soon after they were asked ([`Law::needs`]).
    pub tries: bool,
    /// The send limit is still on its way to what the line carries, and where
    /// it was found several times last (bytes per second, 0: nowhere yet).
    pub learns: bool,
    pub firm: f64,
}

impl Second {
    fn rate(&self) -> f64 {
        self.bytes as f64 / self.span.max(0.001)
    }

    /// It says something about the line.
    fn counts(&self) -> bool {
        SPAN.contains(&self.span)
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

    /// Why a second says nothing about `n` lanes, for the log (`None`: it
    /// does).
    fn why_not(&self, n: u8) -> Option<String> {
        let why = if !SPAN.contains(&self.span) {
            format!("it was {:.4} s long", self.span)
        } else if self.memory_bound {
            "memory was the limit".to_string()
        } else if self.receiver {
            "the receiver took nothing".to_string()
        } else if self.shaped {
            "the send limit that is set was full".to_string()
        } else if self.rate() < LEAST {
            "next to nothing was sent".to_string()
        } else if self.relayed < RELAYED {
            format!("the relay sent only {:.0} % of it", self.relayed * 100.0)
        } else if !self.fits(n) {
            format!(
                "{} lanes run, and a connection uses {}",
                self.there, self.spread
            )
        } else {
            return None;
        };
        Some(why)
    }
}

/// What a test needs of those that steer the tunnel's traffic too: the caps
/// of the relay's connections ([`crate::relay`]) and the send limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Needs {
    /// One is due: they begin nothing that can wait.
    Quiet,
    /// Fewer lanes are compared with the number that holds. What that needs
    /// on the way is known: the window stays as it is.
    Fewer,
    /// More lanes are: what they carry more has to fit into the window, as
    /// far as the round trip lets it grow.
    More,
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
        let error = error(values, middle);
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

    /// Whether the fewer lanes clearly carry less already, by [`PAIRS_LOSE`]
    /// pairs. (That changes nothing, and each pair more takes the difference
    /// from the transfers again: on a line with a limit per flow two lanes
    /// carry half.)
    fn loses(&self, values: &[f64]) -> bool {
        let (n, middle) = (values.len(), median(values));
        n >= PAIRS_LOSE
            && middle - T975[n.min(T975.len() - 1)] * error(values, middle) > self.gain.0
    }
}

/// How far the median `middle` of `values` may be off, from how far they lie
/// apart.
fn error(values: &[f64], middle: f64) -> f64 {
    let off: Vec<f64> = values.iter().map(|v| (v - middle).abs()).collect();
    1.2533 * (1.4826 * median(&off)).max(APART) / (values.len() as f64).sqrt()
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
    /// What the caps aimed at last (µs; 0: nothing).
    aim: f64,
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
            self.aim = s.aim_us.map_or(0.0, f64::from);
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
    /// The third value is how much longer the median ping took with `high`
    /// than with `low` (µs), or for a step up than what the caps aim at,
    /// where that is longer. A missing block cannot establish a safe change.
    pairs: Vec<(f64, f64, Option<f64>)>,
    /// The order of the next pair (or of the one that runs): the other way
    /// round after each, the first by chance.
    high_first: bool,
    /// The pair that runs; `None`: it waits for a transfer.
    pair: Option<Pair>,
    /// The pairs since it began, or went on.
    row: usize,
    /// What it did, for the log ([`Law::told`]).
    told: Vec<String>,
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
            if ready {
                self.tell("goes on".to_string());
            }
            return false;
        };
        pair.block.add(s, self.high);
        if pair.block.bad > BAD_MOST {
            let why = s.why_not(self.high).unwrap_or_default();
            self.tell(format!("drops a pair, two seconds say nothing: {why}"));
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
            self.tell("drops a pair, too little waited to fill the line".to_string());
            return false;
        }
        if high.secs == 0.0 || low.secs == 0.0 {
            return false;
        }
        // (More lanes fill a line of which fewer left a part. The caps keep
        // the queue there that they keep on any full line, and it is theirs:
        // no ping saw the one before a limit per lane.)
        let usual = match self.way {
            Way::Up => median(&low.pings).max(high.aim),
            Way::Down => median(&low.pings),
        };
        let ping =
            (!high.pings.is_empty() && !low.pings.is_empty()).then(|| median(&high.pings) - usual);
        self.pairs.retain(|(at, ..)| now - at <= KEEP);
        self.pairs
            .push((now, (high.rate() / low.rate()).ln(), ping));
        self.tell(format!(
            "pair {}: {:.1} and {:.1} Mbit/s, the round trip {}",
            self.pairs.len(),
            low.rate() * 8e-6,
            high.rate() * 8e-6,
            ping.map_or_else(
                || "not known".to_string(),
                |us| {
                    let (more, less) = (median(&high.pings), median(&low.pings));
                    let (more, less, us) = (more / 1000.0, less / 1000.0, us / 1000.0);
                    format!("{less:.1} and {more:.1} ms ({us:+.1})")
                }
            )
        ));
        self.high_first = !self.high_first;
        self.pair = Some(Pair::default());
        self.row += 1;
        true
    }

    /// Whether the round trip got too long for the change this tries by the
    /// pairs so far, or is not known, and whether that is clear: replies a
    /// second apart differ by more than what is asked. (On a line where both
    /// numbers took the same, ten pairs were 1.9 to -11.3 ms apart, -5.2 in
    /// the median, and the next test came five minutes later.)
    fn too_long(&self) -> (bool, bool) {
        let sign = if self.way == Way::Up { 1.0 } else { -1.0 };
        let pings = self.pairs.iter().map(|p| p.2.map(|us| sign * us));
        let Some(pings) = pings.collect::<Option<Vec<f64>>>() else {
            return (true, true);
        };
        let middle = median(&pings);
        let sure = T90[pings.len().min(T90.len() - 1)] * error(&pings, middle);
        (middle > PING_MORE, middle - sure > PING_MORE)
    }

    /// What it has to end with for another number.
    fn change(&self) -> Verdict {
        match self.way {
            Way::Down => Verdict::Nothing,
            Way::Up => Verdict::Gain,
        }
    }

    fn tell(&mut self, what: String) {
        self.told.push(what);
    }
}

/// When one way is tested next.
#[derive(Debug, Clone, Copy)]
struct Due {
    /// Not before.
    at: f64,
    /// The tests that changed nothing: those that were open, and those with a
    /// clear result. (With one count for both the first clear result after
    /// four open ones held for 8 hours.)
    kept: [i32; 2],
    /// One trial asked for the change; the next one has to confirm it.
    once: bool,
}

impl Due {
    const fn from(at: f64) -> Self {
        Self {
            at,
            kept: [0; 2],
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
                let (first, most) = if clear { HOLD } else { HOLD_OPEN };
                let kept = &mut self.kept[usize::from(clear)];
                let hold = (first * 2_f64.powi(*kept)).min(most);
                *kept = (*kept + 1).min(8);
                now + hold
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
#[derive(Debug, Clone, Default)]
struct Usual {
    /// The rates of the first spans of [`LINE_SPAN`] since the last test (as
    /// logarithms). (Of the last ones the usual rate would follow a line that
    /// gets faster slowly.)
    spans: Vec<f64>,
    /// The last span was far off.
    off: bool,
    /// The bytes and seconds of the span that runs.
    bytes: f64,
    secs: f64,
}

impl Usual {
    /// A span with `rate` (as a logarithm) is far off the usual one.
    fn far(&self, rate: f64) -> bool {
        if self.spans.len() < LINE_FIRST {
            return false;
        }
        let usual = median(&self.spans);
        let most = LINE_TIMES.ln();
        let more = if self.spans.len() < LINE_KNOWN {
            most
        } else {
            let off: Vec<f64> = self.spans.iter().map(|r| (r - usual).abs()).collect();
            let apart = LINE_SURE * 1.4826 * median(&off);
            apart.clamp(LIMIT_TIMES.ln(), most)
        };
        !(-most..=more).contains(&(rate - usual))
    }

    /// The span that runs is over, with `rate` (as a logarithm). True where it
    /// is far off the usual one, as the one before was.
    fn next(&mut self, rate: f64) -> bool {
        let far = self.far(rate);
        if !far && self.spans.len() < LINE_MOST {
            self.spans.push(rate);
        }
        (self.bytes, self.secs) = (0.0, 0.0);
        std::mem::replace(&mut self.off, far) && far
    }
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
    /// The number that holds carried so much more than the one below it that
    /// each lane was full, or nearly: a line that carries more from now on
    /// shows neither in the rate nor in the send limit, only on more lanes.
    lanes_full: bool,
    /// The last test had a result.
    clear: bool,
    /// A change was withheld for lack of stable round trips.
    ping_blocked: bool,
    /// How many tests kept the number since the start, on this line.
    kept: usize,
    /// The load since the start (s), the one without a break (s), and when
    /// the last second of it was.
    load: f64,
    row: f64,
    loaded: f64,
    /// Since when the others are asked to hold still (`None`: they are not),
    /// from when on they may be, and how long they are left alone where
    /// nothing comes of it ([`ASKED`], [`TURN`], [`PAUSE`]).
    asked: Option<f64>,
    turn: f64,
    pause: f64,
    /// A core was full in the last second, and since when the next one that
    /// becomes full counts again.
    full: bool,
    full_at: f64,
    usual: Usual,
    /// Where the send limit was found several times first since the last test.
    firm: f64,
    /// From when on another line is looked for again, and how long after the
    /// next one that is found.
    line_at: f64,
    line_every: f64,
    /// The last second.
    seen: Option<Second>,
    /// For the order of the first pairs.
    chance: u64,
    /// What was compared, for the log ([`Self::told`]).
    told: Vec<String>,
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
            lanes_full: false,
            clear: false,
            ping_blocked: false,
            kept: 0,
            load: 0.0,
            row: 0.0,
            loaded: f64::NEG_INFINITY,
            asked: None,
            turn: now,
            pause: PAUSE.0,
            full: false,
            full_at: now,
            usual: Usual::default(),
            firm: 0.0,
            line_at: now,
            line_every: LINE_EVERY.0,
            seen: None,
            chance,
            told: Vec::new(),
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

    /// Why the number is what it is, for the status.
    pub fn why_text(&self) -> String {
        let tests = match self.kept {
            1 => "a test".to_string(),
            n => format!("{n} tests"),
        };
        match self.last.why {
            Why::Start if self.kept > 0 => format!(
                "{} (to start with, and {tests} found no better number)",
                self.active
            ),
            _ => self.last.text(),
        }
    }

    /// A trial is under way, also one that waits for the next transfer.
    pub const fn trying(&self) -> bool {
        self.trial.is_some()
    }

    /// Two numbers are compared right now: [`Self::lanes`] goes back and forth.
    pub fn running(&self) -> bool {
        self.trial.as_ref().is_some_and(|t| t.pair.is_some())
    }

    /// What the test needs of the others now (`None`: nothing, they do as
    /// they like).
    pub fn needs(&self) -> Option<Needs> {
        match self.trial.as_ref().filter(|t| t.pair.is_some()) {
            Some(trial) if trial.way == Way::Down => Some(Needs::Fewer),
            Some(_) => Some(Needs::More),
            None => self.asked.map(|_| Needs::Quiet),
        }
    }

    /// The numbers the send limit goes by now: that of the one that is
    /// compared is kept until its trial, and the one that has to confirm it,
    /// are over.
    pub fn for_limit(&self) -> Lanes {
        let once = |way: Way, due: &Due| self.numbers(way).filter(|_| due.once);
        let pair = match &self.trial {
            Some(trial) => Some((trial.low, trial.high)),
            None => once(Way::Down, &self.down).or_else(|| once(Way::Up, &self.up)),
        };
        Lanes {
            usual: self.active,
            now: self.lanes(),
            other: pair.map(|(low, high)| if low == self.active { high } else { low }),
            still: self.needs().is_some(),
        }
    }

    /// How many pairs the trial has so far (`None`: there is none).
    pub fn pairs(&self) -> Option<usize> {
        self.trial.as_ref().map(|t| t.pairs.len())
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
                None => self.waits(now),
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
            return self.waits(now);
        };
        if self.asked.is_some() || now < self.turn {
            return self.waits(now);
        }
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

    /// ... where one is due, or goes on with the pairs it has: for its turn,
    /// for the others, or for a transfer.
    fn waits(&self, now: f64) -> Test {
        if self.load < FIRST || now - self.loaded >= RESUME {
            Test::NoLoad
        } else if now < self.turn {
            Test::Waiting(self.turn - now)
        } else {
            Test::Other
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
        self.kept = 0;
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
        self.kept = 0;
        self.load = 0.0;
        self.usual = Usual::default();
        self.firm = 0.0;
        if !matches!(self.limits.retest, LaneRetest::Every(_)) {
            self.down = Due::from(now);
            self.up = Due::from(now);
        }
    }

    /// The relay has no current counts, and why: the pair that runs is
    /// dropped, and the others are not asked to hold still any longer, as
    /// nobody knows when it counts again. They are asked anew then
    /// ([`Self::tick`]).
    pub fn interrupt(&mut self, why: &str) {
        self.drop_pair(why);
        self.leave_alone();
    }

    /// Drops the pair that runs, and why.
    fn drop_pair(&mut self, why: &str) {
        self.row = 0.0;
        if let Some(trial) = &mut self.trial
            && let Some(pair) = trial.pair.take()
        {
            let ran = pair.block.time + pair.first.map_or(0.0, |b| b.time);
            trial.tell(format!("drops a pair after {ran:.0} s: {why}"));
        }
    }

    /// What the comparison did since the last call, for the log.
    pub fn told(&mut self) -> Vec<String> {
        let (low, high, told) = match &mut self.trial {
            Some(t) => (t.low, t.high, std::mem::take(&mut t.told)),
            None => return std::mem::take(&mut self.told),
        };
        let told = told.into_iter().map(|t| format!("{low}/{high} {t}"));
        let mut all = std::mem::take(&mut self.told);
        all.extend(told);
        all
    }

    /// Takes the last second in, and says where the number of lanes that holds
    /// is another one now. [`Self::lanes`] may be another one after each
    /// call.
    pub fn tick(&mut self, now: f64, s: &Second) -> Option<Change> {
        if s.loaded() {
            self.row += s.span;
            self.load += s.span;
            self.loaded = now;
        } else {
            self.row = 0.0;
        }
        self.seen = Some(*s);
        self.line(now, s);
        self.cores(now, s);
        let next = self.limits.above(self.active).filter(|_| self.proved);
        self.ahead |= next.is_some_and(|next| self.limits.cores_let(next, s.room && !s.full));
        self.ask(now, s);
        // Another part goes first, and changes what the line does: the pair
        // that runs says nothing. Those before it stay: each compares two
        // blocks next to each other, whatever the line did then (the caps of
        // the relay's connections try something at the start of every
        // transfer, and a trial may take several).
        let stops = if !s.free {
            Some("another test, or another's upload, is on the line".to_string())
        } else if s.tries {
            Some("the caps or the send limit have to do something".to_string())
        } else if s.memory_bound || !SPAN.contains(&s.span) {
            s.why_not(0)
        } else {
            None
        };
        if let Some(why) = stops {
            self.drop_pair(&why);
            return None;
        }
        let ready = self.row >= RESUME && self.asked.is_some_and(|since| now - since >= ASKED.0);
        if self.trial.is_none() && ready {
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
        self.pause = PAUSE.0;
        let values: Vec<f64> = trial.pairs.iter().map(|(_, value, _)| *value).collect();
        let bounds = Bounds::of(trial.low, self.limits.gain);
        let (verdict, middle) = bounds.judge(&values);
        let lost = trial.way == Way::Down && bounds.loses(&values);
        let verdict = verdict.or(lost.then_some(Verdict::Gain));
        // (Only the round trip is in doubt: more pairs tell.)
        let verdict = verdict.filter(|v| {
            let (long, clear) = trial.too_long();
            *v != trial.change() || !long || clear || values.len() >= bounds.pairs.1
        });
        if verdict.is_some() || trial.row >= PAIRS_ROW {
            trial.pair = None;
            self.give_way(now, TURN);
        }
        self.end(now, verdict?, middle)
    }

    /// The others are not asked to hold still any longer.
    fn leave_alone(&mut self) {
        self.asked = None;
        if let Some(trial) = &mut self.trial {
            trial.row = 0;
        }
    }

    /// The others do as they like for `secs` from now on.
    fn give_way(&mut self, now: f64, secs: f64) {
        self.leave_alone();
        self.turn = now + secs;
    }

    /// Asks the others to hold still where a test is due and the line is full
    /// ([`ASKED`]), and gives them the line where they have to do something
    /// while a pair runs.
    fn ask(&mut self, now: f64, s: &Second) {
        if self.running() {
            self.asked = Some(now);
            if s.tries {
                self.drop_pair("the caps or the send limit have to do something");
                self.give_way(now, TURN);
            }
            return;
        }
        // (What the limit is on its way through is what both numbers carry.)
        let due = s.free
            && !s.learns
            && now >= self.turn
            && self.load >= FIRST
            && now - self.loaded < RESUME
            && match &self.trial {
                Some(trial) => s.there >= trial.high,
                None => self.due(now, s).is_some(),
            };
        if !due {
            self.leave_alone();
            return;
        }
        let since = *self.asked.get_or_insert(now);
        if now - since >= ASKED.1 {
            self.give_way(now, self.pause);
            self.told.push(format!(
                "found no quiet line for {:.0} s, again in {:.0} s",
                ASKED.1, self.pause
            ));
            self.pause = (self.pause * 2.0).min(PAUSE.1);
        }
    }

    /// The two numbers a test that way compares.
    fn numbers(&self, way: Way) -> Option<(u8, u8)> {
        match way {
            Way::Down => Some((self.limits.below(self.active)?, self.active)),
            Way::Up => Some((self.active, self.limits.above(self.active)?)),
        }
    }

    /// The test that is due: the one of fewer lanes first. The one of more
    /// waits while that one has to be confirmed.
    fn due(&self, now: f64, s: &Second) -> Option<(Way, u8, u8)> {
        [Way::Down, Way::Up].into_iter().find_map(|way| {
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
        })
    }

    /// The trial to begin now.
    fn next(&mut self, now: f64, s: &Second) -> Option<Trial> {
        let (way, low, high) = self.due(now, s)?;
        Some(Trial {
            way,
            low,
            high,
            pairs: Vec::new(),
            high_first: self.coin(),
            pair: None,
            row: 0,
            told: Vec::new(),
        })
    }

    /// The end of the trial.
    fn end(&mut self, now: f64, verdict: Verdict, middle: f64) -> Option<Change> {
        let mut trial = self.trial.take()?;
        (self.usual, self.firm) = (Usual::default(), 0.0);
        let (low, high) = (trial.low, trial.high);
        let told = trial.told.drain(..).map(|t| format!("{low}/{high} {t}"));
        self.told.extend(told);
        self.told.push(format!(
            "{low}/{high} ends after {} pairs: {verdict:?}, {high} carry {:+.1} %",
            trial.pairs.len(),
            middle.exp_m1() * 100.0
        ));
        let change = trial.change();
        let full = verdict == Verdict::Gain
            && middle >= (f64::from(high) / f64::from(low) / LIMIT_TIMES).ln();
        let due = match trial.way {
            Way::Down => &mut self.down,
            Way::Up => &mut self.up,
        };
        self.ping_blocked = false;
        // Compare the candidate with the current number in the same pairs. A
        // missing reply is never a zero millisecond ping.
        if verdict == change && trial.too_long().0 {
            due.rest(now, self.limits.retest, false);
            self.kept += 1;
            self.told.push(format!(
                "{low}/{high} changes nothing: the round trip got longer, or is not known"
            ));
            self.ping_blocked = true;
            self.clear = false;
            return None;
        }
        self.clear = verdict != Verdict::Open;
        if verdict != change {
            due.rest(now, self.limits.retest, verdict != Verdict::Open);
            self.kept += 1;
            if trial.way == Way::Down {
                self.proved = true;
                self.lanes_full = full;
            }
            if self.lanes_full && self.limits.retest == LaneRetest::Auto {
                self.up.at = self.up.at.min(now + HOLD_FULL);
            }
            return None;
        }
        if !due.once {
            due.once = true;
            due.at = now + AGAIN;
            return None;
        }
        self.lanes_full = full;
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
        self.firm = 0.0;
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
    /// carries under load with the number that holds is clearly more than the
    /// usual or half of it, or the send limit was found at another place. Then
    /// both tests are due.
    fn line(&mut self, now: f64, s: &Second) {
        let tested = self.trial.as_ref().is_some_and(|t| t.pair.is_some());
        let auto = self.limits.retest == LaneRetest::Auto;
        // (Beside another's upload the rate is what that leaves.)
        if tested || self.row < RESUME || !auto || !s.free {
            return;
        }
        if self.firm == 0.0 {
            self.firm = s.firm;
        }
        let times = s.firm / self.firm.max(1.0);
        if s.firm > 0.0
            && !(1.0 / LIMIT_TIMES..=LIMIT_TIMES).contains(&times)
            && now >= self.line_at
        {
            self.became_another(now);
            return;
        }
        let usual = &mut self.usual;
        usual.bytes += s.bytes as f64;
        usual.secs += s.span;
        if usual.secs < LINE_SPAN {
            return;
        }
        let rate = (usual.bytes / usual.secs).max(1.0).ln();
        if usual.next(rate) && now >= self.line_at {
            self.became_another(now);
            self.usual.next(rate);
        }
    }

    /// Both tests are due on the line there is now.
    fn became_another(&mut self, now: f64) {
        if now - self.line_at > LINE_EVERY.1 {
            self.line_every = LINE_EVERY.0;
        }
        self.line_at = now + self.line_every;
        self.line_every = (self.line_every * 2.0).min(LINE_EVERY.1);
        self.usual = Usual::default();
        self.firm = 0.0;
        self.down = Due::from(now);
        self.up = Due::from(now);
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
