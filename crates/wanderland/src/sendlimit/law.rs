//! How `shape = "auto"` learns the send limit of an encrypted tunnel, in
//! running traffic and without a speed test: the rate just below the one
//! above which the path drops.
//!
//! Every packet into the tunnel carries the number of its round, the 134 ms
//! it left in, and the peer counts what arrives of each
//! ([`wanderlan_core::sys::limit`]). While a tunnel is busy the daemon asks
//! the peer for those counts every 100 ms ([`Sample`]). What is missing of
//! a round once everything had the time to arrive ([`Tunnel::late`]) is
//! lost, however the path delays and reorders; what comes after that still
//! counts as arrived, and a cut made for it is taken back
//! ([`Tunnel::mistaken`]). (The question itself says nothing about what is
//! missing: it passes packets that wait on another lane or in a mobile
//! cell. The time it took says how long the queue on the way is.) From
//! that:
//!
//! * **Nothing known**: no limit. Loss over the one the path always has
//!   ([`SPANS`]) is an overload until shown otherwise: the limit becomes
//!   [`BELOW`] of what arrived while the path dropped.
//! * **A first limit may be a guess**: the bursts a transfer begins with
//!   overflow a small buffer long before the path is full. So it is no less
//!   than half of the most that arrived ([`PEAK_LEAST`]). Until a try has
//!   ended it is unsure ([`Tunnel::unsure`]): what is still lost there makes no
//!   second cut where far less goes out than before ([`Tunnel::far_less`]), and
//!   the first try comes at once ([`PROBE_NEW`]) with a large step, the double
//!   where the tunnel is alone.
//! * **The check** ([`State::Check`]): the loss must go with that. Where it
//!   does, the limit is found. Where it stays the same at a lower rate it
//!   does not come from the rate (a mobile cell): the limit goes back to
//!   what it was, and that loss counts as the path's own from then on.
//!   Where most of it stays, the path carries still less: once more.
//! * **Far below** what the path is known to carry a loss is none of the rate:
//!   where the tunnel sent less than half of that for some seconds (the ACKs
//!   of an upload the other way), nothing is cut for it. Where no limit is known
//!   the same holds for a tunnel that gets [`ACKS`] times what it sends. Only
//!   where the loss goes on for [`LASTS`] the path may carry so much less by now
//!   ([`Tunnel::not_of_rate`]), or at once where a queue stands beside it or it is
//!   lost as a full path loses: all that is too much, no more and no less
//!   ([`Tunnel::goes_by_rate`]). The ACKs of an upload that lose little say nothing
//!   of the rate however long it lasts ([`Tunnel::acks_find_room`]). What they
//!   lost is the path's own as soon as far more gets through
//!   ([`Tunnel::note_acks`]).
//! * **The way back.** A cut for so little traffic, or for a loss with no queue
//!   beside it, says little: the loss may have ended by itself (a line that
//!   stood, a lane that was not back yet). So the tries go up to the limit
//!   before it at once, in steps up to [`STEP_BACK`]. Where one does not arrive
//!   the line is still slow (of the first one that proves no edge): the tries go
//!   on in small steps, and as soon as a large one arrives whole it is there at
//!   once ([`Back`]).
//! * **Loss that comes and goes** ends by itself, and a cut made for it seems
//!   to have helped. So nothing is cut for a loss that ended while the
//!   tunnel sent as much as before ([`Tunnel::goes_on`]), and where it comes
//!   back at a limit that was found for it, after [`TIMES`] of them, the
//!   limit goes back to what it was before the first. Loss of that size is
//!   the path's own then ([`Tunnel::own`]).
//! * **Holding**: at the limit and without loss for a while, the tunnel
//!   tries a little more ([`State::Probe`]): 2 %, then twice that with
//!   every step that arrives whole, three times where no other tunnel loses
//!   with it, and on a calm path a quarter after two small ones. The step that
//!   does not says what the path carries now, exactly, as it was full. At the
//!   edge the tries get rare (from [`PROBE_MIN`] to [`PROBE_MAX`] apart).
//! * **A rate found several times** at about the same place is firm
//!   ([`Tunnel::found`]). Where the delay did not show it, only a loss, the
//!   buffer takes a large step for a while and loses much after: a try goes over
//!   the rate in small steps there, and only well above it in large ones. It is
//!   kept for the next start, which goes by it and not by a lower one that was
//!   found once.
//! * **Far below** what the path has shown to carry ([`Tunnel::shown`]), or
//!   at a limit that is only known from an earlier run, nothing is taken for
//!   granted: the tries come soon after each other and grow fast
//!   ([`PROBE_LOW`]), until one shows by a loss that the path carries no
//!   more.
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
//! queue that stands at the limit says the path carries less than it. Both
//! only beyond what the delay does without a reason ([`Tunnel::sways`]), and
//! what it says is no proof: the tries after it come as soon as before.
//!
//! Nothing here knows the time, the maps or the peer: [`super`] calls it,
//! the tests run it against a path they make up. Rates are bytes per
//! second of IP packets on the path, times are seconds.

use std::collections::{BTreeMap, VecDeque};

use wanderlan_core::sys::limit;

/// The limit, as a share of what the path carried while it dropped.
pub const BELOW: f64 = 0.99;
/// A round (s), and how many there are until a number comes again.
pub const ROUND: f64 = limit::ROUND_NS as f64 / 1e9;
const NUMBERS: u64 = limit::ROUNDS as u64;
/// The counts of a number are read for its next round up to this many
/// rounds before that: until then packets of the last one may arrive.
const AHEAD: u64 = 5;
/// The loss over what the path always loses that is an overload, by how
/// long it is looked at (s, share): much at once, little over longer.
const SPANS: [(f64, f64); 3] = [(0.25, 0.02), (1.0, 0.006), (3.0, 0.002)];
/// The least number of packets that is loss, and the least a first limit
/// is made of.
const LOST_MIN: f64 = 8.0;
const LOST_FIRST: f64 = 25.0;
/// How long after a round its packets may take longer than a question does,
/// before those missing are lost (s): at the start, at least and at most;
/// in between a little more than was seen lately ([`Tunnel::late`]).
const LATE_FIRST: f64 = 0.25;
const LATE_MIN: f64 = 0.3;
const LATE_MAX: f64 = 1.6;
/// What was seen of that counts this much less each second, and on the way back up
/// after a cut ([`Tunnel::lag`]).
const LATE_FADES: f64 = 0.99;
const LATE_FADES_BACK: f64 = 0.4;
/// After a change of the limit: how long what left before it may still
/// wait in fq, and on the way, at least ([`Tunnel::settles`]).
const SETTLE: f64 = 0.15;
/// A gap between two answers longer than this: the path was dead, nothing
/// is made of it (s).
const GAP: f64 = 2.0;
/// A tunnel without an answer for this long is quiet (s).
const QUIET: f64 = 1.0;
/// The samples kept (s).
const KEEP: f64 = 4.0;
/// A tunnel is at its limit from this share of it on.
const AT_LIMIT: f64 = 0.9;
/// ... and uses it, so that another can have some of it.
const USES: f64 = 0.7;
/// The share of the loss before that says it did not go.
const STAYS: f64 = 0.6;
/// Cuts after which loss that stays is the path's own: light, heavy loss
/// (a path that fell to a fraction takes a few cuts).
const CUTS_LIGHT: u32 = 2;
const CUTS_HEAVY: u32 = 3;
const HEAVY: f64 = 0.05;
/// ... once less goes out than this share of what came out before the first; as
/// many cuts as that take, but for a path that loses more and more.
const LESS: f64 = 1.02;
const CUTS_MOST: u32 = 8;
/// ... the second cut on a new path goes this far below it, and leaves at least
/// this share of the limit.
const TELLS: f64 = 0.97;
const CUT_DEEP: f64 = 0.6;
/// What is lost scatters by no more than this many times what chance does
/// ([`even`]).
const EVEN: f64 = 5.0;
/// Of what the fullest round sent, the least that says something about the path
/// ([`Tunnel::carried`]): with less the connections paused.
const SENT_LEAST: f64 = 0.7;
/// Loss in so many rounds one after the other goes on ([`Tunnel::goes_on`]).
const GOES_ON: usize = 3;
/// Below this share of what the path is known to carry a loss does not come of
/// the rate, unless it goes on for this long (s): a mobile cell loses for a
/// second or two whatever is sent. (The ACKs of an upload lost 53 % for a
/// moment. The limit went from 101.6 to 2.2 Mbit/s and dropped ACKs itself from
/// then on, and the upload got 44 instead of 60 Mbit/s.)
const LITTLE: f64 = 0.5;
const LASTS: f64 = 5.0;
/// What says before that time that the loss does come of the rate
/// ([`Tunnel::goes_by_rate`]), of so many packets at least: where more is sent, more
/// than this share of what was added is lost, which is so many times what chance
/// makes of it; ...
const FULL_LOST: f64 = 10.0;
const FULL_ADDED: f64 = 0.5;
const FULL_SURE: f64 = 4.0;
/// ... or in so many rounds with so many packets lost the share scatters by less than
/// this much of what chance does; ...
const FULL_ROUNDS: usize = 13;
const FULL_LOST_EVENLY: f64 = 40.0;
const FULL_EVENLY: f64 = 0.1;
/// ... or it scatters by more than this many times of that, with a queue of so much
/// (s) at least.
const FULL_HEAPS: f64 = 3.0;
const FULL_QUEUE: f64 = 0.015;
/// Rounds with a loss belong together with no more than this from one to the next
/// ([`Tunnel::sent_where_lost`]).
const RUN_GAP: u64 = 3;
/// A cut that says little is taken back in large steps where it left less than
/// this share. The first step goes to twice the limit at most (where the path
/// does carry so much less by now, that one fills its buffer), the next ones to
/// four times of it.
const FAR_CUT: f64 = 0.85;
const FIRST_BACK: f64 = 1.0;
const STEP_BACK: f64 = 3.0;
/// A tunnel that gets more than so many times what it sends sends little but the
/// ACKs of that (one of some 100 bytes for two full packets, or for more).
const ACKS: f64 = 10.0;
/// Packets of less than this carry no data (bytes on the path): an ACK takes 106
/// to 172, and some 40 more with SACK blocks.
const BARE: f64 = 300.0;
/// ACKs that lose less than this say nothing of the rate where no queue stands.
/// (On a line as fast as before those of an upload lost up to 6.6 % for a moment.
/// And of what is too much for a path at most this much stays unseen.)
const ACKS_LOSE: f64 = 0.1;
/// What they lose is the path's own once this many times as much as they were
/// gets through ([`Tunnel::note_acks`]). It counts as it falls, and grows by
/// this share with each look: a moment with more says little.
const ACKS_TIMES: f64 = 2.0;
const ACKS_GROW: f64 = 0.02;
/// So many cuts that seemed to help, with the loss back within this time
/// (s), say that the loss is the path's own. Where the path then showed at
/// once that it is not ([`REFUTED`], s), twice as many the next time, at
/// most.
const TIMES: u32 = 3;
const TIMES_MAX: u32 = 12;
const BACK: f64 = 30.0;
const REFUTED: f64 = 10.0;
/// Of loss that is the path's own this many times as much is an overload. It
/// counts half as much after this time without any (s).
const OWN_TIMES: f64 = 1.5;
const OWN_FADES: f64 = 60.0;
/// The most that counts as that over each of [`SPANS`]. What goes on at more
/// is looked at with a lower limit every time: only that says whether it comes
/// of the rate.
const OWN_MOST: [f64; SPANS.len()] = [0.3, 0.06, 0.03];
/// The first step of a try and the most (shares of the limit): beside other
/// tunnels, which lose with it, and alone.
const STEP: f64 = 0.02;
const STEP_MAX: f64 = 0.32;
const STEP_ALONE_MAX: f64 = 0.64;
/// Others that send less than this share of the limit are none.
const ALONE: f64 = 0.05;
/// From this step on what it does shows in half the time.
const STEP_LARGE: f64 = 0.24;
/// A rate found so many times within this of each other is firm
/// ([`Tunnel::found`]): over it a try goes on by this much, each held for this
/// long (s), until it is this much above. (A deep buffer takes a large step
/// for a second, and then far more is lost than by a small one it is full of.)
const FIRM: u32 = 2;
/// ... and as long as the limit before a weak cut is the aim ([`Back`]), so many
/// times: the cut and one small step that came too early find the same rate, and
/// from there it took 12 s from 10 to 12 Mbit/s on a line that carried 100 again.
const FIRM_BACK: u32 = 4;
const FIRM_NEAR: f64 = 0.06;
const FIRM_OVER: f64 = 1.1;
const STEP_FIRM: f64 = 0.04;
const FIRM_SPAN: f64 = 1.0;
/// ... and the first one after a limit was found where none was known: the
/// bursts a transfer starts with overflow a small buffer before the path is
/// full, so it may be far too low.
const STEP_NEW: f64 = 0.08;
/// A transfer that begins sends twice as much with every round trip: the
/// path carries at least this share of the most that arrived, whatever its
/// buffer took of it. A first limit is no less, and one below the second
/// share loses nothing by its rate.
const PEAK_LEAST: f64 = 0.5;
const EARLY: f64 = 2.5;
const FAR_LESS: f64 = 0.05;
const PEAK_SURE: f64 = 0.7;
/// A limit below this share of what the path has shown to carry is far too
/// low until it is proven: the greatest step from there, and the time
/// between two tries (s).
const LOW: f64 = 0.9;
const STEP_LOW_MAX: f64 = 1.0;
const PROBE_LOW: f64 = 2.0;
/// The time what the path carries is shown over (s).
const SHOWN_SPAN: f64 = 1.0;
/// How long a step is looked at (s), and how long it may take to get the
/// traffic for it.
const STEP_SPAN: f64 = 0.5;
const STEP_LONGEST: f64 = 2.0;
/// ... and what comes out of the path meanwhile, where that is less than this
/// share of what goes in.
const OUT_SPAN: f64 = 0.8;
const OUT_LEAST: f64 = 0.9;
/// The share of what came out in a second that the path carries for sure.
const OUT_SURE: f64 = 0.9;
/// What came out while the path dropped is looked for this far back (rounds).
const FULL_WITHIN: u64 = 20;
/// The time between two tries (s).
pub const PROBE_MIN: f64 = 5.0;
/// ... and after a limit was found (it may be a little low), or where it
/// is only known from an earlier run.
const PROBE_FIRST: f64 = 1.5;
/// ... and after the first limit, which is only a guess.
const PROBE_NEW: f64 = 0.3;
/// ... and at the edge: so much longer after each try that found it again, up
/// to this (a line may get faster any time, and is not used until then).
const PROBE_GROWS: f64 = 1.25;
pub const PROBE_MAX: f64 = 15.0;
/// The queue of a try that grows (s), at least.
const QUEUE_PROBE: f64 = 0.003;
/// The queue that stands at a limit (s) and says it is too high: well above
/// the one `relay-queue` aims at (30 ms), and for how long (s).
const QUEUE_STANDS: f64 = 0.08;
const STANDS_FOR: f64 = 1.2;
/// ... the same where only the counts say it: for how long (s), as the delay of
/// the packets may move by itself, and what it leaves of the limit at least.
const STOOD_FOR: f64 = 2.0;
const STANDS_LESS: f64 = 0.94;
/// Where the delay moved by no more than this before a try (s), a queue that
/// grows with it is one, and the edge of the path.
const CALM: f64 = 0.01;
/// ... and where it loses no more than this by itself, a small step says
/// whether it carries more.
const CALM_LOSS: f64 = 0.005;
/// What a delay fell by without a reason counts this much less each second.
const SWAY_FADES: f64 = 0.98;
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
/// Where the lanes that were compared carried this many times what the usual
/// ones do, so much of a queue (s) is let go when it is back on those.
const MORE_LANES: f64 = 1.1;
const LEFT_OVER: f64 = 0.1;
/// A first limit is on its way to what the path carries at most this long (s)
/// at that limit ([`Tunnel::learns`]).
const LEARNS_FOR: f64 = 60.0;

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

/// What left in the rounds of one number.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Left {
    pub packets: f64,
    /// IP packets on the path.
    pub bytes: f64,
}

/// What one question and its answer say.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Sample {
    /// When it was asked, here.
    pub sent: f64,
    /// What the programs had sent into the tunnel (IP packets on the path,
    /// bytes), when that was read, a little earlier.
    pub path: f64,
    pub read: f64,
    /// ... and the bytes of all rounds then.
    pub gone: f64,
    /// When the question arrived there, and when the peer counted, by the
    /// clock of the peer.
    pub came: f64,
    pub at: f64,
    /// What left in the rounds of each number, and the round that ran when
    /// that was read (after the answer came).
    pub left: [Left; limit::ROUNDS],
    pub round: u64,
    /// The packets the peer had got of the rounds of each number.
    pub got: [f64; limit::ROUNDS],
}

/// What left in one round, and what arrived of it.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Round {
    n: u64,
    packets: f64,
    bytes: f64,
    got: f64,
    /// How long its packets may have waited here for their time (s).
    waits: f64,
}

impl Round {
    fn began(&self) -> f64 {
        self.n as f64 * ROUND
    }

    /// When the last of it left.
    fn gone(&self) -> f64 {
        self.began() + ROUND + self.waits
    }

    fn lost(&self) -> f64 {
        (self.packets - self.got).max(0.0)
    }

    /// The bytes that arrived.
    fn arrived(&self) -> f64 {
        self.bytes * self.got / self.packets.max(1.0)
    }
}

/// What a span of rounds says.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
struct Span {
    /// Its length (s) and what was sent in it (packets, and their bytes).
    secs: f64,
    packets: f64,
    bytes: f64,
    /// The share of the packets that was lost.
    lost: f64,
}

impl Span {
    fn of(rounds: &[Round]) -> Option<Self> {
        let (first, last) = (rounds.first()?, rounds.last()?);
        let sum = |f: fn(&Round) -> f64| rounds.iter().map(f).sum::<f64>();
        let packets = sum(|r| r.packets);
        (packets > 0.0).then(|| Self {
            secs: last.began() - first.began() + ROUND,
            packets,
            bytes: sum(|r| r.bytes),
            lost: sum(Round::lost) / packets,
        })
    }

    fn rate(&self) -> f64 {
        self.bytes / self.secs.max(1e-3)
    }

    /// The least share lost that is loss at all in this span: a few packets
    /// are none.
    fn blur(&self) -> f64 {
        LOST_MIN / self.packets.max(1.0)
    }
}

/// The bytes per second that arrived of `rounds`.
fn arrives(rounds: &[Round]) -> f64 {
    let secs = rounds
        .first()
        .zip(rounds.last())
        .map_or(0.0, |(a, b)| b.began() - a.began() + ROUND);
    rounds.iter().map(Round::arrived).sum::<f64>() / secs.max(1e-3)
}

/// Whether what was lost of `rounds` is spread over them as packets lost by
/// chance are: of each about the same share. (The variance over the mean is 1
/// there, and 100 where a buffer runs over now and then.)
fn even(rounds: &[Round]) -> bool {
    let packets: f64 = rounds.iter().map(|r| r.packets).sum();
    let share = rounds.iter().map(Round::lost).sum::<f64>() / packets.max(1.0);
    let off: f64 = rounds
        .iter()
        .map(|r| (r.lost() - share * r.packets).powi(2) / (share * r.packets).max(0.1))
        .sum();
    #[allow(clippy::cast_precision_loss)]
    let n = rounds.len().saturating_sub(1).max(1) as f64;
    off / n < EVEN
}

/// The way back up after a cut that says little.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Back {
    /// The limit before it.
    to: f64,
    /// A step came too early: it did not arrive.
    early: bool,
}

impl Back {
    /// Whether it goes up there at once behind a step of `step` that arrived
    /// whole (0: that is the first one). Where one came too early, the small ones
    /// have to show first that the path carries more by now, and not its buffer.
    fn at_once(self, step: f64) -> bool {
        !self.early || step >= STEP_LARGE
    }
}

/// Why a limit was cut: the limit before, and the rounds that lost, with
/// the share of it.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Cause {
    from: Option<f64>,
    rounds: (u64, u64),
    share: f64,
}

/// Cuts that seemed to help, one after the other, though nothing proves that
/// the loss came of the rate.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Series {
    /// The limit before the first, how many there were, and when the last
    /// was.
    top: Option<f64>,
    cuts: u32,
    last: f64,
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

/// What a step of a try showed: it arrived whole, the path lost a part of
/// it, a queue grew, or the traffic did not take it.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Step {
    Whole,
    Lost,
    Queues,
    NotTaken,
}

/// What a tunnel keeps for the next start.
#[derive(Debug, Clone, Copy, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Learned {
    /// The limit (bytes/s of IP packets on the path).
    pub rate: f64,
    /// The last limit that was found several times at the same place (0: none).
    #[serde(default)]
    pub firm: f64,
    /// The share the path loses whatever the rate.
    #[serde(default)]
    pub loss: f64,
    /// When that was last seen to hold (s since 1970).
    pub t: f64,
}

/// The numbers of WireGuard lanes a limit goes by where `lanes = auto` finds
/// how many there are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Lanes {
    /// The number that holds, and the one the tunnel sends on now.
    pub usual: u8,
    pub now: u8,
    /// The number that is compared with it, as long as that may go on.
    pub other: Option<u8>,
    /// They are compared right now, or in a moment: no try with the number
    /// that holds.
    pub still: bool,
}

impl Lanes {
    /// It sends on the other number.
    const fn on_other(&self) -> bool {
        self.now != self.usual
    }

    /// What is known of the number `n` is still needed.
    fn keeps(&self, n: u8) -> bool {
        n == self.usual || self.other == Some(n)
    }
}

/// What a tunnel knows of the path on the number of lanes it does not send
/// on now, and what limit the number that holds had when it sent on that last.
#[derive(Debug, Clone)]
struct Parked {
    tunnel: Tunnel,
    beside: Option<f64>,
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
    /// What was taken for lost came late: the limit is what it was.
    Late { by: f64, limit: Option<f64> },
    /// The path was dead: it starts again at `gently`, and the limit is
    /// `limit` then.
    Outage { gently: f64, limit: Option<f64> },
}

/// The limit of one tunnel, as it is learned.
#[derive(Debug, Clone)]
pub struct Tunnel {
    samples: VecDeque<Sample>,
    /// The last rounds, and the counts of each number before its next round
    /// (which one that is, what had left and arrived).
    rounds: VecDeque<Round>,
    before: [Option<(u64, Left, f64)>; limit::ROUNDS],
    /// How much later than a question the packets came lately (s).
    late: f64,
    /// ... and lately ([`LATE_FADES_BACK`]).
    late_now: f64,
    /// Rounds that began before this do not count.
    since: f64,
    /// Why the limit was cut last.
    cause: Option<Cause>,
    /// What the tunnel sent while the path dropped, before the first cut of a
    /// check (bytes/s).
    dropped_at: f64,
    /// The share of it that was lost.
    dropped_share: f64,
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
    /// How far the delay falls by itself (s): so far it rose by itself, too.
    sways: f64,
    /// How long the packets wait for their time here now (s).
    waits: f64,
    /// How much longer than a question its packets were on the way, by the last
    /// samples (when, s), the least of that no limit changes, and whether a
    /// queue that stood was let go already.
    behind: VecDeque<(f64, f64)>,
    always: f64,
    let_go: bool,
    /// Since when that says something about the limit there is.
    stands_since: f64,
    /// Until when a queue drains.
    drain: f64,
    /// When the next try is due, and the time between two.
    next: f64,
    every: f64,
    /// The limit was found where none was known, and no try met the edge
    /// yet; and the path was not even full all the time it dropped, so that
    /// the limit says little (the bursts a transfer begins with).
    new: bool,
    guess: bool,
    /// The last limit a loss was found above, and how many times in a row it was
    /// about that; the last that was firm (bytes/s, 0: none).
    edge: f64,
    edges: u32,
    firm: f64,
    /// The last was found by a loss, or by the counts: the delay showed no
    /// queue before. (What asks may pass the buffer that takes the rest.)
    blind: bool,
    /// The last try raised it by much: there may be more.
    rose: bool,
    /// The traffic did not take the last try.
    idle_try: bool,
    /// The limit is only known from an earlier run.
    told: bool,
    /// What the path has shown to carry (bytes/s), as far as no loss showed
    /// since that it carries less; and the most that arrived of two rounds.
    shown: f64,
    peak: f64,
    /// The most the path lost by itself over each of [`SPANS`], beyond
    /// `base`, and when it last lost about that much.
    own: [f64; SPANS.len()],
    own_seen: f64,
    /// The loss came back at a limit found for it, how often that may be, and
    /// when it was said last that the loss is the path's own.
    series: Option<Series>,
    times: u32,
    /// The last loss that ended by itself: its last round, and when it was.
    burst: Option<(u64, f64)>,
    own_said: f64,
    /// When the limit was cut last.
    cut_at: f64,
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
    /// ... and by the last questions (when, bytes).
    gets: VecDeque<(f64, f64)>,
    outage: Option<Outage>,
    /// When the last outage began.
    fell: Option<f64>,
    /// The round in which a loss far below the known rate first showed
    /// ([`Tunnel::not_of_rate`]).
    little: Option<u64>,
    /// ... but that loss is the one of a full path: what came through is all it
    /// carries.
    full: bool,
    /// When packets last came long after a question that had left behind them, and
    /// how long (s).
    passed: Option<(f64, f64)>,
    /// What the ACKs of the last upload lost while they found room, and how much
    /// they were (bytes/s): not known yet to be the path's own.
    acks: Option<(f64, f64)>,
    /// The cut that is checked says little: it goes by a loss that far below,
    /// or by one with no queue beside it. The limit before it.
    weak: Option<f64>,
    /// The way back up after such a cut.
    back: Option<Back>,
    /// When the limit was last seen to hold.
    seen: f64,
    said: Vec<Said>,
    /// Since when it is at the limit there is, the first time.
    held: Option<f64>,
    /// The number of lanes this goes by, and what is known of the other one of
    /// two that are compared.
    lanes: Lanes,
    parked: Option<Box<Parked>>,
}

impl Tunnel {
    pub fn new(learned: Option<Learned>, now: f64) -> Self {
        Self {
            samples: VecDeque::new(),
            rounds: VecDeque::new(),
            before: [None; limit::ROUNDS],
            late: LATE_FIRST,
            late_now: LATE_FIRST,
            since: now,
            cause: None,
            dropped_at: 0.0,
            dropped_share: 0.0,
            // (A rate far below the one found several times was found once: that
            // one says more. Where the path does carry less, it shows at once.)
            limit: learned.map(|l| l.rate.max(l.firm).max(LEAST)),
            state: State::Hold,
            base: learned.map_or(0.0, |l| l.loss.clamp(0.0, 0.5)),
            blur: 0.0,
            floor: None,
            jitter: 0.0,
            sways: 0.0,
            waits: 0.0,
            behind: VecDeque::new(),
            always: 0.0,
            let_go: false,
            stands_since: now,
            drain: 0.0,
            next: now
                + if learned.is_some() {
                    PROBE_FIRST
                } else {
                    PROBE_MIN
                },
            every: PROBE_MIN,
            new: false,
            guess: false,
            edge: learned.map_or(0.0, |l| l.firm),
            edges: learned.map_or(0, |l| if l.firm > 0.0 { FIRM } else { 0 }),
            firm: learned.map_or(0.0, |l| l.firm),
            blind: true,
            rose: false,
            idle_try: false,
            told: learned.is_some(),
            shown: 0.0,
            peak: 0.0,
            own: [0.0; SPANS.len()],
            own_seen: now,
            series: None,
            times: TIMES,
            burst: None,
            own_said: f64::NEG_INFINITY,
            cut_at: now,
            along: None,
            free: None,
            used: None,
            most: 0.0,
            open: None,
            asks: 0,
            trip: 0.0,
            came: 0.0,
            heard: now,
            gets: VecDeque::new(),
            outage: None,
            fell: None,
            little: None,
            full: false,
            passed: None,
            acks: None,
            weak: None,
            back: None,
            seen: now,
            said: Vec::new(),
            held: None,
            lanes: Lanes::default(),
            parked: None,
        }
    }

    /// The tunnel sends on `lanes` from now on. Two numbers that are compared
    /// have a limit each: one with a limit per lane carries less on fewer of
    /// them and more on more, and neither is to lose for what the other can.
    /// The number that is new begins with the limit of the one that holds. On
    /// fewer lanes a loss cuts it as ever, on more the tries begin at once,
    /// with larger steps. What was found is kept until the comparison is over,
    /// and goes with the limit of the number that holds. True where it is
    /// another number now: what was asked before says nothing.
    pub fn set_lanes(&mut self, lanes: Lanes, now: f64) -> bool {
        let mut before = std::mem::replace(&mut self.lanes, lanes);
        if before.now == 0 {
            // (A limit that is new is that of the number that holds, also where
            // it comes in the middle of a block with the other one.)
            (before.usual, before.now) = (lanes.usual, lanes.usual);
        }
        let parked = self.parked.take();
        if before.now == lanes.now {
            self.parked = parked.filter(|p| lanes.keeps(p.tunnel.lanes.now));
            return false;
        }
        let known = parked.filter(|p| {
            if lanes.on_other() {
                // (Where the number that holds has a limit by now and had none,
                // or the other way round, this is too old.)
                let same = p.beside.is_some() == self.learned().is_some();
                p.tunnel.lanes.now == lanes.now && same
            } else {
                // (Also where nothing finds the number any more.)
                p.tunnel.lanes.now == lanes.now || before.on_other()
            }
        });
        let begins = known.is_none() && lanes.on_other();
        if known.is_none() && !begins {
            // (Another number by the settings.)
            return false;
        }
        let mut old = self.clone();
        old.lanes = before;
        if let Some(known) = known {
            let Parked { tunnel, beside } = *known;
            self.goes_on_as(tunnel);
            self.lanes = lanes;
            if lanes.on_other()
                && let (Some(then), Some(limit)) = (beside, old.learned())
            {
                self.limit = self.limit.map(|l| (l * limit / then).max(LEAST));
            }
        }
        self.restart(now);
        if begins && lanes.now > lanes.usual {
            // (Nothing says yet where its edge is, and it may be far above.)
            (self.edge, self.edges, self.firm) = (0.0, 0, 0.0);
            self.rose = true;
            self.next = now;
        }
        let less = |more: f64| self.limit.is_some_and(|l| l * MORE_LANES < more);
        if !lanes.on_other() && old.limit.is_some_and(less) {
            // (On a line with a limit per lane what more of them carried still
            // stands in front of those that go on: that says nothing of them.)
            self.drains(LEFT_OVER, now);
        }
        old.restart(now);
        if lanes.keeps(before.now) {
            let beside = self.learned();
            let tunnel = old;
            self.parked = Some(Box::new(Parked { tunnel, beside }));
        }
        true
    }

    /// Goes on with what `known` learned: what does not come of the number of
    /// lanes stays.
    fn goes_on_as(&mut self, known: Self) {
        let old = std::mem::replace(self, known);
        self.open = old.open;
        self.asks = old.asks;
        self.trip = old.trip;
        self.came = old.came;
        self.heard = old.heard;
        self.gets = old.gets;
        self.outage = old.outage;
        self.fell = old.fell;
        self.waits = old.waits;
        self.said = old.said;
        self.late = old.late;
        self.late_now = old.late_now;
        self.along = old.along;
        self.free = old.free;
        self.used = old.used;
        self.most = old.most;
    }

    /// What was found for the number of lanes that holds.
    pub fn usual(&self) -> &Self {
        match &self.parked {
            Some(p) if self.lanes.on_other() => &p.tunnel,
            _ => self,
        }
    }

    /// It sends on another number of lanes than the one that holds.
    pub const fn on_other(&self) -> bool {
        self.lanes.on_other()
    }

    /// It may begin a try: not while two numbers of lanes are compared, but
    /// with more lanes than usual, or where fewer have less than usual (a cut
    /// that was too deep ends by a try only).
    fn may_try(&self) -> bool {
        let below = |l: f64| {
            let usual = self.usual().limit;
            usual.is_none_or(|usual| l < usual * TELLS)
        };
        !self.lanes.still
            || self.lanes.now > self.lanes.usual
            || self.on_other() && self.limit.is_some_and(below)
    }

    /// The limit is still on its way to what the path carries: what the tunnel
    /// carries now says little about that.
    pub fn learns(&self, now: f64) -> bool {
        let young = self.held.is_some_and(|since| now - since < LEARNS_FOR);
        self.outage.is_some()
            || self.at_limit(now) && (self.rose || (self.new || self.told) && young)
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

    /// What the path is known to carry by now, for the window of the relay's
    /// legs: in a try the steps of it that arrived whole count, and on the way
    /// back up to a limit that was there before the one that runs, too. (With
    /// the limit before the try the legs had one chunk of 64 KB a round trip,
    /// 8.6 Mbit/s, while the limit went from 1.5 to 106.)
    pub fn reached(&self) -> Option<f64> {
        match self.state {
            State::Probe { step, .. } => {
                let back = self.back.is_some_and(|back| back.at_once(step));
                let with = if back { 1.0 + step } else { 1.0 };
                self.limit.map(|l| l * with)
            }
            _ => self.learned(),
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

    /// The last limit that was found several times (0: none).
    pub fn firm(&self) -> f64 {
        self.firm
    }

    /// The path carries no more than `limit`: a loss or a queue showed, or not
    /// even a queue (`blind`).
    fn found(&mut self, limit: f64, blind: bool) {
        self.blind = blind;
        if (limit / self.edge.max(1.0) - 1.0).abs() < FIRM_NEAR {
            self.edges = self.edges.saturating_add(1);
            self.edge += (limit - self.edge) * 0.3;
        } else {
            (self.edge, self.edges) = (limit, 1);
        }
        if self.edges >= FIRM {
            self.firm = self.edge;
        }
    }

    /// The limit is about where it was found several times in a row, and the
    /// delay did not show it: elsewhere a queue ends a small step at once.
    fn at_firm(&self) -> bool {
        let near = self.edge * (1.0 - FIRM_NEAR)..self.edge * FIRM_OVER;
        let times = if self.back.is_some() { FIRM_BACK } else { FIRM };
        self.blind && self.edges >= times && self.limit.is_some_and(|l| near.contains(&l))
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
        if came < self.came {
            // (A device made anew.)
            self.gets.clear();
        }
        self.gets.push_back((now, came));
        while self.gets.front().is_some_and(|f| now - f.0 > KEEP) {
            self.gets.pop_front();
        }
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
                    self.next = now + PROBE_FIRST;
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
            None if of_rate && arrived > LEAST && !self.only_acks(sent) => Some(arrived * BELOW),
            l => l,
        };
        self.new |= known.is_none();
        self.state = State::Hold;
        self.limit = limit.map(|l| l.max(LEAST));
        self.drain = 0.0;
        self.forget();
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
        let rounds: Vec<Round> = self.rounds.iter().copied().collect();
        let newest = rounds.last().map_or(0, |r| r.n);
        let mut most = (0.0_f64, 0.0_f64);
        for w in rounds
            .windows(rounds.len().clamp(1, 4))
            .filter(|w| newest - w[0].n < 19)
        {
            most.0 = most.0.max(Span::of(w).map_or(0.0, |s| s.rate()));
            most.1 = most.1.max(arrives(w));
        }
        most
    }

    /// The most that was sent per second over half a second of the rounds that lost,
    /// of those that follow each other up to number `last`: what was sent before
    /// them and arrived whole, or lost while data was sent and not the ACKs of now,
    /// is no rate that this loss could come of. (The ACKs of an upload that began
    /// right after a download lost 1 to 4 % for a moment. That counted as a loss at
    /// the rate of the download, or at that of a try which had lost two seconds
    /// before, and the limit went from 115 to 3.4 Mbit/s.)
    fn sent_where_lost(&self, last: u64) -> f64 {
        let bare = |r: &Round| r.bytes < r.packets * BARE;
        let mut run: Vec<Round> = Vec::new();
        for r in self.known().into_iter().rev() {
            if r.n > last || last - r.n >= 19 || !self.lossy(&r) {
                continue;
            }
            let after = run.last();
            if after.is_some_and(|next| next.n - r.n > RUN_GAP || bare(next) != bare(&r)) {
                break;
            }
            run.push(r);
        }
        run.windows(run.len().clamp(1, 4))
            .map(|w| w.iter().map(|r| r.bytes).sum::<f64>() / w.len() as f64 / ROUND)
            .fold(0.0, f64::max)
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
        self.forget();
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

    /// What was counted so far says nothing about what is counted next.
    fn forget(&mut self) {
        self.little = None;
        self.full = false;
        self.passed = None;
        self.samples.clear();
        self.behind.clear();
        self.rounds.clear();
        self.before = [None; limit::ROUNDS];
        self.cause = None;
    }

    /// Takes the answer to a question.
    pub fn sample(&mut self, s: Sample, now: f64) {
        self.open = None;
        self.asks = 0;
        self.heard = now;
        self.trip = (now - s.sent).clamp(0.0, 2.0);
        if let Some(last) = self.samples.back().copied() {
            if s.sent <= last.sent {
                return;
            }
            if s.path < last.path
                || s.at <= last.at
                || s.got.iter().zip(last.got).any(|(a, b)| *a < b)
            {
                // (A device made anew, a box started again.)
                self.floor = None;
                self.restart(now);
            } else if s.sent - last.sent > GAP {
                let (state, limit) = (self.state, self.limit);
                self.restart(now.min(s.sent));
                match state {
                    // A check goes on with what comes now.
                    State::Check { .. } => self.state = state,
                    // (The steps of a try before the last one arrived whole: they
                    // hold, as where it ends for want of traffic.)
                    State::Probe { from, .. } => {
                        self.limit = limit;
                        if let Some(limit) = limit.filter(|l| *l > from * 1.03) {
                            self.said.push(Said::Raised { from, limit });
                        }
                    }
                    State::Hold => {}
                }
            }
        }
        self.count(&s);
        let delay = s.came - s.sent;
        // (What it differs from the two before: a queue that grows or drains
        // evenly is none.)
        let mut before = self.samples.iter().rev().map(|l| l.came - l.sent);
        if let (Some(last), Some(one)) = (before.next(), before.next()) {
            let off = (delay - 2.0 * last + one).abs() / 2.0;
            self.jitter += (off.min(0.05) - self.jitter) * 0.1;
        }
        self.floor = Some(match self.floor {
            Some((floor, t)) => {
                let crept = floor + (s.sent - t).max(0.0) * FLOOR_CREEP;
                (crept.min(delay), s.sent)
            }
            None => (delay, s.sent),
        });
        self.samples.push_back(s);
        if let Some(behind) = self.on_the_way(&s) {
            self.behind.push_back((s.sent, behind));
        }
        while self.behind.front().is_some_and(|f| s.sent - f.0 > KEEP) {
            self.behind.pop_front();
        }
        while self.samples.front().is_some_and(|f| s.sent - f.sent > KEEP) {
            self.samples.pop_front();
        }
    }

    /// Takes the counts of a sample: what left and arrived of the rounds.
    fn count(&mut self, s: &Sample) {
        let asked = self.samples.back().map(|l| l.sent);
        if let Some(asked) = asked {
            let secs = (s.sent - asked).max(0.0);
            self.late *= LATE_FADES.powf(secs);
            self.late_now *= LATE_FADES_BACK.powf(secs);
        }
        let oldest = (s.round + AHEAD + 1).saturating_sub(NUMBERS);
        while self.rounds.front().is_some_and(|r| r.n < oldest) {
            self.rounds.pop_front();
        }
        let waits = self.waits * 1.5;
        for n in oldest..=s.round {
            let at = usize::try_from(n % NUMBERS).unwrap_or(0);
            let Some((_, left, got)) = self.before[at].filter(|(of, ..)| *of == n) else {
                continue;
            };
            let packets = s.left[at].packets - left.packets;
            if packets <= 0.0 {
                continue;
            }
            let mut round = Round {
                n,
                packets,
                bytes: s.left[at].bytes - left.bytes,
                got: (s.got[at] - got).min(packets),
                waits,
            };
            let place = self.rounds.iter().position(|r| r.n >= n);
            match place.filter(|i| self.rounds[*i].n == n) {
                Some(i) => {
                    let old = self.rounds[i];
                    // (While it runs, and what waits of it leaves.)
                    round.waits = if n + 2 > s.round {
                        old.waits.max(waits)
                    } else {
                        old.waits
                    };
                    // Some of it was not there when the question before this
                    // one was: so much later it came.
                    if round.got - old.got > (packets * 0.001).max(1.5)
                        && let Some(asked) = asked
                    {
                        let by = (asked - old.gone()).min(LATE_MAX);
                        self.late = self.late.max(by);
                        self.late_now = self.late_now.max(by);
                        // (The longest of the last second.)
                        let longer = |(at, was): (f64, f64)| by >= was || asked - at > 1.0;
                        if self.passed.is_none_or(longer) {
                            self.passed = Some((asked, by));
                        }
                    }
                    self.rounds[i] = round;
                }
                None => self
                    .rounds
                    .insert(place.unwrap_or(self.rounds.len()), round),
            }
        }
        // The next rounds: what the last ones with their numbers had.
        for n in s.round + 1..=s.round + AHEAD {
            let at = usize::try_from(n % NUMBERS).unwrap_or(0);
            self.before[at] = Some((n, s.left[at], s.got[at]));
        }
    }

    /// How long what had left when the question of `s` did, and was not there
    /// when it was, takes to come out (s): a queue that the question passed,
    /// and what the path delays by itself. (What is missing of older rounds is
    /// lost, and so is the usual share of these.)
    fn on_the_way(&self, s: &Sample) -> Option<f64> {
        let out = self.comes_out(1.0)?;
        let lag = self.lag();
        let missing: f64 = self
            .rounds
            .iter()
            .filter(|r| r.gone() + lag > s.sent)
            .map(|r| (r.lost() - self.base * r.packets).max(0.0) * r.bytes / r.packets)
            .sum();
        let later = s.left.iter().map(|l| l.bytes).sum::<f64>() - s.gone;
        let least = self.limit.unwrap_or_default().max(LEAST) / 4.0;
        Some(((missing - later.max(0.0)) / out.max(least) - self.waits).clamp(0.0, LATE_MAX))
    }

    /// The least of that over the last `secs`: a delay that moves by itself is
    /// next to nothing at times, a queue that stands is not.
    fn stood(&self, secs: f64, now: f64) -> Option<f64> {
        let known = self.behind.front().is_some_and(|f| now - f.0 >= secs);
        let last = self.behind.iter().filter(|b| now - b.0 <= secs);
        let least = last.map(|b| b.1).fold(f64::INFINITY, f64::min);
        (known && least.is_finite()).then(|| (least - self.always).max(0.0))
    }

    /// How long after a question the packets that left before it may still
    /// come (s). (On the way back up after a cut what came late at the lower rate
    /// counts for a moment only: a step that fills the buffer shows that itself. With
    /// the 1.6 s that a queue at 3 Mbit/s left behind each step took two seconds, and
    /// a line that was back at 100 Mbit/s was used after ten.)
    fn lag(&self) -> f64 {
        let late = match self.back {
            Some(_) => self.late_now,
            None => self.late,
        };
        (late * 1.3 + 0.1).clamp(LATE_MIN, LATE_MAX)
    }

    /// The rounds that count and had their time to arrive, as the last
    /// question tells: what is missing of them is lost.
    fn lost(&self) -> Vec<Round> {
        let Some(asked) = self.samples.back().map(|s| s.sent) else {
            return Vec::new();
        };
        let lag = self.lag();
        self.rounds
            .iter()
            .filter(|r| r.began() >= self.since && r.gone() + lag <= asked)
            .copied()
            .collect()
    }

    /// The last `secs` of what counts (`None`: not that much yet).
    fn span(&self, rounds: &[Round], secs: f64) -> Option<Span> {
        let last = rounds.last()?.n;
        let from = rounds
            .iter()
            .rposition(|r| (last - r.n + 1) as f64 * ROUND >= secs)?;
        Span::of(&rounds[from..])
    }

    /// The share of `span` lost beyond what the path always loses, where it
    /// is an overload at the threshold `least`.
    fn excess(&self, span: &Span, least: f64) -> Option<f64> {
        let usual = 4.0 * (self.base * (1.0 - self.base) / span.packets).sqrt() + 2.0 * self.blur;
        let own = OWN_TIMES * self.own_over(span.secs);
        let over = span.lost - self.base;
        let blur = if self.limit.is_none() {
            LOST_FIRST / span.packets.max(1.0)
        } else {
            span.blur()
        };
        (over > least.max(blur).max(usual).max(own)).then_some(over)
    }

    /// The most the path lost by itself over `secs`, as the spans that were
    /// seen tell: no more than over a shorter one, nor than all of a longer
    /// one.
    fn own_over(&self, secs: f64) -> f64 {
        SPANS
            .iter()
            .zip(self.own)
            .map(|((of, _), own)| own * (of / secs.max(1e-3)).max(1.0))
            .fold(f64::INFINITY, f64::min)
    }

    /// The rounds that had their time to arrive, whatever was made of them.
    fn known(&self) -> Vec<Round> {
        let asked = self.samples.back().map_or(0.0, |s| s.sent - self.lag());
        let known = self.rounds.iter().take_while(|r| r.gone() <= asked);
        known.copied().collect()
    }

    /// The most that was lost of `known` over each of [`SPANS`].
    fn peaks(known: &[Round]) -> [f64; SPANS.len()] {
        SPANS.map(|(secs, _)| {
            let n = known
                .iter()
                .take_while(|r| (r.n - known[0].n + 1) as f64 * ROUND < secs);
            known
                .windows((n.count() + 1).min(known.len()).max(1))
                .filter_map(Span::of)
                .map(|s| s.lost)
                .fold(0.0, f64::max)
        })
    }

    /// A loss ended by itself. The second one within [`BACK`] says that it is
    /// the path's own. (Not without a limit: the bursts that transfers begin
    /// with end by themselves, too.)
    fn ended(&mut self, rounds: &[Round], now: f64) {
        if self.limit.is_none() {
            return;
        }
        let Some(last) = rounds.iter().rfind(|r| self.lossy(r)).map(|r| r.n) else {
            return;
        };
        match self.burst {
            Some((n, at)) if last > n + 2 => {
                if now - at < BACK {
                    self.is_own(&self.known(), now);
                }
                self.burst = Some((last, now));
            }
            Some(_) => {}
            None => self.burst = Some((last, now)),
        }
    }

    /// The loss that was seen is the path's own: as much of it is none from
    /// here on.
    fn is_own(&mut self, rounds: &[Round], now: f64) {
        let peaks = Self::peaks(rounds);
        let bounds = SPANS.iter().zip(OWN_MOST);
        for ((own, peak), ((_, least), most)) in self.own.iter_mut().zip(peaks).zip(bounds) {
            *own = own.max(peak - self.base).clamp(*least, most);
        }
        (self.own_seen, self.own_said) = (now, now);
    }

    /// What is lost now beyond the usual, at `part` of the thresholds.
    fn overload(&self, rounds: &[Round], part: f64) -> Option<Span> {
        SPANS.iter().find_map(|(secs, least)| {
            let span = self.span(rounds, *secs)?;
            self.excess(&span, least * part).map(|_| span)
        })
    }

    /// A round lost more than the path always does.
    fn lossy(&self, r: &Round) -> bool {
        // (What is lost by chance scatters: every other round has more of it
        // than the mean.)
        let usual = r.packets * self.base;
        r.lost() > (usual + 2.5 * usual.sqrt() + r.packets * 0.002).max(1.5)
    }

    /// Whether the loss of `rounds` goes on. `Some(false)`: it ended, though
    /// the tunnel sent as much as before; `None`: that shows with the next
    /// rounds.
    fn goes_on(&self, rounds: &[Round]) -> Option<bool> {
        let last = rounds.iter().rposition(|r| self.lossy(r))?;
        let after = &rounds[last + 1..];
        let full = |r: &&Round| r.bytes > rounds[last].bytes * 0.9;
        match after.len() {
            // (It sent less since: nothing says that it ended by itself.)
            n if n > after.iter().filter(full).count() => Some(true),
            0 | 1 => {
                let from = rounds[..=last].iter().rposition(|r| !self.lossy(r));
                let n = last - from.map_or(0, |i| i + 1) + 1;
                // (The first ones that are known: a transfer that just began.)
                (n >= GOES_ON || from.is_none() && n >= 2 && self.limit.is_some()).then_some(true)
            }
            _ => Some(false),
        }
    }

    /// The loss that goes on does not come of the rate: the tunnel, and the
    /// others that send `others` now, sent far less than the path is known to
    /// carry, or little but ACKs where nothing is known. Where it lasts, or a
    /// queue stands beside it, it may all the same, as the path carries less by
    /// now: then a cut and its check say so.
    fn not_of_rate(&mut self, others: f64, now: f64) -> bool {
        let Some(last) = self.known().iter().rfind(|r| self.lossy(r)).map(|r| r.n) else {
            return false;
        };
        // (What was sent where it was lost: that is known late, and after a line that
        // stood the transfer is on its way up again by then.)
        let sent = self.sent_where_lost(last) + others;
        let little = match self.limit {
            Some(limit) => sent < limit * LITTLE,
            None => sent < self.shown * LITTLE || self.only_acks(sent),
        };
        // (With a queue beside the loss the path is full. That of the ACKs of an
        // upload may be of the upload.)
        let queue = QUEUE_STANDS.max(self.noise());
        let stands = self.over(now, queue) || self.passes(now, queue);
        self.full = false;
        if !little || stands && !self.only_acks(self.busiest().0) {
            self.little = None;
            return false;
        }
        if self.acks_find_room(sent, now) {
            self.little = None;
            return true;
        }
        let first = *self.little.get_or_insert(last);
        // (Of all the loss that goes on, or since it is that far below: what came
        // before may have been another one.)
        self.full =
            self.goes_by_rate(self.lossy_since(first), now) || self.goes_by_rate(first, now);
        !self.full && (last.saturating_sub(first) as f64) * ROUND < LASTS
    }

    /// The first of the rounds with a loss that follow each other up to number
    /// `last`.
    fn lossy_since(&self, last: u64) -> u64 {
        let rounds = self.lost();
        let before = rounds.iter().rev().filter(|r| r.n <= last);
        let run = before.take_while(|r| self.lossy(r));
        run.last().map_or(last, |r| r.n)
    }

    /// What was lost since round `first` is what a full path loses. It lets the same
    /// through whatever is sent, so all that is too much is missing: with each packet
    /// more one more, where chance takes its share of it; the same in every round as
    /// long as the same is sent, where chance scatters; or in heaps, with a queue
    /// beside them. (Of 144,000 moments with a loss far below the known rate each of
    /// these was there in no more than 0.1 % of those where it came by chance. Of the
    /// lines that carried less they showed 78 to 94 %, half of them within 0.6 s.)
    fn goes_by_rate(&self, first: u64, now: f64) -> bool {
        let rounds = self.lost();
        let rounds: Vec<&Round> = rounds.iter().filter(|r| r.n >= first).collect();
        let sum = |of: &dyn Fn(&Round) -> f64| rounds.iter().map(|r| of(r)).sum::<f64>();
        let (n, sent, lost) = (rounds.len() as f64, sum(&|r| r.packets), sum(&Round::lost));
        let lossy = rounds.iter().filter(|r| self.lossy(r)).count();
        if rounds.len() <= GOES_ON || lossy < GOES_ON || lost < FULL_LOST {
            return false;
        }
        let share = lost / sent;
        // (By how much one round differs from the next by chance.)
        let chance = sent / n * share * (1.0 - share);
        let more = |r: &Round| r.packets - sent / n;
        let wide = sum(&|r| more(r).powi(2)).max(1e-9);
        let added = sum(&|r| more(r) * (r.lost() - lost / n)) / wide;
        let off = sum(&|r| (r.lost() - lost / n - added * more(r)).powi(2)) / (n - 2.0);
        let blur = (off.max(chance) / wide).sqrt();
        let scatter = sum(&|r| (r.lost() - share * r.packets).powi(2)) / (n * chance).max(0.1);
        let evenly = rounds.len() >= FULL_ROUNDS && lost >= FULL_LOST_EVENLY;
        added > FULL_ADDED && added - share > FULL_SURE * blur
            || evenly && scatter < FULL_EVENLY
            || scatter > FULL_HEAPS && self.over(now, FULL_QUEUE.max(2.0 * self.noise()))
    }

    /// It sends (`sent` per second) the ACKs of an upload and nothing else, and
    /// they find room: little of them is lost, and no queue stands. They do not
    /// slow down for a loss, so where the path carried less than they take, all
    /// that is too much would be missing. A little of it says nothing of the
    /// rate, however long it lasts. (The ACKs of uploads of 30 s lost 1 to 6.6 %.
    /// The limit went from 95 to 2.4 Mbit/s, and the next transfer had that.)
    fn acks_find_room(&self, sent: f64, now: f64) -> bool {
        let rounds = self.lost();
        let last = self.span(&rounds, 1.0).or_else(|| Span::of(&rounds));
        self.only_acks(sent)
            && last.is_some_and(|s| s.lost < ACKS_LOSE && s.bytes < s.packets * BARE)
            && !self.over(now, QUEUE_STANDS.max(self.noise()))
    }

    /// A cut that says little is checked, and the ACKs that are all it sends by now
    /// still lose, far below the limit before it: it did not come of the rate, and
    /// that limit holds again. (An upload that begins right after a download: the
    /// cuts went on down to 2 Mbit/s, or nothing ended the check while the upload
    /// lasted. The next transfer had 16 instead of 96 Mbit/s.)
    fn lost_anyway(&mut self, others: f64, now: f64) -> bool {
        let State::Check { from, share, .. } = self.state else {
            return false;
        };
        let sent = self.busiest().0 + others;
        let little = from.is_none_or(|from| sent < from * LITTLE);
        if self.weak.is_none() || !little || !self.acks_find_room(sent, now) {
            return false;
        }
        self.random(share, from, now);
        true
    }

    /// The share that ACKs lose while they find room is what the path loses at any
    /// rate, once far more than they were gets through: then it did not come of
    /// theirs. (Where the path carries less than they take, that never comes.)
    /// Without this the next transfer finds it out at a lower rate, and has 10 to
    /// 15 % less in its first 10 s on a path that loses 1.2 to 3.5 %.
    fn note_acks(&mut self, rounds: &[Round], others: f64, now: f64) {
        if self.acks_find_room(self.busiest().0 + others, now) {
            let span = self.span(rounds, SPANS[2].0);
            if let Some(span) = span.filter(|s| s.bytes < s.packets * BARE) {
                let lost = self.acks.map_or(span.lost, |(lost, _)| {
                    span.lost.min(lost + (span.lost - lost) * ACKS_GROW)
                });
                self.acks = Some((lost, span.rate()));
            }
            return;
        }
        let through = self
            .span(rounds, STEP_SPAN)
            .map_or(0.0, |s| s.rate() * (1.0 - s.lost));
        let Some((lost, _)) = self.acks.take_if(|(_, rate)| through > *rate * ACKS_TIMES) else {
            return;
        };
        if lost > self.base + SPANS[2].1 {
            self.base = lost;
            self.blur = lost * 0.15;
            self.said.push(Said::Random {
                lost,
                limit: self.limit,
            });
        }
    }

    /// The loss far below what the path is known to carry only pauses: a
    /// transfer that finds its rate loses in waves, and its queue stands in
    /// between. (That of the ACKs of an upload may be of the upload.)
    fn in_waves(&self, now: f64) -> bool {
        self.little.is_some() && !self.only_acks(self.busiest().0) && self.over(now, self.noise())
    }

    /// The queue of the last second is longer than `least` (s), as far as that is
    /// known: the questions of the last second have no answer yet where it is long.
    fn over(&self, now: f64, least: f64) -> bool {
        let until = self.samples.back().map_or(now, |s| s.sent.min(now));
        self.queue(until - 1.0, until).is_some_and(|q| q > least)
    }

    /// Packets came more than `least` (s) after a question that had left behind them
    /// a moment ago: the queue, where the questions pass it. (What is lost never
    /// comes, however late that shows.)
    fn passes(&self, now: f64, least: f64) -> bool {
        self.passed
            .is_some_and(|(at, by)| now - at < 1.0 + self.trip && by > least)
    }

    /// What it sends (`sent` per second) is little but the ACKs of what it got
    /// from the peer over the last seconds.
    fn only_acks(&self, sent: f64) -> bool {
        let (Some(a), Some(b)) = (self.gets.front(), self.gets.back()) else {
            return false;
        };
        b.0 - a.0 >= STEP_SPAN && b.1 - a.1 > sent * ACKS * (b.0 - a.0)
    }

    /// What the path carried while it dropped: the most that arrived per
    /// second of two rounds with loss in them (`None`: none yet). Not of
    /// the first one where there are others: it filled the buffer.
    fn carried(&self, rounds: &[Round], within: f64) -> Option<f64> {
        let newest = rounds.last()?.began();
        let lossy = |r: &Round| self.lossy(r);
        let pairs: Vec<&[Round]> = rounds
            .windows(2)
            .filter(|w| newest - w[0].began() <= within && w[1].n == w[0].n + 1)
            .filter(|w| w.iter().any(lossy))
            // (Not the round a transfer began in, as long as the loss goes on
            // and there will be others.)
            .filter(|w| {
                let (a, b) = (w[0].bytes, w[1].bytes);
                a.min(b) > a.max(b) * 0.7
                    || newest - w[0].began() > 0.8
                    || !rounds.last().is_some_and(lossy)
            })
            .collect();
        // (From the second round with a loss on the buffer is full, and what
        // arrives is what the path carries, however it delays. But not of a
        // round in which little was sent: the connections paused.)
        let full: Vec<&[Round]> = pairs.iter().filter(|w| lossy(&w[0])).copied().collect();
        let most = full.iter().flat_map(|w| w.iter()).map(|r| r.bytes);
        let most = most.fold(0.0, f64::max);
        let sent = |w: &[Round]| w.iter().all(|r| r.bytes >= most * SENT_LEAST);
        match &full[..] {
            [] => {}
            [one] if lossy(&one[1]) && sent(one) => return Some(arrives(&one[1..])),
            [_] => {}
            [first, rest @ ..] => {
                let of_full = rest.iter().filter(|w| sent(w)).map(|w| arrives(w));
                if let Some(rate) = of_full.reduce(f64::max) {
                    return Some(rate);
                }
                // (What the buffer took of the first one counts too then: the
                // next loss says it better.)
                let of = [first[0].arrived(), first[1].arrived()];
                return Some(of[0].max(of[1]) / ROUND);
            }
        }
        let of = if full.is_empty() { &pairs } else { &full };
        let most = of.iter().map(|w| arrives(w)).reduce(f64::max)?;
        // (Where a deep buffer took a part of it, less came out at the other
        // end than went in meanwhile: more less than the delay makes by itself.
        // Less than at other times says nothing: the sender may have paused.)
        let takes = |(out, sent): &(f64, f64)| *out < sent * (0.95 - 1.5 * self.sways);
        let out = self.full_out(rounds).filter(takes);
        Some(out.map_or(most, |(out, _)| out.min(most)))
    }

    /// The most that came out of the path per second since about when the first
    /// of `rounds` lost, over a second, and what went in meanwhile: what it
    /// carries, where it was full. (By the time a loss is known the sender may
    /// long send less.)
    fn full_out(&self, rounds: &[Round]) -> Option<(f64, f64)> {
        let newest = rounds.last()?.n;
        let lossy = |r: &&Round| newest - r.n < FULL_WITHIN && self.lossy(r);
        let since = rounds.iter().find(lossy)?.began() - 0.5;
        let mut from = self.samples.iter().peekable();
        let mut most: Option<(f64, f64)> = None;
        for b in &self.samples {
            while from.peek().is_some_and(|a| b.at - a.at >= 1.0 + 0.09) {
                from.next();
            }
            let Some(a) = from.peek().filter(|a| b.at - a.at >= 1.0 - 0.09) else {
                continue;
            };
            if a.sent < since {
                continue;
            }
            let out = self.came_between(a, b)? / (b.at - a.at);
            let sent = (b.path - a.path) / (b.sent - a.sent).max(1e-3);
            if most.is_none_or(|(m, _)| out > m) {
                most = Some((out, sent));
            }
        }
        most
    }

    /// What the path carried of a step it did not carry whole.
    fn carried_of(&self, rounds: &[Round]) -> Option<f64> {
        self.carried(rounds, f64::INFINITY)
            .or_else(|| self.arrived(self.since))
    }

    /// What arrived per second of what left since `from` (a time here).
    fn arrived(&self, from: f64) -> Option<f64> {
        let rounds = self.lost();
        let first = rounds.iter().position(|r| r.began() >= from)?;
        (rounds.len() - first >= 2).then(|| arrives(&rounds[first..]))
    }

    /// ... of the last two rounds of them.
    fn arrived_lately(&self, from: f64) -> Option<f64> {
        let rounds = self.lost();
        let last = &rounds[rounds.len().checked_sub(2)?..];
        (last[0].began() >= from).then(|| arrives(last))
    }

    /// What came out of the path per second over the last `secs` (a queue
    /// that grows takes the rest): over less than a second the delay that
    /// changes counts more than that.
    fn comes_out(&self, secs: f64) -> Option<f64> {
        let b = self.samples.back()?;
        let a = self.samples.iter().rev().find(|s| b.at - s.at >= secs)?;
        Some(self.came_between(a, b)? / (b.at - a.at))
    }

    /// The bytes that came between two questions. The peer counts packets: of
    /// each round they are as large as it sent them. (Over many rounds the mean
    /// is not enough: a transfer that grows sends larger ones, as there are
    /// fewer ACKs among them, and too little would seem to come out.)
    fn came_between(&self, a: &Sample, b: &Sample) -> Option<f64> {
        let mut sizes = [None; limit::ROUNDS];
        let (mut bytes, mut packets) = (0.0, 0.0);
        for r in self.rounds.iter().filter(|r| r.packets > 0.0) {
            let at = usize::try_from(r.n % NUMBERS).unwrap_or(0);
            sizes[at] = Some(r.bytes / r.packets);
            bytes += r.bytes;
            packets += r.packets;
        }
        let mean = (packets > 0.0).then(|| bytes / packets)?;
        let came = b.got.iter().zip(a.got).zip(sizes);
        Some(
            came.map(|((b, a), size)| (b - a) * size.unwrap_or(mean))
                .sum(),
        )
    }

    /// Whether what goes in during a large step also comes out of the path: a
    /// deep buffer takes far more than the path carries for a while, and all of
    /// it arrives, only later. (Compared over the same time: the traffic takes a
    /// moment to grow into the step.) `Some(Some(rate))`: only that came out;
    /// `None`: not to be told yet, where the delay moves.
    fn came_out(&self, step: f64, now: f64) -> Option<Option<f64>> {
        if step < STEP_LARGE {
            return Some(None);
        }
        let secs = (now - self.since - 0.1).clamp(STEP_SPAN / 2.0, OUT_SPAN);
        let (Some(out), Some(sent)) = (self.comes_out(secs), self.goes_in(secs)) else {
            return Some(None);
        };
        let least = (1.0 - self.base) * OUT_LEAST - 1.5 * self.sways / secs;
        if out >= sent * least {
            Some(None)
        } else if secs < OUT_SPAN {
            None
        } else {
            // (The end of it: the traffic was not there from its beginning.)
            let last = self.comes_out(STEP_SPAN / 2.0).unwrap_or(out).min(sent);
            Some(Some(out.max(last).max(self.limit.unwrap_or_default())))
        }
    }

    /// What left per second between the questions of [`Tunnel::comes_out`].
    fn goes_in(&self, secs: f64) -> Option<f64> {
        let b = self.samples.back()?;
        let a = self.samples.iter().rev().find(|s| b.at - s.at >= secs)?;
        Some((b.path - a.path) / (b.sent - a.sent).max(1e-3))
    }

    /// The change of the delay that says something about the queue (s): more
    /// than it does by itself.
    fn noise(&self) -> f64 {
        QUEUE_PROBE.max(3.0 * self.jitter).max(1.5 * self.sways)
    }

    /// The delay hardly moved over the last seconds (before the step that
    /// runs).
    fn calm(&self) -> bool {
        let until = match self.state {
            State::Probe { began, .. } => began,
            _ => f64::INFINITY,
        };
        let before = self.samples.iter().filter(|s| s.sent < until);
        let delays: Vec<f64> = before.map(|s| s.came - s.sent).collect();
        let most = delays.iter().copied().fold(f64::NEG_INFINITY, f64::max);
        let least = delays.iter().copied().fold(f64::INFINITY, f64::min);
        delays.len() >= 8 && most - least <= CALM
    }

    /// Notes how far the delay fell while nothing changed here.
    fn note_sway(&mut self, now: f64) {
        self.sways *= SWAY_FADES.powf(0.1);
        if self.state != State::Hold || now < self.since + 1.2 || self.outage.is_some() {
            return;
        }
        if let (Some(before), Some(after)) =
            (self.queue(now - 1.2, now - 0.8), self.queue(now - 0.4, now))
        {
            self.sways = self.sways.max(before - after);
        }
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
        (b.path - a.path) / (b.read - a.read).max(1e-3)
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
        self.stands(now - 1.0).is_some_and(|q| q > self.noise())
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
        let queue = if limit.is_some() && queue > self.noise() {
            queue
        } else {
            0.0
        };
        self.drains(queue, now);
        self.free = None;
    }

    /// A queue (s) is let go first; what left before that does not count.
    fn drains(&mut self, queue: f64, now: f64) {
        self.drain = if queue > 0.0 {
            now + (queue / (1.0 - DRAIN)).min(DRAIN_MAX)
        } else {
            0.0
        };
        self.since = now.max(self.drain) + self.settles();
    }

    /// Notes what the path shows to carry.
    fn note_shown(&mut self) {
        let rounds = self.lost();
        if let Some(two) = rounds.windows(2).last().filter(|w| w[1].n == w[0].n + 1) {
            self.peak = self.peak.max(arrives(two));
        }
        let Some(last) = rounds.last().map(|r| r.n) else {
            return;
        };
        let from = rounds
            .iter()
            .rposition(|r| (last - r.n + 1) as f64 * ROUND >= SHOWN_SPAN);
        if let Some(from) = from {
            self.shown = self.shown.max(arrives(&rounds[from..]));
        }
    }

    /// A loss showed that the path carries only `carries` now. (Once says
    /// little about what it carries in a while: most of the way there.)
    fn shows(&mut self, carries: f64) {
        for most in [&mut self.shown, &mut self.peak] {
            if carries < *most {
                *most = carries + (*most - carries) * 0.25;
            }
        }
        self.told = false;
    }

    /// The limit is far below what the path has shown, or nothing of this
    /// run says that it is right.
    fn low(&self) -> bool {
        self.new || self.far()
    }

    /// A first limit at which the path was not full, or is not: what it loses
    /// there does not come of the rate.
    fn unsure(&self) -> bool {
        self.new && (self.guess || self.limit.is_some_and(|l| l < self.peak * PEAK_SURE))
    }

    /// ... and that much less than before goes out by now, that a loss of the
    /// rate would be gone: more than the share `before` that was lost (and what
    /// the buffer took, which counts as carried). Then what is left is not
    /// of the rate.
    fn far_less(&self, span: &Span, before: f64) -> bool {
        self.unsure() && span.rate() < self.dropped_at * (1.0 - before - FAR_LESS)
    }

    /// ... but for a first limit that the path was full at.
    fn far(&self) -> bool {
        self.told || self.limit.is_some_and(|l| l < self.shown * LOW)
    }

    /// The step from `rate` on the way back up to the limit before a cut that
    /// says little, behind one of `step` that arrived whole (`None`: it is
    /// there, or that says too little yet).
    fn step_back(&self, rate: f64, step: f64) -> Option<f64> {
        let back = self.back.filter(|back| back.at_once(step))?;
        let most = if step > 0.0 { STEP_BACK } else { FIRST_BACK };
        (back.to > rate * (1.0 + STEP)).then(|| (back.to / rate - 1.0).min(most))
    }

    /// How large the step after one of `step` is.
    fn larger(&self, step: f64, alone: bool) -> f64 {
        if self.at_firm() {
            return STEP_FIRM;
        }
        let (times, most) = match (alone, step > STEP * 1.5) {
            // (The path mostly carries no more: the second one is a small
            // one too.)
            (true, false) => (2.0, STEP_ALONE_MAX),
            // (Two small ones arrived whole: it does carry more, where the
            // delay and the loss do not move by themselves.)
            (true, true) if step < STEP * 3.0 && self.base < CALM_LOSS && self.calm() => {
                (STEP_LARGE / step, STEP_ALONE_MAX)
            }
            // (Elsewhere the buffer may have taken them.)
            (true, true) if step < STEP * 3.0 => (2.0, STEP_ALONE_MAX),
            (true, true) if self.low() => (3.0, STEP_LOW_MAX),
            (true, true) => (3.0, STEP_ALONE_MAX),
            (false, _) if self.far() && step >= STEP_NEW => (3.0, STEP_LOW_MAX),
            (false, _) => (2.0, STEP_MAX),
        };
        (step * times).clamp(STEP, most)
    }

    /// What a cut for the loss of `rounds` goes by: what arrived while the
    /// path dropped, but not less than it has shown to carry, as long as no
    /// cut before this one says so.
    fn carries(&self, rounds: &[Round]) -> Option<f64> {
        let carried = self.carried(rounds, 1.5)?;
        if matches!(self.state, State::Check { cuts: 1.., .. }) {
            // (The last cut was not enough: what came out meanwhile is all the
            // path carries, whatever its buffer took of these rounds.)
            let out = self.full_out(rounds).map(|(out, _)| out);
            return Some(out.map_or(carried, |out| carried.min(out)));
        }
        let least = if self.limit.is_none() {
            // (What came out for a second it does carry, but for what a delay
            // that fell meanwhile added.)
            let out = self.full_out(rounds);
            let out = out.map_or(0.0, |(out, _)| out * OUT_SURE);
            (self.peak * PEAK_LEAST).max(out)
        } else if self.new {
            self.peak * PEAK_LEAST
        } else if self.full || self.steady(rounds) {
            0.0
        } else {
            self.shown.min(self.limit.unwrap_or(f64::INFINITY))
        };
        Some(carried.max(least))
    }

    /// The last rounds of `rounds` with a loss follow each other, and as
    /// much arrived of each: the path was full all the time.
    fn steady(&self, rounds: &[Round]) -> bool {
        let Some(last) = rounds.iter().rposition(|r| self.lossy(r)) else {
            return false;
        };
        let first = rounds[..last]
            .iter()
            .rposition(|r| !self.lossy(r))
            .map_or(0, |i| i + 1);
        let run = rounds[first..=last].iter().map(Round::arrived);
        let most = run.clone().fold(0.0, f64::max);
        last - first + 1 >= GOES_ON && run.skip(1).all(|r| r > most * 0.7)
    }

    /// A little is lost while a transfer begins, now of the one round and then
    /// of the other: that may be the bursts or chance, and no first limit comes
    /// of it before [`EARLY`].
    fn too_early(&self, rounds: &[Round]) -> bool {
        let known = match rounds {
            [first, .., last] => (last.n - first.n + 1) as f64 * ROUND,
            _ => 0.0,
        };
        self.limit.is_none()
            && known < EARLY
            && !self.steady(rounds)
            && self
                .span(rounds, SPANS[0].0)
                .is_some_and(|s| s.lost < 2.0 * HEAVY)
    }

    /// The share the path loses whatever the rate, where the rounds say so:
    /// as much was lost of those with half the packets.
    fn same_at_less(&self) -> Option<f64> {
        let rounds = self.lost();
        let most = rounds.iter().map(|r| r.packets).fold(0.0, f64::max);
        let (less, more): (Vec<Round>, Vec<Round>) =
            rounds.iter().partition(|r| r.packets < most * 0.5);
        let sum = |of: &[Round]| {
            let lost: f64 = of.iter().map(Round::lost).sum();
            (
                lost,
                lost / of.iter().map(|r| r.packets).sum::<f64>().max(1.0),
            )
        };
        let n = less.len();
        let ((few, less), (many, more)) = (sum(&less), sum(&more));
        // (One alone may be the one in which the rate changed. And a buffer
        // that is full drops in a round that sends little, too: in the one much,
        // in the next nothing.)
        (n >= GOES_ON
            && even(&rounds)
            && few >= LOST_FIRST / 2.0
            && many >= LOST_FIRST / 2.0
            && more < 2.0 * HEAVY
            && less > more * STAYS)
            .then(|| less.min(more))
    }

    /// What the limit was cut for arrived after all: it is what it was
    /// before.
    fn mistaken(&mut self, now: f64) {
        let Some(cause) = self.cause else { return };
        let (first, last) = cause.rounds;
        let rounds: Vec<Round> = self
            .rounds
            .iter()
            .filter(|r| (first..=last).contains(&r.n))
            .copied()
            .collect();
        let Some(span) = Span::of(&rounds).filter(|_| rounds[0].n == first) else {
            // (Too long ago.)
            self.cause = None;
            return;
        };
        if span.lost < cause.share * 0.4 && self.excess(&span, SPANS[1].1).is_none() {
            self.cause = None;
            self.state = State::Hold;
            self.limit = cause.from;
            self.new &= cause.from.is_some();
            self.drain = 0.0;
            self.since = now;
            self.next = now + PROBE_FIRST;
            self.said.push(Said::Late {
                by: self.late,
                limit: cause.from,
            });
        }
    }

    /// Cuts the limit to `limit` for the loss `share`.
    fn cut(&mut self, limit: f64, share: f64, now: f64) {
        let last = self.known().iter().rfind(|r| self.lossy(r)).map(|r| r.n);
        let sent = last.map_or(f64::INFINITY, |n| self.sent_where_lost(n));
        let checks = matches!(self.state, State::Check { .. });
        let again = matches!(self.state, State::Check { cuts: 1.., .. });
        // (Of several cuts in a row the first one says it: the next ones go by
        // what is sent and stands after that.)
        let little = self.limit.is_some_and(|l| sent < l * LITTLE)
            || !again && !self.over(now, self.noise());
        let weak = self.weak.filter(|_| checks);
        // (On the way back up after such a cut the limit is low because of it: the
        // way goes on to where it went.)
        let to = self.back.map(|back| back.to).or_else(|| self.learned());
        self.weak = weak.or_else(|| to.filter(|_| little));
        self.back = None;
        if !again {
            self.cut_at = now;
            let rounds = self.lost();
            if self.limit.is_none() {
                self.guess = !self.steady(&rounds);
            }
            let (n, bytes, most) = rounds
                .iter()
                .filter(|r| self.lossy(r))
                .fold((0.0, 0.0, 0.0_f64), |(n, bytes, most), r| {
                    (n + 1.0, bytes + r.bytes, most.max(r.bytes))
                });
            // (A transfer that begins sends little in its first rounds: where
            // nothing is known yet the fullest one says it, not the mean.)
            self.dropped_at = if self.limit.is_none() {
                most / ROUND
            } else {
                bytes / f64::max(n, 1.0) / ROUND
            };
            // (A deep buffer drops what is sent in a burst, far above what the
            // path carries: less than that burst is not less than the path
            // carries.)
            // (And the last of the first second says more than all of it.)
            let out = self.full_out(&rounds).map(|(out, _)| out);
            let last = self.comes_out(STEP_SPAN);
            let out = match (out, last) {
                (Some(out), Some(last)) if self.limit.is_none() => Some(out.max(last)),
                _ => out.or(last),
            };
            if let Some(out) = out {
                self.dropped_at = self.dropped_at.min(out / (1.0 - share.min(0.5)));
            }
            self.dropped_share = share.min(0.5);
            let newest = rounds.last().map_or(0, |r| r.n);
            let lately: Vec<Round> = rounds.into_iter().filter(|r| newest - r.n < 11).collect();
            self.cause = Span::of(&lately).map(|span| Cause {
                from: self.learned(),
                rounds: (lately[0].n, newest),
                share: span.lost,
            });
        }
        self.stands_since = now;
        let (from, cuts, share) = match self.state {
            State::Check { from, cuts, .. } => (from, cuts + 1, share),
            State::Probe { from, .. } => (Some(from), 1, share),
            State::Hold => (self.limit, 1, share),
        };
        // (Loss by chance leaves almost all of it, so a cut for that takes
        // little, and it takes many until less goes out than came out while the
        // path dropped first. On a path that is not known yet the second one goes
        // there at once: that says whether the loss comes of the rate.)
        let limit = match self.limit {
            Some(now) if cuts > 1 && from.is_none() => {
                let gone = self.dropped_share.max(share + FAR_LESS);
                let tells = self.dropped_at * (1.0 - gone) * TELLS;
                limit.min(tells.max(now * CUT_DEEP))
            }
            _ => limit,
        };
        self.state = State::Check { from, share, cuts };
        self.new |= self.limit.is_none();
        self.set(Some(limit), now);
    }

    /// Whether the loss of the rounds `of` went on until the limit was cut for
    /// it. `Some(false)`: it ended while the tunnel sent as much as before,
    /// so that the cut did not end it; `None`: it sent less by then (TCP), so
    /// nothing is known.
    fn lasted(&self, of: (u64, u64)) -> Option<bool> {
        let last = self
            .rounds
            .iter()
            .filter(|r| (of.0..=of.1).contains(&r.n))
            .rfind(|r| self.lossy(r))?;
        // (What left until the new limit held: the rate was the old one.)
        let after: Vec<Round> = self
            .rounds
            .iter()
            .filter(|r| r.n > last.n && r.began() + ROUND < self.cut_at)
            .copied()
            .collect();
        let full = after
            .iter()
            .filter(|r| r.bytes > last.bytes * 0.9)
            .copied()
            .collect::<Vec<_>>();
        if after.is_empty() || after.iter().any(|r| self.lossy(r)) {
            return Some(true);
        }
        (full.len() >= 2).then_some(false)
    }

    /// A cut seems to have helped. Whether the loss is the path's own all the
    /// same, as it keeps coming back: then the limit before the first of these
    /// cuts.
    fn comes_back(&mut self, from: Option<f64>, cuts: u32, now: f64) -> Option<Option<f64>> {
        let lasted = || self.cause.and_then(|c| self.lasted(c.rounds));
        if cuts > 1 || lasted() == Some(true) {
            // (The path really carries no more.)
            if now - self.own_said < REFUTED {
                self.times = (self.times * 2).min(TIMES_MAX);
            }
            self.series = None;
            return None;
        }
        let series = match self.series.filter(|s| now - s.last < BACK) {
            Some(s) => Series {
                cuts: s.cuts + 1,
                last: now,
                ..s
            },
            None => Series {
                top: from,
                cuts: 1,
                last: now,
            },
        };
        self.series = Some(series);
        (series.cuts >= self.times).then_some(series.top)
    }

    /// A queue that the questions pass stands at the limit: the path carries
    /// less, or the limit just keeps what a try filled. No proof of an edge, as
    /// nothing is lost: a little less only, and the tries go on as they were.
    /// Where it stays after it was let go it is none: the path delays the
    /// packets that much longer than a question.
    fn let_go_queue(&mut self, now: f64) -> bool {
        let Some(limit) = self.limit else {
            return false;
        };
        if now - self.stands_since < STOOD_FOR || now < self.drain {
            return false;
        }
        let stood = self.stood(STOOD_FOR, now).unwrap_or(0.0);
        if stood < QUEUE_STANDS / 2.0 {
            self.let_go = false;
            let least = self.stood(KEEP * 0.9, now).map(|s| s + self.always);
            self.always = self.always.min(least.unwrap_or(self.always));
        }
        if stood < QUEUE_STANDS || self.sending(now) < limit * USES {
            return false;
        }
        let secs = (now - self.stands_since).clamp(STOOD_FOR, 3.0);
        let carries = self.comes_out(secs).unwrap_or(limit);
        if carries < limit * ARRIVES {
            let less = (carries * BELOW).max(limit * STANDS_LESS);
            self.said.push(Said::Cut {
                carries,
                lost: 0.0,
                limit: less,
            });
            self.set(Some(less), now);
            self.drains(stood, now);
        } else if self.let_go {
            self.always += stood;
            return false;
        } else {
            self.let_go = true;
            self.drains(stood, now);
        }
        self.next = self.next.max(self.since + STOOD_FOR);
        self.stands_since = self.since;
        true
    }

    /// The limit it has holds: the next try in `every`.
    fn hold(&mut self, every: f64, now: f64) {
        self.state = State::Hold;
        self.every = if self.low() {
            PROBE_LOW
        } else {
            every.clamp(PROBE_MIN, PROBE_MAX)
        };
        self.next = now + self.every;
        self.seen = now;
    }

    /// The check of a cut: whether the loss went. True where it did not
    /// and the limit has to be cut again.
    fn check(&mut self, now: f64) -> bool {
        let State::Check { from, share, cuts } = self.state else {
            return false;
        };
        let Some(span) = Span::of(&self.lost()) else {
            return false;
        };
        let before = share.max(1e-4);
        let far_less = self.far_less(&span, before);
        // Much is still lost: at once.
        if span.secs >= 0.25
            && span.lost > HEAVY.max(span.blur())
            && span.lost > self.base * 1.5
            && cuts < CUTS_HEAVY
            && !far_less
            && self.goes_on(&self.lost()) == Some(true)
        {
            return true;
        }
        let least = if self.guess { 0.25 } else { 0.5 };
        if span.secs < least || (span.packets * before < 25.0 && span.secs < 3.0) {
            return false;
        }
        if span.lost < before * STAYS || span.lost <= span.blur() {
            // It went. What is left may be the path's own, or the limit is
            // still a little high: a check of its own.
            if self.excess(&span, SPANS[1].1).is_some() && far_less {
                self.base = span.lost;
                self.blur = span.lost * 0.15;
            } else if self.excess(&span, SPANS[1].1).is_some() {
                self.state = State::Check {
                    from: self.limit,
                    share: span.lost,
                    cuts: 0,
                };
                return true;
            }
            if let Some(top) = self.comes_back(from, cuts, now) {
                self.is_own(&self.known(), now);
                self.series = None;
                self.random(before, top, now);
                return false;
            }
            self.base = self.base.min(span.lost);
            let limit = self.limit.unwrap_or_default();
            self.shows(limit / BELOW);
            self.found(limit, true);
            self.said.push(Said::Cut {
                carries: limit / BELOW,
                lost: before,
                limit,
            });
            self.hold(PROBE_MIN, now);
            self.next = now + if self.new { PROBE_NEW } else { PROBE_FIRST };
            self.goes_back(now);
            return false;
        }
        let enough = if far_less {
            1
        } else if before > HEAVY {
            CUTS_HEAVY
        } else {
            CUTS_LIGHT
        };
        // (Nor does it say anything where hardly less goes out than came out
        // while it dropped: at that rate the loss would have stayed anyway.)
        let less = span.rate() < self.dropped_at * (1.0 - self.dropped_share) * LESS;
        if cuts < enough || (!less && cuts < CUTS_MOST) {
            return true;
        }
        // The same at any rate.
        self.blur = (span.lost - before).abs().max(span.lost * 0.15);
        self.base = span.lost;
        // (What it lost before the cut may have come of the rate.)
        self.is_own(&self.lost(), now);
        self.random(span.lost, from, now);
        false
    }

    /// The loss is the path's own: the limit is `limit` again, what it was
    /// before it was cut for that.
    fn random(&mut self, lost: f64, limit: Option<f64>, now: f64) {
        self.said.push(Said::Random { lost, limit });
        self.state = State::Hold;
        self.cause = None;
        self.set(limit, now);
        self.drain = 0.0;
        self.hold(PROBE_MIN, now);
        if self.new {
            // (Nothing says yet that the path carries no more than this.)
            self.guess = true;
            self.next = now + PROBE_NEW;
        }
        self.goes_back(now);
    }

    /// Where the cut that was checked said little, a loss that ends by itself
    /// looks the same as one that it ended: back up at once, as far as that
    /// arrives.
    fn goes_back(&mut self, now: f64) {
        let limit = self.limit.unwrap_or(f64::INFINITY);
        let to = self.weak.take().filter(|to| limit < to * FAR_CUT);
        if let Some(to) = to.filter(|_| !self.new) {
            self.back = Some(Back { to, early: false });
            self.next = now + PROBE_NEW;
        }
    }

    /// The loss the path has anyway goes down with what is seen (up it only
    /// goes with a check).
    fn settle_base(&mut self, lost: &[Round], now: f64) {
        let Some(span) = self.span(lost, 3.0) else {
            return;
        };
        if self.base > 0.0 && span.lost < self.base {
            self.base += (span.lost - self.base) * 0.05;
        }
        if span.packets > 100.0 {
            self.seen = now;
        }
        if span.lost - self.base > self.own[SPANS.len() - 1] * 0.5 {
            self.own_seen = now;
        } else if now - self.own_seen > OWN_FADES {
            self.own = self.own.map(|own| own / 2.0);
            self.own_seen = now;
        }
    }

    /// The step of a try: what it says once it is seen, and the rate the path
    /// carries by that (0: the traffic did not take the step).
    fn step(&self, now: f64) -> Option<(Step, f64)> {
        let State::Probe {
            step, began, delay, ..
        } = self.state
        else {
            return None;
        };
        let lost = self.lost();
        let rate = self.limit.unwrap_or_default() * (1.0 + step);
        let over = |span: &Span, least: f64| self.excess(span, least).is_some();
        // What came of a step too far is seen at once. (Where it is not known
        // yet whether the loss goes on, the next rounds say it.)
        let goes_on = self.goes_on(&lost);
        if let Some(span) = self.span(&lost, 0.25)
            && over(&span, 0.02)
            && goes_on != Some(false)
        {
            goes_on?;
            return Some((Step::Lost, self.carried_of(&lost).unwrap_or(rate)));
        }
        let secs = if step >= STEP_LARGE {
            STEP_SPAN / 2.0
        } else if step > STEP && self.at_firm() {
            FIRM_SPAN
        } else {
            STEP_SPAN
        };
        let span = self.span(&lost, secs)?;
        let from = self.since + secs * 0.5;
        // (Far below what the path showed, a little more of a delay ends no
        // try.)
        let least = if self.low() && !self.calm() {
            QUEUE_STANDS
        } else {
            0.0
        };
        if let (Some(before), Some(queue)) = (delay, self.queue(from, now))
            && queue - before > self.noise().max(least)
        {
            // (What fills the buffer arrives too, but the path does not carry
            // it.)
            let out = self.comes_out(secs * 0.8).unwrap_or(rate);
            return Some((
                Step::Queues,
                self.arrived(self.since).unwrap_or(rate).min(out),
            ));
        }
        if over(&span, 0.004) && goes_on != Some(false) {
            goes_on?;
            return Some((Step::Lost, self.carried_of(&lost).unwrap_or(rate)));
        }
        // Only where the traffic took the step.
        if span.rate() >= rate / (1.0 + step) * (1.0 + step * 0.4) || self.waits > WAITS {
            return self
                .came_out(step, now)
                .map(|less| less.map_or((Step::Whole, rate), |out| (Step::Queues, out)));
        }
        // (On the way back up to a limit that was there before, it is enough that
        // nothing is lost: a stream that wants less than the step would stay
        // below what it wants for good.)
        let least = if self.back.is_some_and(|back| back.at_once(step)) {
            (Step::Whole, rate)
        } else {
            (Step::NotTaken, 0.0)
        };
        (now - began > STEP_LONGEST + self.lag() + self.trip).then_some(least)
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
            t.held = t
                .limit
                .and(t.held.or_else(|| t.at_limit(now).then_some(now)));
            t.mistaken(now);
            t.note_shown();
            t.note_sway(now);
        }
        let full = self.tunnels.values().any(|t| t.path_is_full(now));
        for t in self.tunnels.values_mut() {
            t.note_use(full, now);
        }
        self.note_free(&keys, now);
        let trying = keys.iter().find(|k| self.tunnels[*k].trying()).cloned();
        let trying = trying.filter(|key| !self.ends_try(key, now));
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
                // (What was lent for a check that did not end goes back.)
                self.give_back_any(now);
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

    /// Ends the try of `key` where another tunnel loses far more than the try
    /// adds: that comes first.
    fn ends_try(&mut self, key: &K, now: f64) -> bool {
        let Some(t) = self.tunnels.get(key) else {
            return false;
        };
        let State::Probe { step, .. } = t.state else {
            return false;
        };
        let added = t.limit.unwrap_or_default() * step;
        let other = self.tunnels.iter().any(|(k, o)| {
            let lost = o.lost();
            k != key
                && o.overload(&lost, 1.0)
                    .is_some_and(|s| s.lost * s.rate() > added * 2.0)
                && o.goes_on(&lost) == Some(true)
        });
        if other && let Some(t) = self.tunnels.get_mut(key) {
            t.set(t.limit, now);
            t.hold(PROBE_MIN, now);
        }
        other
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
                // (But for what it loses anyway.)
                let keeps = 1.0 - t.base.min(0.5);
                t.arrived_lately(since)
                    .map_or(sends, |got| (got / keeps).min(sends))
            })
            .sum()
    }

    /// Notes since when the others leave a part of what the path has beside
    /// each.
    fn note_free(&mut self, keys: &[K], now: f64) {
        for key in keys {
            let others = self.others(key, now);
            // (As far as it is known that all of it arrived.)
            let beside: f64 = self
                .tunnels
                .iter()
                .filter(|(k, t)| *k != key && t.sending(now) > 0.0)
                .filter_map(|(_, t)| t.arrived_lately(0.0))
                .sum();
            if let Some(t) = self.tunnels.get_mut(key) {
                // (At the limit without a queue or loss: the path carries
                // what the others send, too.)
                if t.state == State::Hold
                    && now > t.since + 0.5
                    && t.at_limit(now)
                    && t.queue(now - 0.3, now).is_some_and(|q| q < t.noise())
                    && t.overload(&t.lost(), 1.0).is_none()
                {
                    let beside = beside.min(others);
                    t.along = Some(t.along.map_or(beside, |a| a.max(beside)));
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
        let others = self.others(key, now);
        let Some(t) = self.tunnels.get_mut(key) else {
            return;
        };
        // (Beside another that fills the path the loss is the same whatever
        // this one sends, and is not the path's own.)
        let alone = others < t.sending(now) * ALONE;
        if t.checking() {
            if t.check(now) {
                // (Far below the known rate it is no reason for the next cut
                // either.)
                if t.lost_anyway(others, now) {
                    self.give_back(key, now);
                    return;
                }
                if t.not_of_rate(others, now) {
                    return;
                }
                // (Most of it went, the rest is a check of its own.)
                let rest = matches!(t.state, State::Check { cuts: 0, .. });
                if rest && self.keep_lent(key) {
                    self.alone(key, now);
                } else {
                    self.share(key, now);
                }
            } else if let Some(t) = self.tunnels.get(key)
                && !t.checking()
            {
                // (A loss that stayed at any rate did not go with what was
                // lent.)
                if matches!(t.said.last(), Some(Said::Random { .. })) {
                    self.give_back(key, now);
                } else {
                    self.keep_lent(key);
                }
                let others = self.others(key, now);
                if let Some(t) = self.tunnels.get_mut(key) {
                    t.along = Some(t.along.map_or(others, |a| a.max(others)));
                }
            }
            return;
        }
        let lost = t.lost();
        t.note_acks(&lost, others, now);
        if t.overload(&lost, 1.0).is_some() {
            match t.goes_on(&lost) {
                Some(true) if alone && t.too_early(&lost) => {}
                Some(true) if t.not_of_rate(others, now) => {}
                Some(true) => {
                    // (Without a limit the rate says it by itself at times.)
                    if alone
                        && t.limit.is_none()
                        && let Some(share) = t.same_at_less()
                    {
                        t.blur = share * 0.15;
                        t.base = share;
                        t.random(share, None, now);
                        return;
                    }
                    self.share(key, now);
                }
                Some(false) if t.in_waves(now) => {}
                Some(false) => {
                    t.little = None;
                    t.ended(&lost, now);
                }
                None => {}
            }
            return;
        }
        if !t.in_waves(now) {
            t.little = None;
        }
        t.settle_base(&lost, now);
        if t.let_go_queue(now) {
            return;
        }
        // A queue that stands at the limit: the path carries less.
        if t.limit.is_some()
            && now - t.since > STANDS_FOR
            && t.at_limit(now)
            && t.stands(now - STANDS_FOR)
                .is_some_and(|q| q > QUEUE_STANDS.max(1.5 * t.sways))
        {
            let carries = t.comes_out(1.0).unwrap_or_default();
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
                t.overload(&lost, 1.0).or_else(|| t.span(&lost, 0.25))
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
        self.give_back_any(now);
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
        // (What arrives of both now, but for the little that shows as a
        // queue.)
        let gets = |k: &K| self.tunnels.get(k).and_then(|t| t.arrived_lately(0.0));
        let (Some(a), Some(b)) = (gets(key), gets(&other)) else {
            return false;
        };
        let has = t
            .limit
            .zip(t.along)
            .map_or(0.0, |(l, along)| (l + (along - rest).max(0.0)) * BELOW)
            .max((a.min(sends) + b.min(small)) * ARRIVES);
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
                t.overload(&lost, 1.0).or_else(|| t.span(&lost, 0.25)),
                t.carries(&lost),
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
        // (A loss below the limit that is checked does not come of its own
        // rate.)
        if self
            .tunnels
            .get(key)
            .is_none_or(|t| matches!(t.state, State::Check { cuts: 1.., .. }) && t.at_limit(now))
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
                    // (One connection that loses at times uses most of it.)
                    && t.limit.is_none_or(|l| t.at_limit(now) || t.sending(now) > l * USES)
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
        // (Once again for one that carries more by now, then not for a while:
        // what it carries is what its peer says.)
        if before.is_some_and(|(t, _)| now - t < APART) {
            self.apart.insert(pair, now + APART);
        }
        // (If they share an upload, it carries what that found, and not what
        // both seem to get through now: a part of it fills the buffer, and
        // with more than there is the loss would stay.)
        let seems = (carried + sends) * BELOW;
        let total = [key, &by]
            .iter()
            .filter_map(|k| self.tunnels.get(*k))
            .filter_map(|t| Some(t.limit? + t.along?))
            .fold(seems, f64::min);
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

    /// What is lent goes back, whoever it went to.
    fn give_back_any(&mut self, now: f64) {
        if let Some(to) = self.lent.as_ref().map(|l| l.to.clone()) {
            self.give_back(&to, now);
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
            if t.trying()
                || t.outage.is_some()
                || now < t.since + 0.5
                || !t.at_limit(now)
                || !t.may_try()
            {
                continue;
            }
            // (Nor is there more where a queue stands.)
            if t.stood(STANDS_FOR, now).is_some_and(|q| q > QUEUE_STANDS) {
                continue;
            }
            // (What the limit itself loses is not for a try to find.)
            let lost = t.lost();
            if t.span(&lost, STEP_SPAN)
                .is_none_or(|span| t.excess(&span, 0.004).is_some())
            {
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
                let alone = others < limit * ALONE;
                let least = match (t.new, alone) {
                    (true, true) if t.guess => STEP_LOW_MAX,
                    (true, true) => {
                        (t.peak * PEAK_SURE / limit - 1.0).clamp(STEP_NEW, STEP_LOW_MAX)
                    }
                    (true, false) => STEP_NEW,
                    (false, true) if t.rose => t.step_back(limit, 0.0).unwrap_or(STEP_NEW),
                    (false, true) => t.step_back(limit, 0.0).unwrap_or(STEP),
                    (false, false) => STEP,
                };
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
        let gone = now - began > STEP_LONGEST + t.lag() + t.trip + 1.0;
        let Some((step_was, rate)) = t.step(now).or(gone.then_some((Step::NotTaken, 0.0))) else {
            return;
        };
        // (The delay says it, too.)
        let shows = delay
            .zip(t.queue(t.since, now))
            .is_some_and(|(before, queue)| queue - before > t.noise());
        // Others that give way to it say that the path is full, too.
        let had = t.along.unwrap_or(others);
        let gave = had - others > (had * 0.05).max((rate - from) * 0.1);
        if step_was == Step::Whole && !gave {
            t.limit = Some(rate);
            let back = t.step_back(rate, step);
            t.back = t.back.filter(|back| back.to > rate * (1.0 + STEP));
            t.state = State::Probe {
                from,
                step: back.unwrap_or_else(|| t.larger(step, had.max(others) < rate * ALONE)),
                began: now,
                delay,
            };
            t.since = now + t.settles();
            t.seen = now;
            return;
        }
        let before = t.limit.unwrap_or_default();
        // (The first step back up came early, for a cut that said little: where
        // it does not arrive that says no more than the cut did. That limit
        // stays the aim either way: the path may carry as much again soon.)
        let early = t.back.is_some_and(|back| !back.early) && before <= from;
        if step_was != Step::NotTaken {
            t.back = t.back.map(|back| Back {
                early: true,
                ..back
            });
        }
        if gave {
            // (How much of it is theirs shows only later. The step before
            // took nothing of them.)
            t.set(Some(before), now);
        } else if rate > 0.0 {
            // It was full: what arrived is what it carries, and what the
            // others gave way with is theirs.
            let all = (rate + others) * BELOW;
            // (The steps before it arrived whole: hardly less than that. But
            // what the small ones put on top may only have filled the buffer.
            // Where the path carries less than before, the loss goes on at this
            // limit too, and a cut with its check says how much.)
            let least = if before > from && had.max(others) < before * ALONE {
                before * 0.94
            } else {
                from.min(before) * 0.97
            };
            let limit = (rate * BELOW)
                .min((all - had).max(from))
                .clamp(least, before * (1.0 + step));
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
        // (However it ended: from here on the next steps are small again.)
        t.guess = false;
        t.rose = limit > from * 1.1 && rate > 0.0;
        if early && step_was != Step::NotTaken {
            t.hold(PROBE_MIN, now);
            t.next = now + PROBE_FIRST;
        } else if step_was == Step::Queues && t.low() && !t.calm() {
            // (No proof of an edge that far below what the path showed.)
            t.hold(PROBE_MIN, now);
        } else if rate > 0.0 {
            // (The edge: from here on a little at a time.)
            (t.new, t.told) = (false, false);
            t.found(limit, !shows);
            if step_was == Step::Lost {
                t.shows(rate);
            }
            t.hold(
                if more {
                    PROBE_MIN
                } else {
                    t.every * PROBE_GROWS
                },
                now,
            );
            if more && had.max(others) < limit * ALONE {
                t.next = now + PROBE_FIRST;
            }
        } else {
            // (Nothing was lost on it: again soon, the traffic may grow. Not
            // over and over: the others are not looked at meanwhile.)
            t.hold(t.every, now);
            if !t.idle_try {
                t.next = now + PROBE_FIRST;
            }
        }
        t.idle_try = step_was == Step::NotTaken;
        // The others at their limit that lost with it have the same path;
        // whether one that sends more and did not has it too, shows.
        let since = t.since;
        let lost = t.span(&t.lost(), 0.25).map_or(0.0, |s| s.lost);
        let added = before * step;
        let mut partner: Option<(K, f64, bool)> = None;
        for (k, o) in &mut self.tunnels {
            if k == key {
                continue;
            }
            let lost = o.lost();
            let same = o.overload(&lost, 0.5).is_some()
                || o.queue(now - 0.3, now)
                    .zip(o.queue(began - 0.4, began))
                    .is_some_and(|(q, b)| q - b > o.noise() * 0.7);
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
            // What they lost came of the try, unless it is far more than that
            // added.
            let theirs = o.span(&lost, 0.25).map_or(0.0, |s| s.lost * s.rate());
            if theirs < added * 2.0 {
                o.since = o.since.max(since);
            }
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
