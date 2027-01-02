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
//! So the relay keeps per peer a **window**: the send buffers of its busy
//! legs together (as set; the kernel doubles it), in equal shares (of those
//! that began since the last tick, under a send limit, the ones that have
//! something to send: [`Caps::share_again`]). It is
//! steered by a round trip, not computed from a rate: bytes on the way are
//! rate × round trip, so on a path whose queue never runs empty the round
//! trip follows the window, whatever the path's rate is now, and the window
//! that gives a round trip is found by asking for it. (The cap before this
//! one was rate × (floor + queue), with the rate that the legs delivered
//! under it. One second that found no more set the rate, the cap followed,
//! the legs delivered less, and so on: on a real line the rate went from 53
//! to 17 Mbit/s within half a minute.)
//!
//! - The round trip **seen** is that of the daemon's own probes of the peer
//!   (the packets of [`crate::probe`]), one every 200 ms while its legs are
//!   busy ([`Caps::wanted`], [`Caps::answered`]): just what another packet
//!   takes beside them. The smoothed round trips of the subflows
//!   ([`super::subflows::sending`]) read 15 to 20 ms too high with one leg;
//!   they stand in only where no probe was answered for [`SILENT`].
//! - The round trip **aimed at** ([`Peer::aim`]) is that of the path without
//!   load and a queue.
//!   - Without load ([`Idle`]): the median of the probes that came while no
//!     leg to the peer was busy (at the ticks, and since the probe before:
//!     the probes of a transfer's first second came before its tick) and its
//!     subflows carried next to nothing on
//!     the line to it and back (one every 5 s, and [`IDLE_WANTED`] of them
//!     in quick succession at first). Next to nothing is a quarter of the
//!     most they carried in a tick lately ([`IDLE_PART`]): a stream beside
//!     of some Mbit/s keeps no queue, and on a real line one ran all the
//!     time. (What the line carried, not what went into the legs' buffers:
//!     legs without a cap take tens of MB at the LAN's rate, and a transfer
//!     with the cap then looked like next to nothing.) On a line whose packets wait a
//!     varying time (a cable modem's grants, a radio) nearly all of them
//!     take longer than the lowest round trip without any queue: a real
//!     line has a floor of 30 to 42 ms and pings of 45 to 60 ms in the
//!     median, up to 100. A window for the floor and 10 ms is less there
//!     than the path itself holds. Too few probes: the median of those that
//!     came while no leg to the peer was busy (a stream beside that never
//!     stops, from the start on, before a transfer told what the line
//!     carries), else the floor R, the lowest round trip of the subflows
//!     ([`super::subflows::floors`]) over the last 150 to 300 s; pushes tell
//!     whether that is too short.
//!   - The queue: the allowance q, that of the tunnel's `relay_queue` where
//!     it has one ([`Caps::set_queues`]), else of [`relay::QUEUE_ENV`], else
//!     [`relay::QUEUE_DEFAULT_MS`], and what the probes without load spread
//!     (so that the bottleneck does not run dry where the wait is long),
//!     [`OVER_MAX`] together at most; but at least what keeps the
//!     path busy while the writers sleep ([`SWING`]: one connection needs
//!     the most). A peer whose q is 0 is never capped and keeps nothing of
//!     its transfers here, but what is known of its path (the floor, the
//!     probes) holds for when it is capped again. (Runs without the cap in
//!     turn with runs with it took it, and beside a stream the probes
//!     without load did not come back: the aim was the floor and 25 ms.)
//! - Once a tick of the relay ([`Caps::tick`], a second) the window of a
//!   busy peer goes by (aim / round trip seen) to the power of [`GAIN`]
//!   (wholly while the queue is less than half of the one aimed at). Up
//!   only while the window is what bounds the legs: not past [`ROOM`] of
//!   what their rate needs at that round trip. **Never down while the legs
//!   deliver less than they can** ([`Peer::short`]): the round trip is above
//!   the aim there for another reason than their queue (the wait got
//!   longer, another upload fills the line, a lane is stuck), and a smaller
//!   window costs rate and takes no queue away. (Where the line got slower
//!   it is their queue: a dip finds that, see below.)
//! - With every probe ([`Caps::answered`]) a window that the legs fill grows:
//!   in a start while the median of the last three took less than aimed at,
//!   up to [`START_ROOM`] of what the rate of the legs since the probe before
//!   needs at the aim, by the most they had on the way per byte of it in the
//!   start ([`START_MAX`] at most); after it while that median and the probe
//!   took less than half of the queue aimed at, by (aim / median)^[`RAMP`]
//!   ([`RAMP_MAX`] at most). The rate, not the round trip, says how far the
//!   window of a start is from what the line needs: on a real line whose
//!   wait grows by some 15 ms under any load and single probes took 75 to
//!   86 ms where 74 was aimed at, a step by (aim / round trip)² kept a
//!   window of a fifth of what the line needed for 3 s. (Once a tick, after
//!   three, a first download over 95 Mbit/s took ten seconds; by 15 % a
//!   probe in a start, three to four.) In a start the legs fill it where
//!   they had a backlog most of the time since the probe before
//!   ([`BACKLOGGED`]) and about the most on the way per byte of it that they
//!   had in the start: what they keep per byte is not known yet (0.5 to 0.9
//!   for four legs on a real line, where 1.7 was assumed, and a first
//!   download kept its window for 5 s), and a stuck lane keeps the same on
//!   the way, whatever the window. What legs keep per byte is learned per
//!   peer in the ticks at their best rate ([`SHARE_MIN`] of [`SHARES`] at
//!   least).
//! - **A line that gets faster**: the queue of the legs is gone, and they
//!   deliver [`FASTER`] times what they did. The window begins a new start
//!   from what it is, with the legs' congestion control ([`Peer::faster`]):
//!   while it grew by [`RAMP_MAX`] a probe, two of four lanes often got next
//!   to nothing of it, and the connection waited for them in order. (An
//!   emulated line from 50 to 300 Mbit/s, the first step after 40 s, 16
//!   times: 90 % of it after 1 s each time, and after 2 to 7 s before.)
//! - **Pushes** free a stuck lane, and say whether the window or the path is
//!   the limit. BBR may take the bandwidth of one subflow for next to
//!   nothing once its share of a bounded window was small for a while: it
//!   gets one chunk of the MPTCP scheduler (64 KB) a round trip then, which
//!   is just the bandwidth it goes on to measure. What the other lanes
//!   delivered meanwhile waits for it in order and fills the send buffer,
//!   and the leg stays at two thirds of its rate for minutes, also on a line
//!   that never changes. So legs that stay below [`LOW`] of their best, or
//!   keep less than [`STUCK`] of their window on the way (or less than
//!   [`NORMAL_PART`] of what they kept where a push found no lane stuck: four
//!   legs on a real line kept 0.5 to 0.9), or whose path's wait no probe
//!   told yet, get
//!   [`PUSH`] times the window for one tick: enough for that lane to measure
//!   anew, too short for a lasting queue. What they delivered before, with
//!   and after it tells the rest ([`Peer::judge`]): their rate is back (it
//!   was a lane); it rose with the push and fell again (a lane is stuck
//!   still, or the window is the limit: the aim rises for a while,
//!   [`RAISED_FOR`], to [`OVER_MAX`] over the unloaded round trip at most,
//!   and the next push comes soon); or only the round trip rose (the path is
//!   slower now: its rate is the best, and the window may go down again; or
//!   the window was more than the legs use, and goes down to that, by what
//!   they kept per byte: by [`STUCK`] that took a third of the rate of four
//!   legs on a real line). Pushes that find nothing come ever less often
//!   ([`PUSH_MAX`]).
//! - **Dips** tell whether the queue above the aim is the legs' own. On a
//!   busy mobile cell the probes took 45 ms longer beside any transfer than
//!   without one (122 against 77 in the median, the aim 102): its grants
//!   and the others' traffic, no queue of the legs. The window went down
//!   from 650 to 440 KB, the round trip stayed, the rate fell by a quarter
//!   (31 Mbit/s where uncapped legs got 40). So where the probes stay above
//!   the aim by half its queue and the window went down by a fifth since
//!   (or may not go down, or the transfer is in its first steady ticks),
//!   the legs get [`DIP`] of their window for one tick, and no more than
//!   the path holds without a queue at their rate ([`Peer::wants_dip`],
//!   [`Peer::sized`]): their queue drains, and the probes of its second half
//!   tell what the line takes under load without it ([`Peer::dipped`]).
//!   Where that is most of what they took before and clearly longer than the
//!   aim ([`DIP_LONGER`]), and the next dip, which comes at once, finds it too
//!   ([`Peer::takes`]), the line takes that long under load ([`Loaded`]): the
//!   aim is that and the queue, [`OVER_BUSY`] over the round trip without load
//!   at most, checked by a dip every [`DIP_CHECK`] and dropped after
//!   [`LOADED_HOLD`] without one (a cell that calms down gets its short round
//!   trip back). Where the dip took the probes down to the line without
//!   load, the queue was the legs' own, and dips come ever less often
//!   ([`DIP_MAX`]). A quiet line never sees one: its probes stay at the aim.
//! - **A line that gets slower**: the rate falls far below the best, and the
//!   round trip goes over the aim by a queue that is the legs' own. The
//!   ticks before do not count any more ([`SLOWER`]), a dip comes before
//!   any push, as long as their buffers take to drain ([`DIP_TICKS`]), and
//!   where it finds their queue, the window goes at once to what the rate of
//!   now needs ([`Peer::dipped`]). A fall in the second of a dip or a push
//!   shows against the ticks before it, and the dip that met it has told
//!   nothing.
//!   (Before, the window stayed on an emulated line that went from 300 to 50
//!   Mbit/s: not down, for the best of 270 fell by 0.2 % a tick; the push
//!   took its "before" from ticks of both rates and called 158 to 204
//!   Mbit/s the best; and half of that window was still more than BBR keeps.
//!   The ping beside the legs was that without a cap for minutes.)
//! - **Beside another's upload** that fills the line ([`Beside`]) the queue
//!   stays whatever the legs do, and their part of the line is their part of
//!   that queue: a cap gives the rate away and takes nothing off the ping.
//!   So the legs go without one there ([`Peer::uncap`]), with a window of
//!   [`OPEN`] times what they have on the way, and their congestion control
//!   begins anew (a small window leaves BBR an estimate that grows slowly).
//!   What tells it is a dip that leaves all its probes over the longest round
//!   trip that any aim reaches ([`Peer::limit`]), or, where the line's buffer
//!   is smaller, one that leaves a queue the legs' own bytes do not explain
//!   while they are far below their best ([`SLOWER`]): that one is a trial,
//!   only for more than the wait of the line varies by ([`TRIAL_WAIT`]), and
//!   none comes for [`TRIAL_AGAIN`] where its first check finds them
//!   alone. A busy cell takes longer under load as well, but its round trip
//!   is below that limit, and its wait varies too much for a trial; jitter is
//!   in the probes without load, and in both limits with them; a stuck lane
//!   leaves the round trip as it is. The cap comes back by a **check**: for a tick
//!   the legs have half of what they had on the way, and alone on the line
//!   they deliver as much with it while the round trip falls
//!   ([`Peer::checked`]). One comes where the round trip falls by itself
//!   ([`FREED`]), else ever less often ([`BESIDE_MAX`]). Where the other was
//!   only pushed aside and comes back, the legs' rate falls under the cap,
//!   and they go without it again ([`Peer::back_again`]).
//! - A leg whose device at the other end takes nothing counts for nothing
//!   ([`HELD_TICKS`]): its buffer stays full whatever the window is, and
//!   with four of them one healthy leg had a fifth of the window, and of
//!   the rate. It counts again in the first tick in which it moves.
//! - A transfer starts with the window of the one before
//!   ([`PRIOR_HOLD`]), converted where the number of legs differs (one leg
//!   keeps less of its buffer on the way than four do of theirs:
//!   [`SHARES`], learned per peer), else with a start: from [`SEED_PART`] of
//!   the window of the transfers before where that is known
//!   ([`SEED_HOLD`], also over a restart: [`Caps::keep_in`]; it grows no
//!   further in the start), else from [`START`]; it grows with the probes
//!   until the median of the last [`RECENT`] takes as long as aimed at (and
//!   comes down by as much as that was over it). (After a restart the first
//!   download of four legs on a real line began at 154 KB where the line
//!   needed 1.3 MB.) The probes
//!   of its first [`START_BLIND`] do not count for that, and the window
//!   grows by [`BLIND_GROWTH`] at most in that time: four legs at once had
//!   1.2 MB on the way in their first second, before their caps held,
//!   100 ms where the aim was 75, and that ended the start there. (Probes
//!   that had more on the way than the window lets them by the rate of the
//!   legs are no sign of that: one leg has up to twice its window on the
//!   way, longer round trips the more.) Where it would end on about its
//!   first window on a path whose wait varies, a larger one tells first
//!   whether the line takes that long under load ([`WIDER`]).
//! - The queue under the cap stays, and the subflows' lowest round trip
//!   (the kernel's of its last five minutes) would creep up with it in a
//!   transfer that never pauses, the aim with it. So where the current half
//!   of the floor's window has not seen a lane's floor again (within
//!   [`FLOOR_SEEN`]), a busy peer's legs drain once in its last
//!   [`DRAIN_LEAD`]: one tick with about 3/4 of what the path holds without
//!   a queue, the queue empties, the subflows see the floor (a quarter of a
//!   second of the rate in five minutes at most). A floor that truly rose
//!   (another route) is taken then.
//! - Where the tunnel is at its send limit ([`LIMIT_NEAR`], [`LIMIT_FULL`]),
//!   what the legs take goes into their sockets, in bursts, and no probe
//!   sees what waits there. Their rate is what the subflows carry then, what
//!   they keep per byte stays as it was known, no line gets faster, and the
//!   window has a top ([`Peer::top`]). Their share of it tells no stuck lane
//!   either: a push asks for one at once where they carry less than they
//!   did, and else every [`PUSH_MAX`] ticks. After one that freed a lane the
//!   window grows by what each push carried more than the legs do after it.
//!   A round trip over the aim takes the window down as ever.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tracing::{debug, info, trace, warn};
use wanderlan_core::relay;

use super::splice::Counts;
use super::subflows::Rtts;
use crate::lanes::auto::Needs;
use crate::sendlimit::Passed;

/// How long what a peer's legs found holds without a busy tick.
pub const PRIOR_HOLD: Duration = Duration::from_secs(600);
/// How long the window of the last transfer seeds the start of a first one
/// (also over a restart: [`Caps::keep_in`]), and the part of it that start
/// begins with: on a real line the first download after a restart began
/// with 154 KB where its line needed 1.3 MB, and got half its rate in its
/// first 5 s.
const SEED_HOLD: Duration = Duration::from_secs(7 * 24 * 3600);
const SEED_PART: f64 = 0.75;
/// How often the caps write what they keep at most (a transfer ended).
const KEEP_EVERY: Duration = Duration::from_secs(60);
/// The backlog of a leg in a tick (of a second) from which it is busy and
/// the tick's rate counts.
pub const BUSY_MIN: Duration = Duration::from_millis(250);
/// The backlog of a tick's busiest leg from which the window may be what
/// held the legs (else the LAN was, part of the time).
const FULL_MIN: Duration = Duration::from_millis(700);
/// The ticks in a row in which a leg was busy and took nothing, or less than
/// this part of what the busiest of its peer took, until it no longer counts
/// as busy: its device at the other end takes nothing, no window helps it.
const HELD_TICKS: u8 = 3;
const HELD_PART: u64 = 8;
/// Half the window of the round trip floor.
pub const FLOOR_HALF: Duration = Duration::from_secs(150);
/// How long before the end of a half the legs drain where a lane's floor
/// was not seen again in it.
pub const DRAIN_LEAD: Duration = Duration::from_secs(10);
/// A floor is seen again by a sample within this of it (µs).
pub const FLOOR_SEEN: u32 = 1000;
/// How often the log says the caps of a peer (at debug).
const TELL_EVERY: Duration = Duration::from_secs(10);
/// The probes without load kept (one every 5 s: ten minutes of them).
const IDLE_KEPT: usize = 120;
/// The fewest of them that tell the wait of the path, and how many the caps
/// ask for themselves, five a second, until there are as many. (Of 40 on a
/// line whose wait goes from 0 to 40 ms one median in forty is 7 ms too low
/// or more, and the legs stay 10 % below the line; of 120 next to none.)
const IDLE_MIN: usize = 5;
const IDLE_WANTED: usize = 120;
/// From when on after the start of the relay those asked for count to
/// [`IDLE_WANTED`]. (Up to 1.5.4 a peer was ready that late: the relay that
/// is ready sooner had asked for all of them before the first transfers came,
/// where the older one still asked, and these heard of their round trip
/// nearly a second later. All of them tell the path from the first on.)
const IDLE_FROM: Duration = Duration::from_millis(9_800);
/// How long the subflows carried next to nothing to the peer and back, and
/// no leg was busy, before a probe counts as one without load (the queue of
/// a transfer is gone).
pub const IDLE_AFTER: Duration = Duration::from_secs(3);
/// How old the last two probes before a transfer are at most to tell of
/// another's queue (one comes every 5 s).
const IDLE_RECENT: Duration = Duration::from_secs(15);
/// Next to nothing, each way: what the subflows of a peer carry in a tick
/// at most for it to be idle (bytes), or this part of the most they carried
/// that way in a tick lately, where that is more. (A stream beside, a sync,
/// a call: some Mbit/s in bursts, on a real line all the time. The relay
/// that waited for 64 KB never had a probe without load there.)
const IDLE_BYTES: u64 = 64 << 10;
const IDLE_PART: f64 = 0.25;
/// What is left of the most a tick moved a tick later (half in an hour).
const PEAK_KEPT: f64 = 0.999_8;
/// The wait of the path at most (µs), or the floor where that is more: what
/// the probes wait beyond is another's queue.
const WAIT_MAX: f64 = 50_000.0;
/// The exponent of the window's step, (aim / round trip seen)^GAIN a tick:
/// where the two are within [`NEAR`] of each other, and beyond. (The probes
/// of a tick tell the round trip of a line whose wait varies only to some
/// tenths.)
const GAIN: (f64, f64) = (0.2, 0.4);
const NEAR: f64 = 1.25;
/// The most a tick's step lowers and raises the window.
const STEP: (f64, f64) = (0.85, 1.25);
/// The queue is less than half of the one aimed at below this share of it:
/// the whole step. (Damped, a window of half of what the path needs grew by
/// some 4 % a tick.)
const EMPTY: f64 = 0.5;
/// The window rises only up to this times what the legs' rate needs at the
/// round trip aimed at (their congestion control or the LAN is the limit
/// beyond).
const ROOM: f64 = 1.5;
/// The window of a first transfer's start (bytes as set, all legs).
pub const START: u32 = 256 << 10;
/// The probes of the busy legs whose median ends a start ([`Caps::answered`]),
/// and those whose median lets the window grow at once.
const RECENT: usize = 5;
const RECENT_GROW: usize = 3;
/// The first time of a start whose round trips end none: the legs had
/// more on the way than their caps let them before those held (the first
/// second of four legs at once took 100 ms where the aim was 75, and ended
/// the start on its window of 256 KB). A probe below the aim grows the
/// window meanwhile.
const START_BLIND: Duration = Duration::from_millis(1500);
/// What the window of a start grows by in that time at most (legs with a
/// backlog may have a lane stuck): one leg needs 3.5 times [`START`] for
/// 95 Mbit/s at 75 ms.
const BLIND_GROWTH: f64 = 4.0;
/// A window that the legs fill while that median is below the aim (in a
/// start) or the queue below [`EMPTY`] of the one aimed at (after it) grows
/// by (aim / median)^RAMP a probe, five a second, and by [`RAMP_MAX`] at
/// most; in a start by (aim / the longer of the median and the probe)² and
/// [`START_MAX`] at most (the wait of a line keeps the round trip over the
/// one without load where the window is far from enough). (Once a tick,
/// after three ticks, it took ten seconds and more; by 15 % a probe in the
/// start, three to four on an emulated line.)
const RAMP: f64 = 0.5;
const RAMP_MAX: f64 = 1.15;
const START_MAX: f64 = 2.0;
/// Legs whose probes say that their queue is gone and that deliver this many
/// times what they did in the ticks before are on a line that got faster: the
/// window begins a new start there ([`Peer::faster`]).
const FASTER: f64 = 1.3;
/// What the window of a start grows to at most, as a part of what the rate
/// of the legs needs at the aim, by their most on the way per byte.
const START_ROOM: f64 = 1.25;
/// Where a start would end on about its first window, though the legs keep
/// no more there than the path's wait may be under load, they get this times
/// the window for [`RECENT`] probes, on a path whose probes without load
/// waited this long (µs) at least and now take longer than the aim by this
/// part of its queue: where they deliver this much more with it the window
/// was the limit, and the line takes that long under load ([`Loaded`]): a
/// full line gives nothing more. A gain of less than [`WIDER_SURE`] may be a
/// line that moves (one of 59 Mbit/s gave up to 72 for a second): the first
/// dip tells ([`Peer::takes`]). (On
/// a busy cell any load took 125 ms where 105 were aimed at: the first
/// transfer of a daemon stayed at a third of the line for 10 to 30 s, until
/// a dip told that. Just over the aim the window is right, and more of it
/// only their queue.)
const WIDER: f64 = 1.5;
const WIDER_WAIT: f64 = 5_000.0;
const WIDER_OVER: f64 = 0.25;
const WIDER_RISE: f64 = 1.1;
const WIDER_SURE: f64 = 1.3;
/// A window that stayed below [`START`] gets that try once more while the
/// probes of [`SURE`] steady ticks are as far over the aim: so many ticks after
/// the last one at first, and at most (each time twice as many). (In the lab
/// one first transfer in eight on a busy cell ended its start at 111 ms, where
/// 108 were aimed at, without a try. The window stayed at its least, four dips
/// took 90, 155, 101 and 110 ms by chance, never two long ones in a row, and
/// the transfer had 0.42 of the line for all of its 39 s. On the model 17 of
/// 120 stayed under 0.7 of the line, with this 5, and 9 in 1.3.31.)
const TRIES: (u32, u32) = (6, 48);
/// Legs that had a backlog this part of the time since the probe before
/// fill their window in a start.
const BACKLOGGED: f64 = 0.5;
/// What one, two, three, and four legs or more have on the way per byte of
/// send buffer set, until the peer's own are measured (the kernel doubles
/// what is set, and wakes a writer only once a third of it is free).
pub const SHARES: [f64; 4] = [1.0, 1.35, 1.55, 1.7];
/// The least a peer's own share is, as a part of that one, and how much of
/// the step to what a tick saw it takes. (A real line: four legs kept 0.5 to
/// 0.9 per byte, one 0.65 to 1.1.)
const SHARE_MIN: f64 = 0.3;
const SHARE_LEARN: f64 = 0.25;
/// How long no probe was answered before the legs' own smoothed round trips
/// stand for them.
const SILENT: Duration = Duration::from_secs(10);
/// The queue the legs need at least to keep the path busy, as a share of the
/// round trip floor, by their number: a writer is woken once a third of its
/// leg's buffer is free, so that one leg has between two thirds of it and all
/// of it on the way; those of several even out.
const SWING: [f64; 4] = [0.9, 0.6, 0.4, 0.25];
/// The ticks whose rate and round trip stand for now, and the fewest of them
/// before the window goes down.
const STEADY: usize = 5;
const SURE: usize = 3;
/// The share of the best rate that is left of it a tick later.
const BEST_KEPT: f64 = 0.998;
/// The legs are short of what they can where the mean of their last ticks
/// is below this much of the best; a tick below [`LOW`] of it says that the
/// window went down far enough, and [`STEADY`] of them in the mean that they
/// need a push.
const SHORT: f64 = 0.95;
const LOW: f64 = 0.9;
/// Below this much on the way per byte of the window ([`SHARES`]), by the
/// number of legs, what they hold waits for a stuck lane, whatever their
/// best is: it may be stuck from the start on. (Measured over some hundred
/// runs, one leg: 0.9 to 1.4 at the rate of the line, 0.6 to 0.85 where a
/// lane was stuck; four: 1.0 to 1.5, and 0.7 to 1.0.)
const STUCK: [f64; 4] = [0.85, 0.9, 0.95, 1.0];
/// A lane is stuck below this part of what the legs kept where a push found
/// none.
const NORMAL_PART: f64 = 0.8;
/// The window of a push, for one tick.
const PUSH: f64 = 3.0;
/// The window is the limit where the rate of a push rose by this, and that
/// took this share of what it put on the way (the rest became queue).
const PUSH_RISE: f64 = 1.06;
const PUSH_SHARE: f64 = 0.1;
const PUSH_GAIN_MAX: f64 = 1.3;
/// A push helped where the rate after it is this much of the one before.
const PUSH_LASTS: f64 = 1.05;
/// The path is the limit for sure where the round trip got this much longer
/// and the rate rose by less than that.
const PUSH_LONGER: f64 = 1.15;
const PUSH_SAME: f64 = 1.02;
/// The ticks between two pushes: the first, the most, the most while a lane
/// is stuck.
const PUSH_FIRST: u32 = 3;
const PUSH_MAX: u32 = 48;
const PUSH_STUCK: u32 = 6;
/// What the aim is over the path's round trip without load at most for its
/// wait, and where a push raised it (µs): a ping beside a transfer should
/// take no more than some 30 ms longer.
const OVER_MAX: f64 = 25_000.0;
/// How long an aim that a push raised holds, the first time and at most,
/// and its step down a tick after that.
const RAISED_FOR: (Duration, Duration) = (Duration::from_secs(60), Duration::from_secs(600));
const RAISED_STEP: f64 = 0.98;
/// A dip of the legs: this part of their window for one tick, where the
/// probes of [`SURE`] steady ticks took longer than the aim by [`DIP_OVER`]
/// of its queue ([`Peer::wants_dip`]). Their queue drains in it; its probes
/// after the first [`DIP_SKIP`] (which came while it drained) tell what the
/// line takes under load without it ([`Loaded`]).
const DIP: f64 = 0.5;
const DIP_OVER: f64 = 0.5;
const DIP_SKIP: usize = 2;
/// The queue was the legs' own where a dip took at least this part of what
/// the probes took beyond the round trip without load.
const DIP_FALL: f64 = 0.5;
/// A dip had less on the way than the line holds where what it took is this
/// much more than the round trip before times [`DIP`].
const DIP_CLEAR: f64 = 1.2;
/// The line takes longer under load than aimed at where a dip took longer than
/// the aim by this part of its queue. (What is just above it is the line's own
/// up and down: 76 and 75 ms in two dips, 13 s apart, where 74 were aimed at
/// took the aim to 100 ms for 23 s, and the ping to 106. An emulated busy cell
/// takes 20 ms more than the aim, give or take its ups and downs: with half of
/// the queue here its first transfers got 0.84 of the line, with this 0.89.)
const DIP_LONGER: f64 = 0.25;
/// A dip comes where the window went down to this part of what it was when
/// the probes went above the aim, and they stayed there (or where it may not
/// go down: [`Peer::short`]).
const DIP_CUT: f64 = 0.8;
/// A dip whose probes take this many times what they did before it tells not
/// whose queue that is ([`Peer::dipped`]).
const DIP_ROSE: f64 = 1.25;
/// Legs that carry this part of what they did before in a dip, while the
/// round trip falls to the second of [`ALONE`], fill the line alone. (After
/// a drop of an emulated line they carried 0.82 to 1.14 of it; beside
/// another's upload 0.3 to 0.8, or the round trip stayed.)
const DIP_ALONE: f64 = 0.8;
/// The ticks between two dips: after one that found the line slower under
/// load, and the most (after each that found the queue the legs' own, twice
/// as many).
const DIP_FIRST: u32 = 3;
const DIP_MAX: u32 = 60;
/// What the legs have on the way in a drain, as a part of what the path holds
/// without a queue. (In a dip they have all of that at most: half of the
/// window is more where they do not fill it. BBR keeps two to three times
/// what the path holds, and after a line fell from 300 to 50 Mbit/s half of
/// the window was four times that: nothing drained, and 35 of 39 dips took
/// the legs' own queue for the line under load. Less than all of it costs
/// rate in every dip.)
const DRAINS: f64 = 0.75;
/// What the legs deliver of what the line carries to the peer, at least (the
/// rest is what the lanes put around it).
const CARRIES: f64 = 0.9;
/// Where the legs fell below this part of their best, a dip asks at once
/// whose queue it is, however long ago the last one was. (A stuck lane
/// leaves them two thirds.)
const FELL: f64 = 0.5;
/// The line got slower where the legs deliver less than this part of what they
/// did: a tick of so much less than the ones before it, with a round trip over
/// the aim, begins them anew, and a dip that finds their own queue at so much
/// less than their best takes the window down at once ([`Peer::dipped`]).
/// Above it a lane may have got stuck: the push for that comes as ever. (On an
/// emulated line one took the rate from 45 to 38 and 33 Mbit/s, and the window
/// followed it.)
const SLOWER: f64 = 0.75;
/// A dip lasts this many ticks at most: what the legs wrote into a far larger
/// window than the dip's leaves at the rate of the line first (3 MB at 50
/// Mbit/s: half a second and more), and only the probes after it tell.
const DIP_TICKS: u8 = 3;
/// How often a dip checks the round trip of the line under load while the
/// aim stands on it, and how long it holds without one.
const DIP_CHECK: Duration = Duration::from_secs(60);
const LOADED_HOLD: Duration = Duration::from_secs(600);
/// What the aim is over the path's round trip without load at most where the
/// line takes longer under load ([`Loaded`]): a busy mobile cell took 45 ms
/// more under any load than without (122 against 77 in the median), and
/// legs without a cap 180 more.
const OVER_BUSY: f64 = 75_000.0;

/// How long the legs that begin together share the window alike until one
/// that had nothing to send leaves it to the others ([`Caps::share_again`]):
/// what a device asks for comes a round trip after its connection.
const SHARE_WAIT: Duration = Duration::from_millis(100);
/// What the legs of a tunnel with a send limit hold together at most
/// ([`Caps::set_limits`]): what leaves at its rate in this time and two
/// round trips. The limit paces what leaves, not what MPTCP gives a lane
/// before: 60 legs with their whole buffers had 3 MB on each lane that had
/// not left, the lanes of a connection came seconds apart, and at 98 Mbit/s
/// 51 to 56 arrived in order while the line was full; at 24.5 Mbit/s they
/// took up to 280 MB in their first second, more than a minute's worth.
/// (A leg keeps two thirds of its buffer full at least, the limit up to
/// 100 ms of packets with few of them.)
const LIMIT_HOLD: Duration = Duration::from_millis(500);
/// Legs that send nothing share that as if one in so many began to send,
/// but all of those that are open for less than [`LIMIT_YOUNG`]: a program
/// opens all its connections, then sends on all at once, within a tick.
/// (They have [`relay::LEG_CAP_MIN`] at least: a short answer on one of many
/// open connections is over before the next tick.)
const LIMIT_IDLE: usize = 4;
const LIMIT_YOUNG: Duration = Duration::from_secs(10);
/// What a leg that sends has of it at least (bytes as set). Less than
/// [`relay::LEG_CAP_MIN`]: 60 legs at 24.5 Mbit/s would hold 1.3 s of the
/// rate with that. MPTCP sends what is not acknowledged for some 300 ms
/// again over a lane that has nothing to send: 378 packets a second came
/// twice there, with this 73.
const LIMIT_LEAST: u32 = 8 << 10;
/// Where a tunnel carries this much of its send limit, or did within
/// [`LIMIT_HOLDS`], the limit holds its legs back: they have more in their
/// sockets and in the box than it lets out, and what they keep on the way
/// per byte of their window does not show. It stays as it was known. (No
/// probe sees what waits there. It counted as not kept: the window grew to
/// three to ten times what the rate needs, and where the line fell below the
/// limit a dip of such a window took nothing off the line, that counted as
/// another's upload, and the ping stayed. How long the packets wait in the
/// box does not tell it: in the lab less than 50 ms, the rest was in the
/// sockets.)
const LIMIT_NEAR: f64 = 0.8;
/// (One second may carry less, and each such would take the share down, with
/// none that brings it back.)
const LIMIT_HOLDS: Duration = Duration::from_secs(5);
/// The same where all that left the tunnel, whatever it was, is this much
/// of what the limit let out in that time ([`Caps::let_out`]). Beside a
/// stream the legs never carry [`LIMIT_NEAR`] of it: one connection beside
/// 40 Mbit/s of UDP at 98 Mbit/s had 4 MB in its socket within 3 s, the
/// push that asked for a stuck lane took two thirds of them back, what it
/// wrote once there was room again counted as a faster line, and after the
/// new start it had 31 Mbit/s for 10 s where it has 50.
const LIMIT_FULL: f64 = 0.9;
/// What 1 to 4 legs keep on the way per byte of buffer at least, for the
/// most they get there ([`Peer::top`]): four on real lines had 0.5 to 0.9.
const LIMIT_KEEPS: [f64; 4] = [0.8, 0.7, 0.6, 0.5];

/// Another's upload keeps a queue on the line where a dip leaves the probes
/// over the one without load by more than [`OVER_BUSY`], more than any aim:
/// the legs go without a cap then ([`Beside`]), with a window of this times
/// what they have on the way (it bounds them never, and a check does not
/// wait for megabytes to leave).
const OPEN: f64 = 3.0;
/// What is left of that window a tick later at least, and the window of a
/// transfer that begins there (bytes as set).
const OPEN_KEPT: f64 = 0.7;
const OPEN_FIRST: f64 = 1_048_576.0;
/// The ticks until the first check whether the other is there at all, and
/// between two later ones: where the legs got [`GAINED`] times what they had
/// under the cap it is, and the first is one of the later ones. Twice as
/// many after each in vain, [`BESIDE_MAX`] at most.
const BESIDE_FIRST: u32 = 8;
const BESIDE_NEXT: u32 = 15;
const BESIDE_MAX: u32 = 60;
const GAINED: f64 = 1.5;
/// How long no dip opens the legs on trial after one whose first check found
/// them alone ([`Peer::dipped`]).
const TRIAL_AGAIN: Duration = Duration::from_secs(60);
/// A trial needs a queue of more than this many times what the probes
/// without load spread: on an emulated cell (75 ms, a spread of 56) single
/// long waits took one leg from 35 to 12 Mbit/s, dips left 100 to 142 ms, and
/// the legs had no cap for a third of the time.
const TRIAL_WAIT: f64 = 2.0;
/// A check comes at once (but [`BESIDE_AGAIN`] ticks after the last, and an
/// eighth of those between two) where the round trip of two ticks falls to
/// this part of the longest lately (the second, [`LONGEST_KEPT`]), and what
/// the legs deliver, by the mean of the last ticks, is this many times that
/// (the first): the other ended. (Legs that had nearly all of the line get
/// no faster, ones that had little of its queue see it fall less; a loss of
/// the other alone takes a fifth off the round trip.)
const FREED: (f64, f64) = (1.4, 0.9);
const BESIDE_AGAIN: u32 = 4;
/// What is left of the longest round trip beside the other a tick later. (A
/// mean of the last ticks went down with the round trip itself, and one leg
/// stayed without a cap at 88 ms where 61 was aimed at.)
const LONGEST_KEPT: f64 = 0.98;
/// So many ticks after the legs got their cap back a fall of what they
/// deliver under this part of it, with a round trip over the aim, says that
/// the other was only pushed aside: no cap again, without a dip. (Four
/// legs left it a tenth of the line; it takes some seconds to come back.)
const FREE_TICKS: u32 = 30;
const FREE_FALL: f64 = 0.8;
/// A check leaves the legs this part of what they have on the way. Alone on
/// the line they still fill it: the round trip falls to this part of it at
/// least ([`ALONE`], the second), and they deliver as much as before (the
/// first). Beside another their rate falls, and its queue stays. (Where the
/// round trip is that of the line without a queue they are alone whatever
/// they deliver: BBR fell from 45 to 35 Mbit/s in a check at 36 ms.)
const CHECK: f64 = 0.5;
const ALONE: (f64, f64) = (0.85, 0.7);

/// A split as the caps see it: its id, its peer, its counts.
pub type Leg = (u64, Ipv4Addr, Arc<Counts>);

/// The queue allowance of `peer` (ms; 0: no cap): its own of `queues`,
/// else the box's `default`.
fn queue_of(queues: &BTreeMap<Ipv4Addr, u32>, default: u32, peer: Ipv4Addr) -> u32 {
    queues.get(&peer).copied().unwrap_or(default)
}

/// The least of what `rtts` (lane, µs) are above their lane's floor (µs):
/// the smoothed round trips of a leg read higher than a probe's (its
/// writer's bursts, acknowledgements that wait).
fn over(floor: &Floor, rtts: &[(u8, u32)]) -> Option<f64> {
    rtts.iter()
        .filter_map(|(lane, us)| floor.of(*lane).map(|f| us.saturating_sub(f)))
        .min()
        .map(f64::from)
}

/// What `legs` legs have on the way per byte of send buffer set, by
/// [`SHARES`].
fn usual(legs: usize) -> f64 {
    SHARES[legs.clamp(1, 4) - 1]
}

/// The cap of a leg that `cap` and `bound` leave it (0: none).
fn least(cap: Option<u32>, bound: Option<u32>) -> u32 {
    cap.into_iter().chain(bound).min().unwrap_or(0)
}

/// The mean of `rtts` without the least and the greatest of them, where
/// there are three at least.
fn middle(mut rtts: Vec<f64>) -> Option<f64> {
    rtts.sort_by(f64::total_cmp);
    match rtts.as_slice() {
        [_, middle @ .., _] if !middle.is_empty() => mean(middle.iter().copied()),
        all => mean(all.iter().copied()),
    }
}

fn mean(values: impl ExactSizeIterator<Item = f64>) -> Option<f64> {
    let n = values.len();
    (n > 0).then(|| values.sum::<f64>() / count(n))
}

/// The median of `values` (the upper of the two middle ones; infinite where
/// there are none).
fn median(values: impl Iterator<Item = f64>) -> f64 {
    let mut values: Vec<f64> = values.collect();
    values.sort_by(f64::total_cmp);
    values
        .get(values.len() / 2)
        .copied()
        .unwrap_or(f64::INFINITY)
}

/// On more lanes than there were the window follows the aim while they are
/// tried ([`crate::lanes::auto`]), between so many times what it was: what they
/// carry more has to fit in, and the queue is to be the one of a line that is
/// full. On the lanes there were, and where fewer are tried, it stays: it was
/// found with those. (Twice as large on both numbers it only waited on a line
/// without a limit per lane, and on one with a limit the round trip of the
/// lanes there were went from 71 to 110 ms. As large as it was on both, eight
/// lanes that carried twice as much as four took 7 ms over the aim, and four
/// stayed.)
const LANE_LEAST: f64 = 0.5;
const LANE_TRIAL: f64 = 2.0;
/// So many times what it was a leg has to have room for there, where its
/// window grew as much, else memory is the limit: a gain of 40 % still shows,
/// and from 10 % on more lanes stay.
const LANE_ROOM: f64 = 1.5;
/// Memory is the limit of a peer's legs where those it holds back carry at
/// least one part in so many. (Less makes no difference to what the lanes
/// carry: a sleeping console beside an upload sent 128 bytes in a second
/// from a buffer of 64 KiB, and no test of the lanes began.)
const SHORT_PART: u64 = 10;
/// A test of the lanes gives way where the round trip was too long in so many
/// ticks in a row, far too long in half as many ([`Peer::lateness`]).
const LATE_TICKS: u8 = 4;
/// Too long is so many times what the last [`TOOK`] ticks before the test took
/// (all but the longest tenth of them), on the number of lanes they had.
/// (By a round trip without load and what a busy line takes longer, no test
/// on a busy cell came to its end: one of 60 ms at rest took 146 in the
/// median of an upload.)
const LATE: f64 = 1.25;
const TOOK: usize = 30;
/// The caps try nothing once the last start, push, dip or drain is this long
/// ago.
const QUIET: Duration = Duration::from_secs(3);

/// What the legs of a peer did, for the law of its lanes.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Worked {
    /// How long data waited for them in all, since the peer is known (ns).
    pub backlog_ns: u64,
    /// Only legs had a backlog whose devices take nothing.
    pub held: bool,
    /// Legs that carry much of it ([`SHORT_PART`]) ran into a memory grant or
    /// the other end's window.
    pub memory_bound: bool,
    /// Last raw reply, separate from the smoothed RTT used for sizing.
    pub ping: Option<(Instant, Duration)>,
    /// The round trip the caps aim at (µs; `None`: there are none).
    pub aim_us: Option<u32>,
    /// The caps try another window, or did just now, or have to end a test
    /// of the lanes for the round trip.
    pub tries: bool,
    /// Another's upload fills the line beside them: more lanes would only
    /// take more of what is its own.
    pub beside: bool,
}

/// What the status shows of a peer's caps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct View {
    /// The send buffers of its legs together (as set).
    pub cap: u64,
    /// What the legs deliver (bytes per second): the mean of the last
    /// ticks, else the best of the last transfer.
    pub rate: u64,
    /// The round trip floor (µs).
    pub rtt_us: u32,
    /// The round trip aimed at (µs).
    pub aim_us: u32,
}

/// The cap of a leg into its counts, and how much of it the leg has to have
/// room for: all of it, but where that `grown` times larger for a test of
/// more lanes ([`LANE_ROOM`]).
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn give(counts: &Counts, cap: u32, grown: f64) {
    let needs = (f64::from(cap) * (LANE_ROOM / grown).min(1.0)) as u32;
    counts.needs.store(needs, Ordering::Relaxed);
    counts.cap.store(cap, Ordering::Relaxed);
}

/// What the legs of a peer sent in a tick: those with a backlog that memory
/// held back (a grant, or the other end's window), and the others.
#[derive(Debug, Default)]
struct Short {
    held: u64,
    rest: u64,
    /// One of either had a backlog.
    waits: [bool; 2],
}

impl Short {
    /// One more leg, `marked` where it had less room than its cap. (One
    /// without a backlog had enough.)
    fn add(&mut self, marked: bool, d: &Moved) {
        let busy = d.ns >= ns(BUSY_MIN);
        let sum = if marked && busy {
            &mut self.held
        } else {
            &mut self.rest
        };
        *sum = sum.saturating_add(d.out);
        self.waits[usize::from(marked)] |= busy;
    }

    /// Memory is what limits them together: those it holds back carry much
    /// of it, or only they had a backlog.
    fn limits(&self) -> bool {
        let [rest, held] = self.waits;
        held && (!rest
            || self.held.saturating_mul(SHORT_PART) >= self.held.saturating_add(self.rest))
    }
}

/// The caps of a run.
#[derive(Debug)]
pub struct Caps {
    /// q of the box (ms; 0: no cap): that of a peer without one of its own.
    queue_ms: u32,
    /// The peers' own q (ms; 0: no cap), by their tunnels' `relay_queue`.
    queues: BTreeMap<Ipv4Addr, u32>,
    /// The send limits of the peers' tunnels now (bits/s;
    /// [`Self::set_limits`]), and the legs that sent in the last tick.
    limits: BTreeMap<Ipv4Addr, u64>,
    sending: BTreeSet<u64>,
    /// From when on the probes without load count to those wanted
    /// ([`IDLE_FROM`]).
    from: Instant,
    /// What those limits let out: their counters at the last tick, and what
    /// they counted up to it since the one before ([`Self::let_out`]).
    counted: BTreeMap<Ipv4Addr, Passed>,
    passed: BTreeMap<Ipv4Addr, Passed>,
    /// When a tick saw each split first.
    began: HashMap<u64, Instant>,
    /// The legs' buffer as set: the most a cap gives.
    max: u32,
    peers: BTreeMap<Ipv4Addr, Peer>,
    /// Per split: what it moved by the last tick.
    seen: HashMap<u64, Moved>,
    /// Per split: what it moved by the last probe of its peer.
    sampled: HashMap<u64, Moved>,
    /// Per split: the ticks in a row in which its device held it
    /// ([`HELD_TICKS`]).
    held: HashMap<u64, u8>,
    /// What the subflows of each peer carried on the line since the last
    /// tick (sent and acknowledged, received), for the next one; none where
    /// they were not read (then what the splits moved stands for it).
    wire: Option<BTreeMap<Ipv4Addr, [u64; 2]>>,
    /// The last tick.
    at: Option<Instant>,
    /// Where what the caps learned is kept over a restart.
    keep: Option<Keep>,
}

/// The file of what the caps learned of each peer, when it was written
/// last, whether something new waits for it, and the thread that writes it
/// (an SD card can take a second).
#[derive(Debug)]
struct Keep {
    path: PathBuf,
    at: Option<Instant>,
    due: bool,
    writing: Option<JoinHandle<()>>,
}

/// What the file keeps of a peer: the window of its last transfer (bytes as
/// set) for its number of legs, what they have on the way per byte set
/// ([`SHARES`]), and when (s since 1970).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Kept {
    window: f64,
    legs: usize,
    #[serde(default)]
    shares: Option<[f64; 4]>,
    t: f64,
}

/// The time of the wall clock (s since 1970).
fn unix_now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

/// What a split moved so far.
#[derive(Debug, Default, Clone, Copy)]
struct Moved {
    /// Its backlog (ns, and the bytes its leg took meanwhile).
    ns: u64,
    bytes: u64,
    /// All it moved to the peer and back.
    out: u64,
    back: u64,
}

impl Moved {
    fn of(counts: &Counts) -> Self {
        Self {
            ns: counts.backlog_ns.load(Ordering::Relaxed),
            bytes: counts.backlog_bytes.load(Ordering::Relaxed),
            out: counts.out.load(Ordering::Relaxed),
            back: counts.back.load(Ordering::Relaxed),
        }
    }

    fn since(self, before: Self) -> Self {
        Self {
            ns: self.ns.saturating_sub(before.ns),
            bytes: self.bytes.saturating_sub(before.bytes),
            out: self.out.saturating_sub(before.out),
            back: self.back.saturating_sub(before.back),
        }
    }
}

/// What the splits of a peer moved since the last look.
#[derive(Debug, Default, Clone, Copy)]
struct Load {
    /// What their legs took while backlogged, over the longest backlog (ns).
    bytes: u64,
    ns: u64,
    /// The busy legs ([`BUSY_MIN`] of a tick), and those their devices hold.
    busy: usize,
    held: usize,
    /// All they moved to the peer and back.
    out: u64,
    back: u64,
}

impl Load {
    /// The rate of the legs while they were the limit (bytes per second).
    #[allow(clippy::cast_precision_loss)]
    fn rate(&self) -> f64 {
        if self.ns == 0 {
            return 0.0;
        }
        self.bytes as f64 * 1e9 / self.ns as f64
    }
}

/// A count as a number to reckon with.
fn count(n: usize) -> f64 {
    u32::try_from(n).map_or(f64::INFINITY, f64::from)
}

/// `d` in ns.
fn ns(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

/// The ticks of a dip to `part` of a window whose bytes take `takes` (s),
/// where a probe takes `rtt` (µs): the probes after the first [`DIP_SKIP`]
/// of the last one were sent once what the legs wrote before had left. (A
/// probe is told of when its answer comes: 112 ms were the queue of a second
/// before, where the line was empty at 60, and counted as another's.)
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn drains(takes: f64, part: f64, rtt: f64) -> u8 {
    let first = DIP_SKIP as f64 / 5.0;
    let more = (takes * (1.0 - part) + rtt / 1e6 - first).max(0.0).ceil();
    (1.0 + more).min(f64::from(DIP_TICKS)) as u8
}

/// The mean of `ticks`; none without any.
fn mean_of(ticks: &[Tick]) -> Option<Tick> {
    Some(Tick {
        rate: mean(ticks.iter().map(|t| t.rate)).filter(|r| *r > 0.0)?,
        rtt: mean(ticks.iter().map(|t| t.rtt)).filter(|r| *r > 0.0)?,
        least: ticks.iter().map(|t| t.least).min_by(f64::total_cmp)?,
        share: mean(ticks.iter().map(|t| t.share))?,
        wire: mean(ticks.iter().map(|t| t.wire))?,
    })
}

/// What the legs of a peer did in a tick.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Tick {
    /// Bytes per second.
    rate: f64,
    /// The round trip (µs), and the least of its probes.
    rtt: f64,
    least: f64,
    /// What was on the way per byte of the window.
    share: f64,
    /// What the subflows delivered (bytes per second): in a tick whose
    /// buffers got smaller the legs take nothing for a while.
    wire: f64,
}

/// What the legs of a peer do now.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// A first transfer: the window grows with every probe.
    #[default]
    Start,
    /// The window follows the round trip.
    Steady,
    /// The tick after another window: what was on the way beyond it leaves,
    /// or a larger one fills.
    Settle,
    /// A push: a larger window for a tick.
    Push,
    /// A dip: a smaller window for a tick ([`DIP`]).
    Dip,
    /// The legs drain.
    Drain,
}

/// A push of the legs: the round trip aimed at (µs), and what they delivered
/// before and with it.
#[derive(Debug, Clone, Copy)]
struct Push {
    aim: f64,
    before: Tick,
    with: Option<Tick>,
    /// It only asks, at a send limit: the legs carry what they did.
    asks: bool,
}

/// An aim that a push raised (µs), until when it holds, and for how long
/// the next one will.
#[derive(Debug, Clone, Copy)]
struct Raised {
    aim: f64,
    until: Instant,
    hold: Duration,
}

/// The round trip of the line under load without the legs' queue (µs), as
/// dips found it, and when the last one did ([`DIP_CHECK`],
/// [`LOADED_HOLD`]). On a busy mobile cell every packet takes longer while
/// the legs send at all (the cell's grants, others' traffic): the probes took
/// 110 to 140 ms beside one leg whose window was a quarter less than what
/// the line carried, 77 in the median without load; the aim of 102 kept the
/// window going down, and the rate with it, without the round trip.
#[derive(Debug, Clone, Copy)]
struct Loaded {
    rtt: f64,
    at: Instant,
}

/// Another's upload fills the line: the legs have no cap. Its queue stays
/// whatever they do, and their part of the line is their part of the queue:
/// on an emulated line of 50 Mbit/s beside one upload of CUBIC the window went
/// down to nothing for an aim that could not be reached (2 to 3 Mbit/s, where
/// legs without a cap got 21), and the ping stayed at 200 ms.
#[derive(Debug, Clone, Copy)]
struct Beside {
    /// The ticks until the next check, between two, and since the last.
    next: u32,
    every: u32,
    since: u32,
    /// What the legs delivered under the cap beside it (0: not known).
    under: f64,
    /// What the legs delivered over the last ticks (each an eighth), and the
    /// longest round trip lately ([`LONGEST_KEPT`]).
    wire: f64,
    rtt: f64,
}

/// The legs have their cap again after another's upload: the ticks in which
/// it may come back ([`FREE_TICKS`]), what they delivered in the check that
/// found them alone, and the ticks until the next check where it was not
/// gone.
#[derive(Debug, Clone, Copy)]
struct Freed {
    left: u32,
    wire: f64,
    every: u32,
}

/// What is known of one leg, and of several: one connection may reach less,
/// and needs a longer queue.
#[derive(Debug, Default, Clone, Copy)]
struct Known {
    /// The best mean rate of [`STEADY`] ticks lately ([`BEST_KEPT`]).
    best: Option<f64>,
    raised: Option<Raised>,
}

#[derive(Debug, Default)]
struct Peer {
    floor: Floor,
    idle: Idle,
    phase: Phase,
    /// The window (bytes as set, all legs together), for `legs` busy ones;
    /// none before the first transfer.
    window: Option<f64>,
    legs: usize,
    /// What the legs have on the way per byte set, by their number
    /// ([`SHARES`]).
    shares: Option<[f64; 4]>,
    /// The window of the last transfer and its legs, where it was
    /// forgotten ([`SEED_HOLD`]), and until when it holds.
    seed: Option<(f64, usize, Instant)>,
    /// What legs kept per byte where a push found no lane stuck, by their
    /// number ([`Peer::stuck_share`]).
    normal: [Option<f64>; 4],
    /// The window of the transfers before that this start began from, and
    /// its legs: it grows no further.
    seeded: Option<(f64, usize)>,
    /// Its busy legs at the last tick.
    busy: usize,
    /// Its legs that had a backlog in the last tick (also those whose
    /// device or buffer took nothing), the others that are open for less
    /// than [`LIMIT_YOUNG`], and the rest, capped or not ([`Caps::bound`]).
    open: [usize; 3],
    /// The counts of its splits that began since the last tick.
    fresh: Vec<Arc<Counts>>,
    /// Their shares are looked at again from then on until the next tick
    /// ([`Caps::share_again`]; none: nobody looks).
    look: Option<Instant>,
    /// Those of them that had nothing to send have the least
    /// ([`Self::idle`]).
    apart: bool,
    /// The round trips of the probes since the last tick (µs), and when one
    /// was answered last.
    rtts: Vec<f64>,
    answered: Option<Instant>,
    /// Its last steady ticks, [`STEADY`] at most.
    ticks: VecDeque<Tick>,
    /// The push whose outcome is not known yet.
    push: Option<Push>,
    /// What the legs did before the dip that runs ([`DIP`]), what the
    /// probes of the last tick took after its first ones (µs), the ticks
    /// until the next dip and between two.
    dip: Option<Tick>,
    late: Option<f64>,
    /// The least of those.
    late_least: f64,
    /// What the legs may have in that dip, as a part of their window
    /// ([`DIP`], [`Peer::sized`]).
    dip_part: f64,
    /// Its ticks left ([`DIP_TICKS`]).
    dip_ticks: u8,
    /// What the legs did before the last dip or push, and what dips had found
    /// of the line under load then: the first steady tick after it is
    /// compared with that ([`Peer::steer`]).
    prior: Option<(Tick, Option<Loaded>)>,
    /// What the legs carried in the last tick before the dip that runs.
    dip_last: f64,
    /// A dip told whose queue it is since the round trip went over the aim,
    /// or the rate fell ([`SLOWER`]): pushes come again.
    asked: bool,
    /// A dip took the line for slower where a stuck lane may have been it
    /// ([`FELL`]): a push checks that once.
    check: bool,
    /// The window when the probes went above the aim by half its queue,
    /// whether the last dip told too little, and whether the one that runs
    /// is the one after such.
    above: Option<f64>,
    again: bool,
    retry: bool,
    next_dip: u32,
    dip_every: u32,
    /// The round trip of the line under load, where a dip found it longer
    /// than without load (it holds over transfers, as the probes do).
    loaded: Option<Loaded>,
    /// What the last dip (or start) found it to take, and none has denied or
    /// confirmed since ([`Peer::takes`]).
    doubt: Option<Loaded>,
    /// Another's upload beside the legs, and whether the dip that runs
    /// checks for it.
    beside: Option<Beside>,
    freed: Option<Freed>,
    /// Until when no dip opens them on trial ([`TRIAL_AGAIN`]).
    tried: Option<Instant>,
    /// How often the congestion control of the legs was to begin anew
    /// ([`Counts::anew`]).
    anew: u32,
    /// The best rate is that of the line before it got faster: no steady
    /// ticks have told the one of now yet.
    outdated: bool,
    /// Of one leg, and of more.
    known: [Known; 2],
    /// The last probes while the legs were busy ([`RECENT`]), the oldest
    /// first; that the start of a first transfer is over, and its window
    /// was not corrected yet.
    recent: VecDeque<(f64, f64)>,
    first: bool,
    /// When the start's first probe came while the legs were busy
    /// ([`START_BLIND`]) and the window then; the most they had on the way
    /// per byte of window in that time and after it, by a probe below the
    /// aim.
    blind: Option<(Instant, f64)>,
    most: [f64; 2],
    /// The probes of that first time ([`RECENT_GROW`]).
    early: VecDeque<(f64, f64)>,
    /// When the tunnel last carried what its send limit lets out
    /// ([`LIMIT_NEAR`], [`LIMIT_FULL`]), and that limit (bytes per second;
    /// 0: it has none).
    at_limit: Option<Instant>,
    lets_out: f64,
    /// The window grows by the pushes at a send limit, since one freed a
    /// lane.
    growing: bool,
    /// The steady ticks until the start's try may come once more, and how
    /// many they were after the last one ([`Peer::tries`]).
    tries: (u32, u32),
    /// The start tries a larger window ([`WIDER`]): the round trip and the
    /// rate before it, and the probes left that still saw the smaller one.
    wider: Option<(f64, f64, usize)>,
    /// The ticks of that start in which the window was the limit.
    started: usize,
    /// The ticks until the next push, the interval of the pushes, and those
    /// in a row that found the path the limit.
    next_push: u32,
    interval: u32,
    full: u8,
    /// Its last busy tick.
    used: Option<Instant>,
    /// When the log said its caps last.
    told: Option<Instant>,
    /// How long data waited for its legs in all (ns), whether only legs
    /// had a backlog in the last tick that their devices hold, and when the
    /// caps tried another window last.
    waited: u64,
    only_held: bool,
    memory_bound: bool,
    varied: Option<Instant>,
    /// What a test of its lanes needs, the number of lanes it had without one
    /// last ([`Caps::set_lanes`]), whether a dip or a push came since it
    /// asked, and for how long its round trip was too long ([`LATE_TICKS`]).
    test: Option<Needs>,
    lanes: u8,
    had_turn: bool,
    too_late: u8,
    /// Whether they are on that number now, that they just went to a larger
    /// one, and how many times the window it was they have there
    /// ([`LANE_TRIAL`]).
    usual: bool,
    turned: bool,
    grown: f64,
    /// The round trips (µs) of the last [`TOOK`] ticks under load before it.
    took: VecDeque<f64>,
}

/// The round trips of the daemon's probes of a peer while the relay moved
/// nothing to it: what a packet takes on the path without its load.
#[derive(Debug, Default)]
struct Idle {
    /// The last of them (µs), the oldest first.
    rtts: VecDeque<u32>,
    /// How many of them came from [`IDLE_FROM`] on, those dropped since too.
    told: usize,
    /// Those while no leg to the peer was busy, but its splits moved more
    /// than next to nothing (a stream beside, the peer's transfer): they
    /// tell the path where too few of the others do. (After a start beside
    /// a stream that never stops there are none of the others until a
    /// transfer told what the line carries.)
    guess: VecDeque<u32>,
    /// When the last probe seen was answered.
    at: Option<Instant>,
    /// Since when the splits of the peer move next to nothing, and since
    /// when none of its legs is busy.
    since: Option<Instant>,
    calm: Option<Instant>,
    /// The most they moved in a tick lately, to the peer and back
    /// ([`PEAK_KEPT`]).
    peak: [f64; 2],
    /// The last two probes while no leg was busy (when, µs).
    lately: [Option<(Instant, f64)>; 2],
}

impl Idle {
    /// A tick in which the peer's subflows carried `bytes` on the line to
    /// it and back (and one of its legs was `busy`: none is idle then).
    /// (What came back is measured by the most of either way: the peer may
    /// never have sent a transfer, and what its legs keep on the way is
    /// bounded by its own cap. At worst the round trip without load reads
    /// longer, and the legs keep more queue. What the line carried, not what
    /// went into the legs' buffers: legs without a cap took 30 MB in the
    /// first second of an upload over a line of 60 Mbit/s, a quarter of that
    /// was more than a whole transfer with the cap moved, and the probes
    /// beside it counted as ones without load.)
    #[allow(clippy::cast_precision_loss)]
    fn moved(&mut self, now: Instant, bytes: [u64; 2], busy: bool) {
        let [out, back] = bytes.map(|b| b as f64);
        let [to, from] = self.peak;
        let little = |bytes: f64, peak: f64| bytes <= (peak * IDLE_PART).max(IDLE_BYTES as f64);
        self.peak = [(to * PEAK_KEPT).max(out), (from * PEAK_KEPT).max(back)];
        if busy {
            self.busy();
            return;
        }
        self.calm.get_or_insert(now);
        if little(out, to) && little(back, to.max(from)) {
            self.since.get_or_insert(now);
        } else {
            self.since = None;
        }
    }

    /// A leg is busy: no path without load from here on.
    fn busy(&mut self) {
        self.calm = None;
        self.since = None;
    }

    /// The last probe answered (when, its round trip): it counts once, where
    /// the path was without load before it (or no leg was busy).
    /// It counts to those wanted `from` then on.
    fn probed(&mut self, at: Instant, rtt: Duration, from: Instant) {
        if self.at.is_some_and(|last| at <= last) {
            return;
        }
        self.at = Some(at);
        let sent = at.checked_sub(rtt).unwrap_or(at);
        let after = |since: Option<Instant>| since.is_some_and(|s| sent >= s + IDLE_AFTER);
        if after(self.calm) {
            self.lately = [self.lately[1], Some((at, rtt.as_secs_f64() * 1e6))];
        }
        let rtts = if after(self.since) {
            self.told += usize::from(at >= from);
            &mut self.rtts
        } else if after(self.calm) {
            &mut self.guess
        } else {
            return;
        };
        if rtts.len() >= IDLE_KEPT {
            rtts.pop_front();
        }
        rtts.push_back(u32::try_from(rtt.as_micros()).unwrap_or(u32::MAX));
    }

    /// The round trip of the path without load (µs): the median of the
    /// probes, and its wait: what is between a tenth of them and nine tenths.
    /// At most [`WAIT_MAX`] or once more `least` over that (the lowest round
    /// trip known; more is another's queue). Those while no leg was busy
    /// where too few of them, none where too few of those.
    fn rtt(&self, least: Option<f64>) -> Option<(f64, f64)> {
        let rtts = [&self.rtts, &self.guess]
            .into_iter()
            .find(|r| r.len() >= IDLE_MIN)?;
        let mut rtts: Vec<u32> = rtts.iter().copied().collect();
        rtts.sort_unstable();
        let at = |tenths: usize| f64::from(rtts[rtts.len() * tenths / 10]);
        let least = least.map_or(at(0), |l| l.min(at(0)));
        let most = least + least.max(WAIT_MAX);
        Some((at(5).min(most), at(9).min(most) - at(1).min(most)))
    }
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

    /// R: the lowest floor of the lanes that count.
    fn rtt(&self) -> Option<u32> {
        self.counted().into_iter().filter_map(|l| self.of(l)).min()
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
}

/// Whether a leg had something to send that waited for room.
fn waited(counts: &Counts) -> bool {
    counts.backlog_ns.load(Ordering::Relaxed) > 0
}

impl Peer {
    /// How many of the legs that began since the last tick share the window.
    fn sharing(&self) -> usize {
        self.fresh.len() - self.idle().count()
    }

    /// Those of them that had nothing to send and leave it to the others
    /// ([`Caps::share_again`]).
    fn idle(&self) -> impl Iterator<Item = &Arc<Counts>> {
        self.fresh.iter().filter(|c| self.apart && !waited(c))
    }

    /// What `legs` legs have on the way per byte of send buffer set.
    fn share(&self, legs: usize) -> f64 {
        self.shares
            .map_or(usual(legs), |shares| shares[legs.clamp(1, 4) - 1])
    }

    /// The window for `legs` legs: the one it has, converted where it is
    /// for another number.
    fn window(&self, legs: usize) -> Option<f64> {
        self.window
            .map(|w| w * self.share(self.legs) / self.share(legs))
    }

    /// The window a first transfer of `legs` legs starts with: [`START`],
    /// or [`SEED_PART`] of the last one where it is known
    /// ([`SEED_HOLD`]).
    fn first_window(&mut self, now: Instant, legs: usize) -> f64 {
        self.seeded = self
            .seed
            .filter(|(.., until)| now < *until)
            .map(|(w, n, _)| (w, n));
        let seed = self.seeded.map_or(0.0, |(w, n)| {
            w * self.share(n) / self.share(legs) * SEED_PART
        });
        f64::from(START).max(seed)
    }

    /// What the file keeps of it ([`Caps::keep_in`]): the window of its
    /// last transfer, else the seed.
    fn kept(&self, now: Instant) -> Option<Kept> {
        let (window, legs, left) = match (self.window, self.seed) {
            (Some(w), _) => (w, self.legs, SEED_HOLD),
            (None, Some((w, n, until))) => (w, n, until.saturating_duration_since(now)),
            (None, None) => return None,
        };
        Some(Kept {
            window,
            legs,
            shares: self.shares,
            t: unix_now() - (SEED_HOLD - left).as_secs_f64(),
        })
    }

    /// The lowest round trip of the path known (µs).
    fn least(&self) -> Option<f64> {
        self.floor.rtt().map(f64::from)
    }

    /// The round trip of the path without load and its wait (µs): those of
    /// the probes ([`Idle::rtt`]), else the floor of the subflows.
    fn unloaded(&self) -> Option<(f64, f64)> {
        let least = self.least();
        self.idle.rtt(least).or(least.map(|l| (l, 0.0)))
    }

    /// What is known of `legs` legs.
    fn known(&self, legs: usize) -> &Known {
        &self.known[usize::from(legs > 1)]
    }

    /// The round trip aimed at for `legs` legs (µs), with the queue allowance
    /// `queue_ms`.
    fn aim(&self, legs: usize, queue_ms: u32) -> Option<f64> {
        let (unloaded, queue) = self.allowance(legs, queue_ms)?;
        let raised = self.known(legs).raised.map_or(0.0, |r| r.aim);
        // (Where the line takes longer under load, the same queue over
        // that.)
        let loaded = self
            .loaded
            .map_or(0.0, |l| (l.rtt + queue).min(unloaded + OVER_BUSY));
        Some((unloaded + queue).max(raised).max(loaded))
    }

    /// The round trip of the path without load and the queue the legs may
    /// keep over it, for `legs` legs with the allowance `queue_ms` (µs).
    fn allowance(&self, legs: usize, queue_ms: u32) -> Option<(f64, f64)> {
        let (unloaded, wait) = self.unloaded()?;
        let least = self.least().unwrap_or(unloaded);
        let queue = f64::from(queue_ms) * 1000.0;
        let queue = (queue + wait).min(OVER_MAX).max(queue);
        let swing = least * SWING[legs.clamp(1, 4) - 1];
        // (On a long path its quarter at least.)
        let swing = swing.min(OVER_MAX.max(least / 4.0));
        Some((unloaded, queue.max(swing)))
    }

    /// What the probes take where the legs keep no queue (µs): the round
    /// trip without load, or that of the line under load where it is
    /// longer; `aim` at most.
    fn base(&self, aim: f64) -> f64 {
        self.unloaded()
            .map_or(aim, |u| u.0.max(self.loaded.map_or(0.0, |l| l.rtt)))
            .min(aim)
    }

    /// The round trip of the last tick (µs): the probes', else (none was
    /// answered for a while) that of the subflows that send.
    fn seen(&mut self, now: Instant, smoothed: Option<f64>) -> Option<(f64, f64)> {
        let rtts = std::mem::take(&mut self.rtts);
        let late = rtts.get(DIP_SKIP..).filter(|late| !late.is_empty());
        self.late = late.map(|late| median(late.iter().copied()));
        self.late_least = late
            .and_then(|late| late.iter().copied().min_by(f64::total_cmp))
            .unwrap_or(0.0);
        let least = rtts.iter().copied().min_by(f64::total_cmp);
        if let Some(seen) = middle(rtts).zip(least) {
            self.answered = Some(now);
            return Some(seen);
        }
        let since = *self.answered.get_or_insert(now);
        if now.saturating_duration_since(since) < SILENT {
            return None;
        }
        let seen = smoothed
            .zip(self.least())
            .map(|(over, least)| over + least)?;
        Some((seen, seen))
    }

    /// What the last steady ticks delivered (bytes per second), where there
    /// are `n` at least.
    fn rate(&self, n: usize) -> Option<f64> {
        (self.ticks.len() >= n)
            .then(|| mean(self.ticks.iter().map(|t| t.rate)))
            .flatten()
    }

    /// What the legs delivered at the last probes (bytes per second).
    fn delivered(&self) -> f64 {
        mean(self.recent.iter().map(|(_, rate)| *rate)).unwrap_or(0.0)
    }

    /// A round trip of `rtt` under load where `aim` was aimed at may be the
    /// path's wait, not yet known ([`WIDER`]).
    fn may_wait(&self, rtt: f64, aim: f64) -> bool {
        let waits = self.unloaded().is_some_and(|(_, wait)| wait >= WIDER_WAIT);
        let over = aim + (aim - self.base(aim)) * WIDER_OVER;
        waits && self.loaded.is_none() && rtt >= over && rtt <= self.limit()
    }

    /// A dip (or a start) found that the line takes `rtt` (µs) under load.
    /// Once says little: the aim goes over it where the one before found that
    /// too, within [`DIP_CHECK`], by the less of both; whether it did. Where
    /// it did not the next dip comes after one tick over the aim. (On a
    /// real line of 60 to 70 Mbit/s up that moves all the time, 46 ms without
    /// load, 13 dips took 49 to 85 ms, three of them most of what the ticks
    /// before took. Each lifted the aim from 71 ms to 90 to 100, for the
    /// transfers after it too, and the ping beside them went from about 80 to
    /// 100; the dips after them took 49 to 68. On an emulated busy cell the
    /// first transfers learn its wait later by that: 0.89 of the line from
    /// their second 12 on, where one dip that lifts gave 0.95.)
    fn takes(&mut self, now: Instant, rtt: f64) -> bool {
        let recent = |l: &Loaded| now < l.at + DIP_CHECK;
        let before = self.doubt.replace(Loaded { rtt, at: now }).filter(recent);
        // (A check of one that holds confirms no more than that.)
        let Some(before) = before.or(self.loaded) else {
            return false;
        };
        // (What was found before counts half.)
        let rtt = rtt.min(before.rtt);
        let rtt = self.loaded.map_or(rtt, |l| (l.rtt + rtt) / 2.0);
        self.loaded = Some(Loaded { rtt, at: now });
        true
    }

    /// The start of a first transfer is over.
    fn begun(&mut self) {
        self.seeded = None;
        self.phase = Phase::Settle;
        self.first = true;
        self.started = 0;
        self.blind = None;
        self.untried();
        self.most = [0.0; 2];
        self.early.clear();
    }

    /// After a steady tick: the start's try with a larger window once more
    /// ([`TRIES`]). The rate it brings tells, not the round trip.
    fn tries(&mut self, now: Instant, aim: f64) {
        self.tries.0 = self.tries.0.saturating_sub(1);
        let n = self.ticks.len();
        let last = mean_of(&self.ticks.make_contiguous()[n.saturating_sub(SURE)..]);
        let small = self.window.filter(|w| *w <= f64::from(START));
        let (Some(window), Some(last)) = (small, last) else {
            return;
        };
        if n < SURE
            || self.tries.0 > 0
            || self.phase != Phase::Steady
            || self.push.is_some()
            || !self.may_wait(last.rtt, aim)
        {
            return;
        }
        let every = (self.tries.1 * 2).clamp(TRIES.0, TRIES.1);
        self.tries = (every, every);
        self.wider = Some((last.rtt, last.rate, DIP_SKIP));
        self.window = Some(window * WIDER);
        self.phase = Phase::Start;
        self.started = 0;
        // (Its first seconds are over.)
        self.blind = now.checked_sub(START_BLIND).map(|at| (at, window));
        self.recent.clear();
        self.ticks.clear();
    }

    /// The start has no larger window on trial ([`WIDER`]) any more: one that
    /// told nothing yet goes back. (A start ended in the middle of one, by its
    /// ticks: the legs kept 764 KB instead of 510 on a line that moves, 100 ms
    /// where 73 were aimed at, and the best rate with it.)
    fn untried(&mut self) {
        if self.wider.take().is_some() {
            self.window = self.window.map(|w| w / WIDER);
        }
    }

    /// `rate` (bytes per second) is that of a line that got faster
    /// ([`FASTER`]). Where the last steady ticks are too few the best rate
    /// tells, unless it is that of the line before. (A line that went from 50
    /// to 300 Mbit/s in the second of a push was missed: one connection
    /// stayed at 200 for 20 s. With the best of the line before, one step was
    /// up to five new starts.)
    fn got_faster(&self, rate: f64) -> bool {
        self.rate(SURE)
            .or(self.known(self.legs).best.filter(|_| !self.outdated))
            .is_some_and(|was| was > 0.0 && rate > was * FASTER)
    }

    /// The line got faster: the window begins a new start from what it is
    /// now, and the congestion control of the legs begins anew with it. (By
    /// [`RAMP_MAX`] a probe the window took 2 s and more from 50 to 300
    /// Mbit/s. The scheduler of MPTCP hands a lane a chunk of 64 KB and the
    /// next once that has left: while the window grew, the lanes that were
    /// the faster ones took all of it, and the others stayed at 2 to 5 Mbit/s
    /// for up to half a minute, with the connection waiting for them in
    /// order. BBR anew alone did not help them.)
    fn faster(&mut self) {
        self.phase = Phase::Start;
        self.started = 0;
        self.blind = None;
        self.wider = None;
        self.most = [0.0; 2];
        self.early.clear();
        self.recent.clear();
        self.ticks.clear();
        self.end_push();
        self.above = None;
        // (What they had beside another's upload was the line before: back at
        // it, a fall looked like the other's return, with no check for 30 s.)
        self.freed = None;
        self.outdated = true;
        self.anew = self.anew.wrapping_add(1);
    }

    /// With `share` of the window on the way a lane is stuck ([`STUCK`]).
    fn stuck(&self, share: f64) -> bool {
        share < self.stuck_share()
    }

    /// The share below which a lane is stuck: [`STUCK`], or less where a
    /// push found none with less ([`NORMAL_PART`] of that): four legs on a
    /// real line kept 0.5 to 0.9 per byte at the rate of the line.
    fn stuck_share(&self) -> f64 {
        let n = self.legs.clamp(1, 4);
        let normal = self.normal[n - 1].map_or(f64::INFINITY, |s| s * NORMAL_PART);
        STUCK[n - 1].min(normal)
    }

    /// The legs deliver less than they did lately.
    fn short(&self) -> bool {
        let Some(best) = self.known(self.legs).best else {
            return false;
        };
        self.rate(SURE).is_some_and(|rate| rate < best * SHORT)
            || self.ticks.back().is_some_and(|t| t.rate < best * LOW)
    }

    /// A busy tick: what its legs delivered and the round trip, `full`
    /// where they were backlogged most of it.
    fn steer(&mut self, now: Instant, tick: Tick, full: bool, queue_ms: u32, peer: Ipv4Addr) {
        let Some(aim) = self.aim(self.legs, queue_ms) else {
            return;
        };
        if self.beside.is_some() && self.phase != Phase::Dip {
            self.compete(tick, full);
            return;
        }
        if self.back_again(tick, aim, peer) {
            return;
        }
        // (The line got faster: what it carries tells the best until steady
        // ticks do. With that of the line before, one that went from 50 to
        // 300 Mbit/s and back within 10 s did not look slower, and its queue
        // stayed for half a minute.)
        if self.outdated && !matches!(self.phase, Phase::Dip | Phase::Push) {
            let best = &mut self.known[usize::from(self.legs > 1)].best;
            *best = Some(best.unwrap_or(0.0).max(tick.wire * CARRIES));
        }
        // (A test of the lanes waits for a quiet line: what can wait does,
        // but one dip where the round trip asks for it, or one push for a
        // lane that is stuck, and all of them where the round trip is long.
        // On a line with a limit per lane, whose queue no probe sees, all
        // lanes look stuck: a push in every five seconds.)
        let still = self.test.is_some() && self.lateness(tick.rtt, aim) == Some(0);
        match self.phase {
            // (Grown by the probes. A start that the LAN holds back goes on;
            // one that gets no longer round trip ends too: no probe is
            // answered, or a lane is stuck.)
            Phase::Start => {
                self.started += usize::from(full);
                // (A larger window on trial is told within two more.)
                let most = STEADY + 2 * usize::from(self.wider.is_some());
                if self.started >= most {
                    self.begun();
                }
            }
            Phase::Settle | Phase::Drain => self.phase = Phase::Steady,
            Phase::Dip if self.dip_ticks > 1 => self.dip_ticks -= 1,
            Phase::Dip => {
                self.phase = Phase::Settle;
                if self.beside.is_some() {
                    self.checked(now, tick, queue_ms, peer);
                } else {
                    self.dipped(now, tick, queue_ms, peer);
                }
            }
            Phase::Push => {
                self.phase = Phase::Settle;
                // (What the legs took in it filled the larger window too,
                // also where they keep little of it on the way.)
                let share = self.share(self.legs).max(usual(self.legs));
                // (At a send limit the rate is that of the line.)
                let filled = if self.at_limit.is_some() {
                    0.0
                } else {
                    self.window.unwrap_or(0.0) * (PUSH - 1.0) * share
                };
                if let Some(push) = &mut self.push {
                    push.with = Some(Tick {
                        rate: (tick.rate - filled).max(0.0),
                        ..tick
                    });
                }
            }
            Phase::Steady => {
                // (After a dip or a push no tick is left to tell a fall: what
                // the legs did before it does. A line that got slower in the
                // second of a dip was taken for one that takes that long
                // under load, no other dip asked, and a push made its rate
                // the best: 200 ms for half a minute where 80 were aimed at.)
                let prior = self.prior.take().filter(|_| self.ticks.is_empty());
                let was = mean(self.ticks.iter().map(|t| t.rate));
                let was = was.or(prior.map(|(before, _)| before.rate));
                let mut aim = aim;
                if let Some((before, loaded)) = prior
                    && tick.wire < before.wire * FELL
                {
                    (self.loaded, self.doubt) = (loaded, None);
                    aim = self.aim(self.legs, queue_ms).unwrap_or(aim);
                }
                // (The first may be of both lines. Once there are two of the
                // slower one they stay, however uneven they are: one
                // connection's went from 60 to 40 Mbit/s and back, and the
                // dip came after 7 s.)
                let best = self.known(self.legs).best.unwrap_or(0.0);
                let was = was.filter(|was| self.ticks.len() < 2 || *was >= best * FELL);
                if tick.rtt > aim && was.is_some_and(|was| tick.rate < was * SLOWER) {
                    self.ticks.clear();
                    self.asked = false;
                }
                if self.ticks.len() >= STEADY {
                    self.ticks.pop_front();
                }
                self.ticks.push_back(tick);
                self.next_dip = self.next_dip.saturating_sub(1);
                let (over, first, window) = (self.over(aim), self.first, self.window);
                if over == Some(false) {
                    self.asked = false;
                }
                let n = self.ticks.len();
                let before = mean_of(&self.ticks.make_contiguous()[n.saturating_sub(SURE)..]);
                // (Every probe took longer than any aim: whose queue that is
                // a dip asks at once.)
                let far = tick.least > self.limit() && !self.asked;
                // (What the last dip found the next one confirms or denies:
                // one tick over the aim is enough for it. With [`SURE`] ticks
                // and a push before it, it came 13 s later.)
                let soon = self.again
                    && self.doubt.is_some()
                    && self.ticks.len() < SURE
                    && tick.rtt > aim + (aim - self.base(aim)) * DIP_OVER;
                self.steady(now, tick, (aim, over), full, still, peer);
                if self.phase == Phase::Steady
                    && (self.wants_dip(now, over, first, full, window)
                        || (far || soon) && full && self.push.is_none())
                    && !(still && self.had_turn)
                {
                    self.had_turn = true;
                    self.dip = before;
                    self.prior = before.map(|b| (b, self.loaded));
                    self.dip_last = tick.wire;
                    (self.dip_part, self.dip_ticks) = before.map_or((DIP, 1), |b| self.sized(b));
                    self.ticks.clear();
                    self.above = None;
                    self.retry = std::mem::take(&mut self.again);
                    self.phase = Phase::Dip;
                } else if full && !still {
                    self.tries(now, aim);
                }
            }
        }
        // (Kept as long again as it held: one raised in that time holds
        // twice as long.)
        for known in &mut self.known {
            known.raised = known.raised.filter(|r| now < r.until + r.hold);
            if let Some(r) = &mut known.raised
                && now >= r.until
            {
                r.aim *= RAISED_STEP;
            }
        }
    }

    /// A steady tick that is no dip: the window's step, the outcome of a
    /// push, the best rate, the next push.
    /// (`over`: [`Self::over`] with this tick; `still`: a push waits, but
    /// the first for a lane that is stuck.)
    fn steady(
        &mut self,
        now: Instant,
        tick: Tick,
        (aim, over): (f64, Option<bool>),
        full: bool,
        still: bool,
        peer: Ipv4Addr,
    ) {
        let bucket = usize::from(self.legs > 1);
        self.follow(tick, aim, full);
        if self.ticks.len() >= SURE
            && let Some(push) = self.push.take()
        {
            self.judge(now, push, peer);
        }
        let rate = self.rate(STEADY);
        let best = &mut self.known[bucket].best;
        if self.outdated && rate.is_some() {
            self.outdated = false;
            *best = None;
        }
        *best = Some((best.unwrap_or(0.0) * BEST_KEPT).max(rate.unwrap_or(0.0)));
        self.next_push = self.next_push.saturating_sub(1);
        let low = rate
            .zip(*best)
            .is_some_and(|(rate, best)| rate < best * LOW);
        // (Where no probe told the wait of the path the aim may be
        // short of it: a push tells whether the window is the limit.)
        let unknown = self.idle.rtts.len() < IDLE_MIN;
        // (Where the rate fell and the round trip rose, a dip tells first
        // whose queue that is: a push would put three times the window on a
        // line that is full already.)
        let ask = over == Some(true) && !self.asked && !unknown && self.short();
        // (At a send limit the share does not tell that a lane is stuck: what
        // it has too little on the way waits in the sockets with the rest. A
        // push asks for one at once where the legs carry less on the line
        // than they did, and now and then whatever they carry: one that is
        // stuck from the start on never had more.)
        let held = self.at_limit.is_some();
        if (self.next_push == 0 || held && low)
            && full
            && !ask
            && self.ticks.len() >= STEADY
            && let Some(before) = mean_of(self.ticks.make_contiguous())
            && (low || unknown || self.check || held || self.stuck(before.share))
            && (!still || !self.had_turn && !held && self.stuck(before.share))
        {
            self.check = false;
            self.had_turn = true;
            self.push = Some(Push {
                aim,
                before,
                with: None,
                asks: held && !low,
            });
            self.prior = Some((before, self.loaded));
            self.ticks.clear();
            self.phase = Phase::Push;
        }
    }

    /// The step of the window after a steady tick.
    fn follow(&mut self, tick: Tick, aim: f64, full: bool) {
        let Some(window) = self.window else {
            return;
        };
        // (What legs keep at their best: a stuck lane keeps less, and
        // would let a larger window still look unused.)
        let best = self.known(self.legs).best.unwrap_or(0.0);
        if full && tick.share > 0.0 && tick.rate >= best * SHORT {
            let shares = self.shares.get_or_insert(SHARES);
            let share = &mut shares[self.legs.clamp(1, 4) - 1];
            // (What legs keep of a window larger than they use says nothing,
            // and would allow a larger one still.)
            let least = usual(self.legs) * SHARE_MIN;
            *share = (*share + SHARE_LEARN * (tick.share - *share)).clamp(least, 2.0);
        }
        if self.first && self.ticks.len() >= SURE {
            // (That of a first transfer may be far off: all of the step, by
            // what its first ticks saw.)
            self.first = false;
            let rtt = mean(self.ticks.iter().map(|t| t.rtt)).unwrap_or(tick.rtt);
            // (Down only: the probes grew it while there was room.)
            self.window = Some(window * (aim / rtt).clamp(0.4, 1.0));
            self.ticks.clear();
            return;
        }
        // (The line under load takes less than a dip found: what its
        // ticks took since, their queue in it, at most.)
        if self.ticks.len() >= SURE
            && let Some(rtt) = mean(self.ticks.iter().rev().take(SURE).map(|t| t.rtt))
            && let Some(l) = &mut self.loaded
        {
            l.rtt = l.rtt.min(rtt);
        }
        let step = aim / tick.rtt;
        let base = self.base(aim);
        // (Next to no queue: the legs are far from the window they need.)
        let empty = tick.rtt < base + (aim - base) * EMPTY;
        let near = (1.0 / NEAR..=NEAR).contains(&step);
        let step = match (empty, near) {
            (true, _) => step,
            (false, true) => step.powf(GAIN.0),
            (false, false) => step.powf(GAIN.1),
        };
        let step = step.clamp(STEP.0, STEP.1);
        if step < 1.0 {
            if self.ticks.len() >= SURE && !self.short() {
                self.window = Some(window * step);
            }
        } else if full {
            let needs = tick.rate * aim / 1e6 / self.share(self.legs);
            self.window = Some((window * step).min((needs * ROOM).max(window)));
        }
    }

    /// The longest round trip that any aim reaches (µs): what stays over it
    /// in a dip is another's queue ([`Beside`]).
    fn limit(&self) -> f64 {
        // (Where too few probes told the wait of the path, the floor says
        // nothing of it: after 10 s without load a busy cell of 77 ms in the
        // median counted as one of 42, and one transfer in three found
        // another's upload there.)
        let least = self.least();
        self.idle
            .rtt(least)
            .map(|(unloaded, wait)| unloaded + wait / 2.0)
            .or(least.map(|l| l + WAIT_MAX))
            .map_or(f64::INFINITY, |unloaded| unloaded + OVER_BUSY)
    }

    /// From here on the legs have no cap, but `window` at first: another's
    /// upload is on the line.
    /// Their congestion control begins anew, as that of legs which never had
    /// one (what a small window left of its estimates grows by a quarter
    /// in eight round trips).
    /// (`under`: what they delivered under the cap; `every`: the ticks until
    /// the first check.)
    fn uncap(&mut self, window: f64, under: f64, every: u32) {
        self.beside = Some(Beside {
            next: every,
            every,
            since: 0,
            under,
            wire: 0.0,
            rtt: 0.0,
        });
        self.freed = None;
        (self.loaded, self.doubt) = (None, None);
        self.window = Some(window);
        self.anew = self.anew.wrapping_add(1);
        self.phase = Phase::Settle;
        self.end_push();
        self.dip = None;
        self.above = None;
        self.first = false;
        self.seeded = None;
        self.ticks.clear();
    }

    /// Whether the other that a check took for gone comes back: what the legs
    /// deliver falls with a round trip over the aim. They have no cap again.
    fn back_again(&mut self, tick: Tick, aim: f64, peer: Ipv4Addr) -> bool {
        let Some(f) = &mut self.freed else {
            return false;
        };
        f.left = f.left.saturating_sub(1);
        let f = *f;
        if f.left == 0 {
            self.freed = None;
            return false;
        }
        let last = self.ticks.back().copied();
        let fell = |t: Tick| t.wire < f.wire * FREE_FALL && t.rtt > aim;
        if self.phase != Phase::Steady || !fell(tick) || !last.is_some_and(fell) {
            return false;
        }
        let window = f.wire * tick.rtt / 1e6 / self.share(self.legs);
        self.uncap(window, 0.0, f.every);
        self.tried = None;
        debug!(
            "Lane relay: the legs to {peer} deliver {:.1} Mbit/s at {:.0} ms where they had {:.1}: another's upload is on the line still, no cap beside it",
            tick.wire * 8e-6,
            tick.rtt / 1000.0,
            f.wire * 8e-6,
        );
        true
    }

    /// Whether the last probes before a transfer found another's queue.
    fn met(&self, now: Instant) -> bool {
        let limit = self.limit();
        self.idle.lately.iter().all(|probe| {
            probe.is_some_and(|(at, rtt)| {
                rtt > limit && now.saturating_duration_since(at) < IDLE_RECENT
            })
        })
    }

    /// Whether a probe since the last transfer found another's queue gone.
    fn gone(&self) -> bool {
        let limit = self.limit();
        self.idle.lately[1]
            .is_some_and(|(at, rtt)| rtt <= limit && self.used.is_none_or(|used| at > used))
    }

    /// A tick beside another's upload, no check: the window follows what the
    /// legs have on the way, far above it; now and then a check.
    fn compete(&mut self, tick: Tick, full: bool) {
        let share = self.share(self.legs);
        let Some((window, b)) = self.window.zip(self.beside.as_mut()) else {
            return;
        };
        let needs = tick.wire * tick.rtt / 1e6 / share;
        let window = (window * OPEN_KEPT).max(needs * OPEN);
        self.window = Some(window);
        b.next = b.next.saturating_sub(1);
        b.since += 1;
        if self.phase != Phase::Steady {
            self.phase = Phase::Steady;
            return;
        }
        if self.ticks.len() >= STEADY {
            self.ticks.pop_front();
        }
        self.ticks.push_back(tick);
        let last = self.ticks.len().saturating_sub(2);
        let Some(now) = mean_of(&self.ticks.make_contiguous()[last..]) else {
            return;
        };
        let freed = b.since >= BESIDE_AGAIN.max(b.every / 8)
            && now.rtt <= b.rtt * FREED.1
            && now.wire * b.rtt >= b.wire * now.rtt * FREED.0;
        if b.wire == 0.0 {
            b.wire = tick.wire;
        }
        b.wire += (tick.wire - b.wire) / 8.0;
        b.rtt = (b.rtt * LONGEST_KEPT).max(tick.rtt);
        if b.next == 0 && b.every == BESIDE_FIRST && b.wire >= b.under * GAINED {
            (b.next, b.every) = (BESIDE_NEXT, BESIDE_NEXT);
        }
        if (b.next == 0 || freed) && full && self.ticks.len() >= 2 {
            let holds = window * share;
            let part = (now.wire * now.rtt / 1e6 * CHECK / holds).min(1.0);
            self.dip = Some(now);
            (self.dip_part, self.dip_ticks) = (part, drains(holds / now.wire, part, now.rtt));
            self.ticks.clear();
            self.phase = Phase::Dip;
        }
    }

    /// The outcome of a check beside another's upload: alone the legs
    /// deliver as much with half of it on the way, and the round trip
    /// falls with it; then they have a cap again.
    fn checked(&mut self, now: Instant, tick: Tick, queue_ms: u32, peer: Ipv4Addr) {
        let Some((before, late)) = self.dip.take().zip(self.late) else {
            return;
        };
        let empty = self
            .allowance(self.legs, queue_ms)
            .is_some_and(|(unloaded, queue)| late <= unloaded + queue * EMPTY);
        let alone = empty || tick.wire >= before.wire * ALONE.0 && late <= before.rtt * ALONE.1;
        if alone {
            let every = self.beside.take().map_or(0, |b| b.every);
            if every == BESIDE_FIRST {
                self.tried = Some(now + TRIAL_AGAIN);
            }
            self.freed = Some(Freed {
                left: FREE_TICKS,
                wire: tick.wire.max(before.wire),
                every: (every * 2).clamp(BESIDE_NEXT, BESIDE_MAX),
            });
            // (What pushes found beside the other is no aim.)
            self.known = [Known::default(); 2];
            let aim = self.aim(self.legs, queue_ms).unwrap_or(0.0);
            self.window = Some(before.wire * aim / 1e6 / self.share(self.legs));
            (self.next_dip, self.dip_every) = (DIP_FIRST, DIP_FIRST);
            self.next_push = PUSH_FIRST;
            self.asked = false;
        } else if let Some(b) = &mut self.beside {
            b.every = (b.every * 2).min(BESIDE_MAX);
            (b.next, b.since) = (b.every, 0);
        }
        debug!(
            "Lane relay: a check of the legs to {peer} beside another's upload: {:.1} Mbit/s at {:.0} ms before, {:.1} at {:.0} ms with half of it on the way: {}",
            before.wire * 8e-6,
            before.rtt / 1000.0,
            tick.wire * 8e-6,
            late / 1000.0,
            if alone {
                "they are alone, capped again"
            } else {
                "it is there still"
            },
        );
    }

    /// The window of a dip of legs that did `before`, as a part of theirs: [`DIP`],
    /// or what the path holds without a queue where that is less; and its
    /// ticks: the probes after the first [`DIP_SKIP`] of the last one find
    /// what the legs wrote before on the line no more.
    fn sized(&self, before: Tick) -> (f64, u8) {
        let Some((window, (unloaded, _))) = self.window.zip(self.unloaded()) else {
            return (DIP, 1);
        };
        // (How long all of it takes at that rate, s.)
        let takes = window * self.share(self.legs) / before.rate;
        let part = DIP.min(unloaded / 1e6 / takes);
        (part, drains(takes, part, before.rtt))
    }

    /// Whether the probes of the last [`SURE`] steady ticks took longer than
    /// the aim by [`DIP_OVER`] of its queue; none before there are as many.
    fn over(&self, aim: f64) -> Option<bool> {
        let base = self.base(aim);
        (self.ticks.len() >= SURE)
            .then(|| mean(self.ticks.iter().rev().take(SURE).map(|t| t.rtt)))
            .flatten()
            .map(|rtt| rtt > aim + (aim - base) * DIP_OVER)
    }

    /// Whether the legs should dip after a steady tick (`over`, `first` and
    /// `was`, the window: before it), where the window bound them and no
    /// push waits for its outcome: the probes took longer than the aim by
    /// a part of its queue ([`Self::over`]), and the window went down by
    /// [`DIP_CUT`] since they took that long, or may not go down
    /// ([`Self::short`]), or a first transfer's start just ended there, or
    /// the dip before told too little (their queue, or the line's under load: the dip tells; on a line that
    /// takes longer under any load than aimed at, a start ends at its first
    /// window, and the window goes down until the rate is short); or the aim
    /// stands on the line under load, and no dip checked it for
    /// [`DIP_CHECK`].
    fn wants_dip(
        &mut self,
        now: Instant,
        over: Option<bool>,
        first: bool,
        full: bool,
        was: Option<f64>,
    ) -> bool {
        let found = match over {
            None => return false,
            Some(false) => {
                self.above = None;
                false
            }
            Some(true) => {
                let above = *self.above.get_or_insert(was.unwrap_or(0.0));
                let cut = self.window.is_some_and(|w| w <= above * DIP_CUT);
                // (Dips that found nothing come a minute apart: not where
                // the line got much slower.)
                let best = self.known(self.legs).best.unwrap_or(0.0);
                let fell = self.rate(SURE).is_some_and(|rate| rate < best * FELL);
                let due = self.next_dip == 0 || (fell && !self.asked);
                // (A dip told already, and the legs are short yet: the push
                // for a stuck lane comes before the next one, which would
                // begin its [`STEADY`] ticks anew. Not before one that
                // confirms what the last one found: on a line that takes
                // longer under load the legs are short as well.)
                let low = self.rate(SURE).is_some_and(|rate| rate < best * LOW);
                let confirms = self.again && self.doubt.is_some();
                let due = due && (confirms || !(self.asked && low && self.next_push == 0));
                due && (cut || first || self.again || self.short())
            }
        };
        let check = self.loaded.is_some_and(|l| now >= l.at + DIP_CHECK);
        full && self.push.is_none() && (found || check)
    }

    /// The outcome of a dip: what its later probes took (`late`) against
    /// the ticks before it. Where the round trip fell by less than
    /// [`DIP_FALL`] of what it took beyond the one without load, and the dip
    /// took longer than the aim without a lift, the line may take that long
    /// under load: where the next dip finds it too ([`Self::takes`]) the aim
    /// goes over it ([`Loaded`]), and the window with it. A dip that takes
    /// less than that aim takes the lift away: the aim is in reach. Where it
    /// took less than half of its queue ([`EMPTY`]), that was the legs' own, and
    /// the window goes down as before; where it fell by more but took longer,
    /// the next dip comes soon. Where the queue was the legs' own and they
    /// were far below their best ([`SLOWER`]), the line got slower: the window
    /// goes at once to what their rate needs at the aim, and the next ticks
    /// tell the best anew (those before the dip took what the buffers let go,
    /// up to a quarter more than the line). (The window may not go down while
    /// the legs are short of their best, which falls by [`BEST_KEPT`] a tick
    /// only: after a line fell from 300 to 50 Mbit/s the window stayed for
    /// minutes, as if there were no cap. Where they fell by less than half, a
    /// stuck lane may look the same: a push checks it once they have that
    /// window.)
    fn dipped(&mut self, now: Instant, tick: Tick, queue_ms: u32, peer: Ipv4Addr) {
        let (Some(before), Some(late), Some((unloaded, queue))) = (
            self.dip.take(),
            self.late,
            self.allowance(self.legs, queue_ms),
        ) else {
            return;
        };
        self.asked = true;
        // (With less on the way they carry as much, and the round trip falls:
        // the queue is theirs, whatever is left of it. Four legs kept twice on
        // the way per byte what they had on the faster line before, the dip
        // left 95 to 148 ms of 219, and that counted as another's queue.)
        let alone = tick.wire >= self.dip_last * DIP_ALONE && late <= before.rtt * ALONE.1;
        let theirs = alone || before.rtt - late >= (before.rtt - unloaded) * DIP_FALL;
        let slower = late >= unloaded + queue * EMPTY;
        let lifts = unloaded + queue * (1.0 + DIP_LONGER);
        // (What the dip let them have on the way takes that long at the rate
        // before it.)
        let share = self.share(self.legs);
        let own = self.window.unwrap_or(0.0) * self.dip_part * share / before.rate * 1e6;
        // (The queue that stays is not over any aim where the line's buffer is
        // small, and what the legs' own share of it leaves tells less. But a
        // line that takes longer under load gives them their rate: where they
        // are far below their best, and what stays is more than what they have
        // on the way in the dip, they try it.)
        let best = self.known(self.legs).best.unwrap_or(0.0);
        let stays = !theirs || late >= own.max(unloaded + queue) * DIP_CLEAR;
        let wait = self.unloaded().map_or(0.0, |u| u.1);
        let stays = stays && late > unloaded + wait * TRIAL_WAIT;
        let trial = slower
            && stays
            && !alone
            && before.rate < best * SLOWER
            && self.tried.is_none_or(|t| now >= t);
        let other = trial || !theirs && self.late_least.min(before.rtt) > self.limit();
        // (Where the line gets slower just then the round trip rises, as it
        // does beside another that fills what they leave: four legs took 106
        // ms, and 169 in the dip, and the first check came 8 s later. But
        // beside another they had a third of their best before it. Another dip
        // tells.)
        let rose = late >= before.rtt * DIP_ROSE && before.rate >= best * FELL;
        let what = if other && rose {
            self.asked = false;
            self.dip_every = DIP_FIRST;
            "it rose in it, which tells nothing"
        } else if other {
            // (A buffer of megabytes per leg would fill at the LAN's rate, and
            // take seconds to leave.)
            let needs = before.rtt / 1e6 / self.share(self.legs);
            let window = (before.rate * OPEN).max(best) * needs;
            let window = window.max(self.window.unwrap_or(0.0));
            self.uncap(window, before.wire, BESIDE_FIRST);
            "another's upload is on the line: no cap beside it"
        } else if !slower {
            (self.loaded, self.doubt) = (None, None);
            self.dip_every = (self.dip_every * 2).clamp(DIP_FIRST, DIP_MAX);
            "the queue was theirs"
        } else if !theirs {
            // (Not more than the ticks before it took: they had little queue
            // of the legs, if any.)
            self.dip_every = DIP_FIRST;
            let rtt = late.min(before.rtt);
            if rtt < unloaded + queue {
                // (What is aimed at without it is in reach.)
                self.doubt = None;
                self.loaded = None;
                "the line takes longer under load, less than aimed at"
            } else if rtt < lifts {
                // (It lifts nothing, and neither confirms nor denies what was
                // found before: another dip does. Of a lift it takes half, and
                // all of one that is as little then.)
                self.again = self.doubt.is_some_and(|l| now < l.at + DIP_CHECK);
                self.loaded = self.loaded.map(|l| Loaded {
                    rtt: (l.rtt + rtt) / 2.0,
                    at: now,
                });
                self.loaded = self.loaded.filter(|l| l.rtt >= lifts);
                "the line takes about as long under load as aimed at"
            } else if self.takes(now, rtt) {
                "the line takes that long under load"
            } else {
                self.again = true;
                "the line may take that long under load, another dip tells"
            }
        } else {
            // (No more than dips found before, but no check of it either.
            // Where the dip had less on the way than the line holds at what
            // it took, none of their queue was left in it, and another one
            // soon tells whether that was the line's wait; else the window
            // goes down first: legs with a long queue keep (queue - round
            // trip) / 2 of it in a dip.)
            self.doubt = self.doubt.filter(|_| late >= lifts);
            self.loaded = self.loaded.filter(|_| late >= lifts);
            if let Some(l) = &mut self.loaded {
                l.rtt = l.rtt.min(late);
            }
            let clear = late >= own.min(before.rtt * DIP) * DIP_CLEAR;
            self.again = clear && !self.retry;
            self.dip_every = if self.again {
                DIP_FIRST
            } else {
                (self.dip_every * 2).clamp(DIP_FIRST, DIP_MAX)
            };
            "their queue, and the line takes longer under load"
        };
        self.next_dip = self.dip_every;
        let best = self.known(self.legs).best.unwrap_or(0.0);
        let theirs = theirs && self.beside.is_none();
        let fell = (theirs || !slower) && before.rate < best * SLOWER;
        if fell {
            let longer = if slower { late + queue } else { 0.0 };
            let aim = self.aim(self.legs, queue_ms).unwrap_or(0.0).max(longer);
            // (Alone in the dip they carried what the line does; the ticks
            // before it may be of both lines.)
            let rate = if alone {
                tick.wire.max(self.dip_last).min(before.rate)
            } else {
                before.rate
            };
            let needs = rate * aim / 1e6 / share;
            self.window = self.window.map(|w| w.min(needs));
            // (What they keep per byte was learned on the faster line: the
            // first ticks correct the window at once, as after a start.)
            self.first = true;
            self.known[usize::from(self.legs > 1)].best = None;
            self.check = before.rate >= best * FELL;
            if self.check {
                self.next_push = 0;
            }
        }
        debug!(
            "Lane relay: a dip of the legs to {peer}: {:.1} Mbit/s at {:.0} ms before, {:.0} ms in it (without load {:.0}): {what}{}",
            before.rate * 8e-6,
            before.rtt / 1000.0,
            late / 1000.0,
            unloaded / 1000.0,
            if fell {
                ", and the line got slower"
            } else {
                ""
            },
        );
    }

    /// The outcome of a push, once the legs had their window again for a few
    /// ticks.
    fn judge(&mut self, now: Instant, push: Push, peer: Ipv4Addr) {
        let (before, after) = (push.before, mean_of(self.ticks.make_contiguous()));
        let Some((with, after)) = push.with.zip(after) else {
            return;
        };
        let unloaded = self.unloaded().map_or(before.least, |u| u.0);
        let held = self.at_limit.is_some();
        let stuck = !held && self.stuck(before.share);
        let known = self.idle.rtts.len() >= IDLE_MIN;
        let over = if known { OVER_MAX } else { WAIT_MAX };
        // (Legs that are short of their rate and have no stuck lane keep no
        // queue: the path's round trip without load has grown to that of
        // the fastest probe. With a stuck lane they may keep one: with that
        // in it each raise would allow a longer one.)
        let least = if stuck { unloaded } else { before.least };
        let most = unloaded.max(least) + over;
        let known = &mut self.known[usize::from(self.legs > 1)];
        let best = known.best.unwrap_or(0.0);
        let rise = with.rate / before.rate;
        let longer = (with.rtt / before.rtt).max(1.0);
        let lasts = after.rate >= before.rate * PUSH_LASTS;
        let what = if lasts && after.rate >= best * SHORT {
            self.full = 0;
            self.interval = PUSH_FIRST;
            self.growing = held;
            "it lasts"
        } else if rise >= PUSH_RISE
            && (stuck || rise.ln() >= PUSH_SHARE * (rise.ln() + longer.ln()))
        {
            // (Where a lane is stuck the other lanes' queue grows whatever the
            // push gives.)
            self.full = 0;
            let was = known.raised.map_or(before.rtt, |r| r.aim.max(before.rtt));
            let aim = if stuck {
                // (All the queue there may be: it keeps the other lanes busy,
                // and several legs at some 100 Mbit/s their lanes free.)
                self.interval = (self.interval * 2).clamp(PUSH_FIRST, PUSH_STUCK);
                most
            } else {
                // (The window goes along with the aim, not past it: what the
                // push found may not last at any window. Also where the aim is
                // as high as it gets, the next push delivers more itself.)
                self.interval = PUSH_FIRST;
                let aim = (before.rtt * rise.min(PUSH_GAIN_MAX)).min(most);
                self.window = self.window.map(|w| w * (aim / was).max(1.0));
                aim
            };
            let hold = known
                .raised
                .map_or(RAISED_FOR.0, |r| (r.hold * 2).min(RAISED_FOR.1));
            known.raised = Some(Raised {
                aim: known.raised.map_or(aim, |r| r.aim.max(aim)),
                until: now + hold,
                hold,
            });
            if stuck {
                "a lane is stuck still"
            } else {
                "their window is the limit"
            }
        } else {
            // (One that only asked, at a send limit, says nothing of the best
            // rate: where a lane got stuck in that second the others' rate
            // became it, and the lane stayed stuck for half a minute.)
            self.full += u8::from(!push.asks);
            if self.full >= 2 || !push.asks && longer >= PUSH_LONGER && rise < PUSH_SAME {
                self.full = 0;
                known.best = Some(after.rate.max(before.rate));
            }
            if stuck {
                // (No lane is: the window is more than the legs use at their
                // best. Down to one that does not look like that.)
                // (What they keep per byte is the path's own, not a lane's
                // that is stuck: four legs on a real line kept 0.6, and down
                // to a window for 1.0 took a third of their rate.)
                let n = self.legs.clamp(1, 4);
                self.normal[n - 1] = Some(before.share);
                let share = before.share.max(usual(n) * SHARE_MIN);
                let uses = best.max(after.rate) * push.aim / 1e6 / share;
                self.window = self.window.map(|w| w.min(uses.max(w / PUSH)));
            }
            let first = if held { PUSH_MAX } else { PUSH_FIRST };
            self.interval = (self.interval * 2).clamp(first, PUSH_MAX);
            "the path is the limit"
        };
        // (At a send limit no line gets faster, and no probe sees a window
        // filled: after a push that freed a lane, what the subflows carried
        // with the larger window says, push by push. A lane stuck since the
        // start left the window of then: four legs kept 0.78 to 0.95 of what
        // the limit had left for them.)
        self.growing &= held && with.rate >= after.rate * PUSH_SAME;
        if self.growing {
            // (Squared: what waits in the sockets fills a larger window only
            // in part, and by the plain ratio four legs stayed at 0.98.)
            self.window = self
                .window
                .map(|w| w * (with.rate / after.rate).powi(2).min(PUSH));
            self.interval = PUSH_FIRST;
        }
        self.next_push = self.interval;
        debug!(
            "Lane relay: a push of the legs to {peer}: {:.1} Mbit/s at {:.0} ms before, {:.1} at {:.0} ms with it, {:.1} at {:.0} ms after it: {what}",
            before.rate * 8e-6,
            before.rtt / 1000.0,
            with.rate * 8e-6,
            with.rtt / 1000.0,
            after.rate * 8e-6,
            after.rtt / 1000.0,
        );
    }

    /// What the legs may have now: the window as the phase wants it, for
    /// `legs` legs (bytes as set).
    fn allowed(&self, legs: usize, queue_ms: u32) -> Option<f64> {
        let window = self.window(legs)?;
        let aim = self.aim(legs, queue_ms)?;
        Some(match self.phase {
            Phase::Push => window * PUSH,
            Phase::Dip => window * self.dip_part,
            Phase::Drain => window * DRAINS * self.least().map_or(1.0, |l| l / aim),
            _ => window * self.grown(),
        })
    }

    /// What the window of legs that a send limit holds back has at most: what
    /// that lets out at the aim, all of it theirs, and half again. What they
    /// have beyond it waits in their sockets, where no probe sees it. (Not by
    /// what they carry: legs that begin while a stream fills the limit carry
    /// nothing yet.)
    fn top(&self, aim: f64) -> f64 {
        if self.at_limit.is_none() {
            return f64::INFINITY;
        }
        let keeps = LIMIT_KEEPS[self.legs.clamp(1, 4) - 1];
        self.lets_out * aim / 1e6 / self.share(self.legs).min(keeps) * ROOM
    }

    /// More lanes are tried: the window may grow for them.
    fn tries_more(&self) -> bool {
        self.test == Some(Needs::More)
    }

    /// How many times the window the legs have for that (1: on the lanes
    /// there were, or no such test).
    fn grown(&self) -> f64 {
        if self.tries_more() && !self.usual {
            self.grown.clamp(LANE_LEAST, LANE_TRIAL)
        } else {
            1.0
        }
    }

    /// A tick with the round trip `rtt` while more lanes are tried, at the
    /// aim `aim` (µs): the window for them follows it. (Half way each time:
    /// one tick tells it to a sixth or so. A line that took longer than the
    /// aim before the test does so with any window.)
    fn follow_more(&mut self, rtt: f64, aim: f64) {
        if self.usual || !self.tries_more() || std::mem::take(&mut self.turned) {
            return;
        }
        let took = self.took.iter().copied();
        let aim = if self.took.is_empty() {
            aim
        } else {
            aim.max(median(took))
        };
        self.grown = (self.grown * (aim / rtt).sqrt()).clamp(LANE_LEAST, LANE_TRIAL);
    }

    /// Two numbers of its lanes are compared right now.
    fn compared(&self) -> bool {
        matches!(self.test, Some(Needs::Fewer | Needs::More))
    }

    /// How much too long the round trip `rtt` of a tick is for a test of the
    /// lanes, at the aim `aim` (µs): 2 over twice what the line took before
    /// it, and what a busy line takes longer by itself; 1 over that
    /// ([`LATE`]) on the lanes it had then. `None`: on fewer, which take up
    /// to twice as long with the same window where they carry half, and on
    /// more, whose window grows, that says nothing.
    fn lateness(&self, rtt: f64, aim: f64) -> Option<u8> {
        let mut took: Vec<f64> = self.took.iter().copied().collect();
        took.sort_by(f64::total_cmp);
        let took = took.get(took.len() * 9 / 10).copied().unwrap_or(0.0);
        let took = took.max(aim);
        if rtt > took * LANE_TRIAL + OVER_BUSY {
            return Some(2);
        }
        self.usual.then(|| u8::from(rtt > took * LATE))
    }

    /// A push compares the same set of rates before, during and after it.
    /// A pause or a switch between one and several busy legs ends that
    /// comparison, including the count of inconclusive pushes.
    fn end_push(&mut self) {
        self.push = None;
        self.prior = None;
        self.full = 0;
        self.growing = false;
    }

    /// What runs of a comparison of windows ends, the next tick settles.
    fn unsettle(&mut self) {
        self.ticks.clear();
        self.recent.clear();
        self.blind = None;
        self.untried();
        self.most = [0.0; 2];
        self.early.clear();
        self.end_push();
        self.dip = None;
        self.above = None;
        if self.phase != Phase::Start {
            self.phase = Phase::Settle;
        }
    }

    /// Nothing of the last transfer holds any more (the floor and the probes
    /// go on).
    fn forget(&mut self) {
        if let Some(w) = self.window {
            self.seed = Some((w, self.legs, Instant::now() + SEED_HOLD));
        }
        self.window = None;
        self.phase = Phase::Start;
        self.known = [Known::default(); 2];
        self.next_push = 0;
        self.interval = 0;
        self.end_push();
        self.next_dip = 0;
        self.dip_every = 0;
        self.above = None;
        self.asked = false;
        self.check = false;
        self.beside = None;
        self.freed = None;
        self.used = None;
        self.took.clear();
    }

    /// The log's line of a busy tick (at trace), and of the caps now and
    /// then (at debug).
    fn tell(
        &mut self,
        now: Instant,
        load: &Load,
        wire: f64,
        seen: Option<f64>,
        queue_ms: u32,
        peer: Ipv4Addr,
    ) {
        if self.busy == 0 {
            return;
        }
        let ms = |us: Option<f64>| us.unwrap_or(0.0) / 1000.0;
        let best = self.known(self.legs).best.unwrap_or(0.0) * 8e-6;
        trace!(
            "Lane relay: tick {peer}: {:.1} Mbit/s, {:.1} on the line, {} busy, backlog {} ms, round trip {:.1} ms, floor {:.1}, aim {:.1}, window {:.0}, best {best:.1}, {:?}{}, next push {}, share {:.2}",
            load.rate() * 8e-6,
            wire * 8e-6,
            load.busy,
            load.ns / 1_000_000,
            ms(seen),
            ms(self.least()),
            ms(self.aim(self.legs, queue_ms)),
            self.window.unwrap_or(0.0),
            self.phase,
            if self.beside.is_some() {
                " beside another"
            } else if self.at_limit.is_some() {
                " at the send limit"
            } else {
                ""
            },
            self.next_push,
            self.share(self.legs),
        );
        if self
            .told
            .is_none_or(|t| now.saturating_duration_since(t) >= TELL_EVERY)
        {
            self.told = Some(now);
            debug!(
                "Lane relay: the legs to {peer}: {:.1} Mbit/s (best {best:.1}), round trip {:.1} ms, aimed at {:.1} (floor {:.1}, without load {:.1} + {:.1} by {} probes, {} more while no leg was busy), {} busy ({} more wait for their devices), send buffers {:.0} bytes together",
                self.rate(1).unwrap_or_else(|| load.rate()) * 8e-6,
                ms(seen),
                ms(self.aim(self.legs, queue_ms)),
                ms(self.least()),
                ms(self.unloaded().map(|u| u.0)),
                ms(self.unloaded().map(|u| u.1)),
                self.idle.rtts.len(),
                self.idle.guess.len(),
                self.busy,
                load.held,
                self.window.unwrap_or(0.0),
            );
        }
    }

    /// Each of `legs` legs' share of what they may have (as set), at most
    /// `max`.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    fn cap(&self, legs: usize, queue_ms: u32, max: u32) -> Option<u32> {
        let legs = legs.max(1);
        let each = self.allowed(legs, queue_ms)? / count(legs);
        // (A float past a u32 saturates.)
        Some((each as u32).clamp(relay::LEG_CAP_MIN.min(max), max))
    }
}

impl Caps {
    /// The caps with the queue allowance `queue_ms` (0: none) and the legs'
    /// buffer `max` (as set).
    pub fn new(queue_ms: u32, max: u32) -> Self {
        Self {
            queue_ms,
            queues: BTreeMap::new(),
            limits: BTreeMap::new(),
            sending: BTreeSet::new(),
            from: Instant::now() + IDLE_FROM,
            counted: BTreeMap::new(),
            passed: BTreeMap::new(),
            began: HashMap::new(),
            max,
            peers: BTreeMap::new(),
            seen: HashMap::new(),
            sampled: HashMap::new(),
            held: HashMap::new(),
            wire: None,
            at: None,
            keep: None,
        }
    }

    /// Keeps what the caps learned of each peer in `path` over a restart
    /// (the window of its last transfer as the seed of the next start, what
    /// its legs have on the way per byte), and takes what it kept.
    pub fn keep_in(&mut self, path: PathBuf) {
        let kept: BTreeMap<Ipv4Addr, Kept> = std::fs::read_to_string(&path)
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default();
        let (now, wall) = (Instant::now(), unix_now());
        for (peer, k) in kept {
            let age = wall - k.t;
            let fine = |v: f64| v.is_finite() && v > 0.0;
            if !(0.0..SEED_HOLD.as_secs_f64()).contains(&age) || !fine(k.window) {
                continue;
            }
            let p = self.peers.entry(peer).or_default();
            let legs = k.legs.clamp(1, 4);
            p.seed = Some((
                k.window,
                legs,
                now + SEED_HOLD - Duration::from_secs_f64(age),
            ));
            p.shares = k.shares.filter(|shares| {
                shares
                    .iter()
                    .enumerate()
                    .all(|(i, s)| (usual(i + 1) * SHARE_MIN..=2.0).contains(s))
            });
        }
        self.keep = Some(Keep {
            path,
            at: None,
            due: false,
            writing: None,
        });
    }

    /// Writes what the caps keep, where something new waits for it and the
    /// last write is [`KEEP_EVERY`] ago (on a thread of its own).
    fn write_kept(&mut self, now: Instant) {
        let Some(keep) = &mut self.keep else {
            return;
        };
        if !keep.due
            || keep
                .at
                .is_some_and(|at| now.saturating_duration_since(at) < KEEP_EVERY)
            || keep.writing.as_ref().is_some_and(|w| !w.is_finished())
        {
            return;
        }
        let kept: BTreeMap<String, Kept> = self
            .peers
            .iter()
            .filter_map(|(peer, p)| Some((peer.to_string(), p.kept(now)?)))
            .collect();
        let Ok(text) = serde_json::to_string_pretty(&kept) else {
            return;
        };
        keep.due = false;
        keep.at = Some(now);
        let path = keep.path.clone();
        keep.writing = Some(std::thread::spawn(move || {
            if let Err(e) = crate::files::write_atomic(&path, &text) {
                warn!(
                    "Lane relay: cannot keep what the caps learned in {}: {e:#}",
                    path.display()
                );
            }
        }));
    }

    /// What the subflows of each peer carried on the line since the last
    /// tick ([`super::subflows::Carried`]), for the next tick.
    pub fn carried(&mut self, wire: Option<BTreeMap<Ipv4Addr, [u64; 2]>>) {
        self.wire = wire;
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

    /// The rates of the tunnels that have a send limit now (bits/s, by
    /// peer; [`crate::sendlimit`]): their legs together hold no more than
    /// what leaves in [`LIMIT_HOLD`], capped or not. A leg that begins has
    /// its share at once, the others theirs from the next tick on. 0: the
    /// tunnel has one, but no rate yet (`auto` on a path it does not know:
    /// what 60 legs took in those seconds kept their lanes apart for the
    /// rest of the transfer, 64 to 91 Mbit/s of 100): then they hold what
    /// one leg may, or what the most that they carried in a tick lately
    /// takes in that time, where that is more.
    pub fn set_limits(&mut self, limits: BTreeMap<Ipv4Addr, u64>) {
        self.limits = limits;
    }

    /// Whether a send limit with a rate paces the legs to `peer`.
    fn paced(&self, peer: Ipv4Addr) -> bool {
        self.limits.get(&peer).is_some_and(|rate| *rate > 0)
    }

    /// What the send limits counted up to now, for the next tick: whether
    /// all that a tunnel carries fills its limit, the legs or a stream
    /// beside them.
    pub fn let_out(&mut self, counted: BTreeMap<Ipv4Addr, Passed>) {
        self.passed = counted
            .iter()
            .filter_map(|(peer, now)| Some((*peer, now.since(self.counted.get(peer)?))))
            .collect();
        self.counted = counted;
    }

    /// What a leg to `peer` may hold at most under the send limit of its
    /// tunnel (as set: the kernel doubles it; `None`: it has none): its
    /// share, with those that send (it is one of them: `sends`) and those
    /// that began since the last tick.
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_precision_loss,
        clippy::cast_sign_loss
    )]
    fn bound(&self, peer: Ipv4Addr, sends: bool) -> Option<u32> {
        let rate = *self.limits.get(&peer)? as f64 / 8.0;
        let (legs, floor, most) = self.peers.get(&peer).map_or((1, 0, 0.0), |p| {
            let [sending, young, old] = p.open;
            let rest = if sends {
                0
            } else {
                young + old.div_ceil(LIMIT_IDLE)
            };
            (
                (sending + p.fresh.len() + rest).max(1),
                p.floor.rtt().unwrap_or(0),
                p.idle.peak[0],
            )
        });
        let secs = LIMIT_HOLD.as_secs_f64() + 2.0 * f64::from(floor) / 1e6;
        let all = if rate > 0.0 {
            rate * secs / 2.0
        } else {
            (most * secs / 2.0).max(f64::from(self.max))
        };
        let each = all / count(legs);
        // (A float past a u32 saturates.)
        let least = if sends {
            LIMIT_LEAST
        } else {
            relay::LEG_CAP_MIN
        };
        Some((each as u32).clamp(least.min(self.max), self.max))
    }

    /// The lanes each peer's legs are sent on now, and what a test of their
    /// number needs. While two numbers are compared the window stays as it
    /// is (but follows the aim on more lanes: [`LANE_TRIAL`]), and nothing is
    /// learned from what the legs do, which both share. After it the next
    /// ticks settle first, and where it found another number a push may come
    /// at once: the window may not fit that. (After every test it came, and
    /// the next one waited for its outcome.)
    pub fn set_lanes(&mut self, lanes: &BTreeMap<Ipv4Addr, (u8, Option<Needs>)>) {
        for (peer, p) in &mut self.peers {
            let (lanes, test) = lanes.get(peer).copied().unwrap_or((p.lanes, None));
            let (compared, grown) = (p.compared(), p.tries_more().then_some(p.grown));
            if p.test.is_none() {
                p.had_turn = false;
            }
            p.test = test;
            if p.compared() != compared {
                p.unsettle();
                p.too_late = 0;
                p.grown = 1.0;
            }
            if !p.compared() {
                if compared && p.lanes != lanes {
                    p.next_push = 0;
                    // (More hold from now on, and theirs is known.)
                    let grown = grown.unwrap_or(1.0);
                    p.window = p.window.map(|w| w * grown);
                }
                p.lanes = lanes;
            }
            let usual = p.lanes == lanes;
            p.turned |= p.usual && !usual;
            p.usual = usual;
        }
    }

    /// What the legs of `peer` did up to the last tick, for the law of its
    /// lanes.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    pub fn worked(&self, now: Instant, peer: Ipv4Addr) -> Worked {
        let queue_ms = self.queue(peer).0;
        self.peers
            .get(&peer)
            .map_or_else(Worked::default, |p| Worked {
                backlog_ns: p.waited,
                held: p.only_held,
                memory_bound: p.memory_bound,
                ping: None,
                aim_us: p
                    .aim(p.legs, queue_ms)
                    .filter(|_| queue_ms > 0)
                    .map(|aim| aim as u32),
                tries: p
                    .varied
                    .is_some_and(|at| now.saturating_duration_since(at) < QUIET),
                beside: p.beside.is_some(),
            })
    }

    /// The queue allowance of the legs to `peer` (ms; 0: no cap), and
    /// whether it is the peer's own.
    pub fn queue(&self, peer: Ipv4Addr) -> (u32, bool) {
        (
            queue_of(&self.queues, self.queue_ms, peer),
            self.queues.contains_key(&peer),
        )
    }

    /// The last probe of each peer that was answered (when, its round
    /// trip).
    pub fn probed(&mut self, probes: &BTreeMap<Ipv4Addr, (Instant, Duration)>) {
        for (peer, (at, rtt)) in probes {
            if let Some(p) = self.peers.get_mut(peer) {
                p.idle.probed(*at, *rtt, self.from);
            }
        }
    }

    /// What each of `legs` moved since `before`, which becomes now.
    fn moved<'a>(
        before: &mut HashMap<u64, Moved>,
        legs: impl Iterator<Item = &'a Leg>,
    ) -> Vec<(u64, Ipv4Addr, Moved)> {
        legs.map(|(id, peer, counts)| {
            let moved = Moved::of(counts);
            let before = before.insert(*id, moved).unwrap_or_default();
            (*id, *peer, moved.since(before))
        })
        .collect()
    }

    /// Counts the ticks in which the devices `held` the legs, by what they
    /// moved in this one.
    fn hold(held: &mut HashMap<u64, u8>, moved: &[(u64, Ipv4Addr, Moved)]) {
        let mut most: BTreeMap<Ipv4Addr, u64> = BTreeMap::new();
        for (_, peer, d) in moved {
            let most = most.entry(*peer).or_default();
            *most = d.bytes.max(*most);
        }
        for (id, peer, d) in moved {
            let most = most.get(peer).copied().unwrap_or_default();
            let little = d.bytes == 0 || d.bytes.saturating_mul(HELD_PART) < most;
            let ticks = held.entry(*id).or_default();
            *ticks = if little && d.ns >= ns(BUSY_MIN) {
                ticks.saturating_add(1)
            } else {
                0
            };
        }
    }

    /// Whether the device of a leg holds it ([`HELD_TICKS`]).
    fn is_held(held: &HashMap<u64, u8>, id: u64) -> bool {
        held.get(&id).is_some_and(|ticks| *ticks >= HELD_TICKS)
    }

    /// What the legs of each peer `moved` together, but those their devices
    /// hold; a leg is busy from a backlog of `busy_ns` on.
    fn load(
        held: &HashMap<u64, u8>,
        moved: &[(u64, Ipv4Addr, Moved)],
        busy_ns: u64,
    ) -> BTreeMap<Ipv4Addr, Load> {
        let mut per: BTreeMap<Ipv4Addr, Load> = BTreeMap::new();
        for (id, peer, d) in moved {
            let l = per.entry(*peer).or_default();
            l.out += d.out;
            l.back += d.back;
            if Self::is_held(held, *id) {
                l.held += 1;
                continue;
            }
            l.bytes += d.bytes;
            l.ns = l.ns.max(d.ns);
            l.busy += usize::from(d.ns >= busy_ns);
        }
        per
    }

    /// The peers to which the round trip is wanted now ([`Self::answered`],
    /// every 200 ms): whose legs were busy at the last tick or began since,
    /// or of whose path without load too little is known yet.
    pub fn wanted(&self) -> impl Iterator<Item = Ipv4Addr> {
        self.peers
            .iter()
            .filter(|(peer, _)| self.queue(**peer).0 > 0)
            .filter(|(_, p)| {
                // (Of a peer that answered one at all.)
                let (idle, rtts) = (&p.idle, p.idle.rtts.len());
                let answers = idle.at.is_some();
                let unknown = answers && idle.since.is_some() && idle.told < IDLE_WANTED;
                let guess = answers && idle.calm.is_some() && rtts < IDLE_MIN;
                let guess = guess && idle.guess.len() < IDLE_WANTED;
                p.busy > 0 || !p.fresh.is_empty() || unknown || guess
            })
            .map(|(peer, _)| *peer)
    }

    /// A probe of `peer` was answered now ([`Self::wanted`]): its round trip.
    /// `legs` are the splits that run. (Grows a window that the legs fill
    /// while the path keeps little queue ([`RAMP`]), and ends the start of a
    /// first transfer.)
    pub fn answered(&mut self, now: Instant, peer: Ipv4Addr, rtt: Duration, legs: &[Leg]) {
        let queue_ms = self.queue(peer).0;
        let Some(p) = self.peers.get_mut(&peer) else {
            return;
        };
        let last = p.idle.at;
        let own = legs.iter().filter(|(_, to, _)| *to == peer);
        let moved = Self::moved(&mut self.sampled, own);
        let per = Self::load(&self.held, &moved, 1);
        // (Legs with a backlog since the probe before end the path without
        // load there, as a busy tick does: the probes of a transfer's first
        // second, before its tick, took its queue, and counted.)
        if per.get(&peer).is_some_and(|l| l.ns >= ns(BUSY_MIN) / 5) {
            p.idle.busy();
        }
        p.idle.probed(now, rtt, self.from);
        if queue_ms == 0 {
            return;
        }
        let rtt = rtt.as_secs_f64() * 1e6;
        p.rtts.push(rtt);
        let n = p.busy.max(p.sharing()).max(1);
        let (Some(aim), Some(load)) = (p.aim(n, queue_ms), per.get(&peer)) else {
            return;
        };
        if load.ns == 0
            || p.compared()
            || p.beside.is_some()
            || matches!(p.phase, Phase::Push | Phase::Drain | Phase::Dip)
        {
            return;
        }
        let start = p.phase == Phase::Start;
        if start {
            p.window = p.window(n);
            p.legs = n;
        }
        let Some(w) = p.window else {
            return;
        };
        // (What the window lets the legs have on the way, and what they
        // have: while their own congestion control still ramps up, or a lane
        // is stuck, a larger window is of no use to them. In a start, where
        // what they keep on the way per byte of buffer is not known yet,
        // legs that had a backlog most of the time since the probe before
        // fill it while they have about the most per byte of it that they
        // had in the start: four of them kept 0.5 to 0.9 where 1.7 was
        // assumed, never seemed to fill it, and the window of a first
        // download stayed at its start for 5 s.)
        let room = w * p.share(p.legs);
        let on_way = load.rate() * rtt / 1e6;
        let (since, first) = *p.blind.get_or_insert((now, w));
        let blind = start && now.saturating_duration_since(since) < START_BLIND;
        let backlogged = last.is_some_and(|at| {
            load.ns as f64 >= BACKLOGGED * now.saturating_duration_since(at).as_nanos() as f64
        });
        let fills = if start {
            // (What the legs had on the way before their caps held says
            // nothing of what they have per byte: one probe in that time
            // had 3 per byte where 0.7 was, and then none filled it.)
            let per = on_way / w;
            let most = &mut p.most[usize::from(!blind)];
            if rtt < aim && per <= usual(p.legs) * ROOM {
                *most = most.max(per);
            }
            backlogged && per * ROOM >= *most && (!blind || w < first * BLIND_GROWTH)
        } else {
            on_way * ROOM >= room
        };
        if let Some((.., skip)) = &mut p.wider
            && *skip > 0
        {
            *skip -= 1;
            return;
        }
        let kept = if blind { &mut p.early } else { &mut p.recent };
        if kept.len() >= RECENT {
            kept.pop_front();
        }
        kept.push_back((rtt, load.rate()));
        let all = median(p.recent.iter().map(|(rtt, _)| *rtt));
        let end = start && !blind && p.recent.len() >= RECENT;
        let w = match p.wider {
            Some(_) if !end => return,
            Some((before, rate, _)) => {
                p.wider = None;
                let with = p.delivered();
                let limit = with >= rate * WIDER_RISE;
                let sure = with >= rate * WIDER_SURE;
                debug!(
                    "Lane relay: a larger window in the start of the legs to {peer}: {:.1} Mbit/s at {:.0} ms before, {:.1} at {:.0} ms with it: {}",
                    rate * 8e-6,
                    before / 1e3,
                    with * 8e-6,
                    all / 1e3,
                    if sure {
                        "the line takes that long under load"
                    } else if limit {
                        "the line may take that long under load, a dip tells"
                    } else {
                        "the path is the limit"
                    }
                );
                if limit {
                    let rtt = before.min(all);
                    if sure {
                        p.loaded = Some(Loaded { rtt, at: now });
                    } else {
                        // (A line that moves may have given that much more
                        // just then: the first dip tells.)
                        p.takes(now, rtt);
                        p.again = true;
                    }
                    p.blind = Some((since, w));
                    p.started = 0;
                    p.recent.clear();
                    return;
                }
                p.window = Some(w / WIDER);
                w / WIDER
            }
            None if end && w < first * WIDER && p.may_wait(all, aim) => {
                p.wider = Some((all, p.delivered(), DIP_SKIP));
                p.window = Some(w * WIDER);
                p.recent.clear();
                self.put(legs, None);
                return;
            }
            None => w,
        };
        if end && all >= aim {
            // (What the start grew while the round trip told it a second
            // late, down at once.)
            p.window = Some(w * (aim / all).clamp(0.7, 1.0));
            trace!(
                "Lane relay: the legs to {peer} begun at {:.0} bytes, round trip {:.1} ms (aimed at {:.1})",
                p.window.unwrap_or_default(),
                all / 1e3,
                aim / 1e3
            );
            p.begun();
            self.put(legs, None);
            return;
        }
        let kept = if blind { &p.early } else { &p.recent };
        let last = kept.iter().rev().take(RECENT_GROW).map(|(rtt, _)| *rtt);
        let base = p.base(aim);
        let below = if start {
            aim
        } else {
            base + (aim - base) * EMPTY
        };
        let seen = median(last);
        // (In a start the median of the last probes decides, not each: a
        // line whose wait is longer under any load, by up to 40 ms in a
        // probe, kept a window there at a fifth of what the line needed for
        // 3 s. It grows up to what the rate of the legs needs at the aim,
        // with their most on the way per byte, and half again.)
        let most = p.most[usize::from(!blind)];
        // (At a send limit what the legs take into their sockets once there
        // is room again is no faster line.)
        let open = p.at_limit.is_none();
        if fills && !start && open && seen < below && rtt < below && p.got_faster(load.rate()) {
            p.faster();
            debug!(
                "Lane relay: the line to {peer} got faster ({:.1} Mbit/s at {:.0} ms): the window of the legs begins a new start",
                load.rate() * 8e-6,
                rtt / 1e3
            );
            self.put(legs, None);
            return;
        }
        if fills && seen < below && (start || rtt < below) {
            let step = if start {
                let needs = load.rate() * aim / 1e6 / most;
                (needs * START_ROOM / w).clamp(1.0, START_MAX)
            } else {
                (aim / seen).powf(RAMP).clamp(1.0, RAMP_MAX)
            };
            // (A start from the window of the transfers before ends at it: a
            // quarter more kept 85 to 95 ms for three seconds where 72 was
            // aimed at. Past it the round trip says.)
            let top = if start {
                p.seeded
                    .map_or(f64::INFINITY, |(s, n)| s * p.share(n) / p.share(p.legs))
            } else {
                f64::INFINITY
            };
            let w = (w * step).min(top.min(p.top(aim)).max(w));
            p.window = Some(w);
            trace!(
                "Lane relay: the legs to {peer} grow to {:.0} bytes (round trip {:.1} ms, {:.1} of the last, aimed at {:.1}, {:.1} Mbit/s)",
                w,
                rtt / 1e3,
                seen / 1e3,
                aim / 1e3,
                load.rate() * 8.0 / 1e6
            );
            self.put(legs, None);
        } else {
            trace!(
                "Lane relay: the legs to {peer} keep {w:.0} bytes (round trip {:.1} ms, {:.1} of the last, below {:.1}, filled {:.2})",
                rtt / 1e3,
                seen / 1e3,
                below / 1e3,
                on_way / room
            );
        }
    }

    /// The caps of `legs` into their counts (`busy`: those that are, at a
    /// tick).
    fn put(&self, legs: &[Leg], busy: Option<&BTreeSet<u64>>) {
        // (Once for all: a burst of connections must not cost its square.)
        let idle = |p: &Peer| p.idle().map(Arc::as_ptr).collect::<BTreeSet<_>>();
        let idle: BTreeMap<_, _> = self.peers.iter().map(|(to, p)| (to, idle(p))).collect();
        for (id, peer, counts) in legs {
            let busy = busy.is_none_or(|b| b.contains(id));
            let queue_ms = self.queue(*peer).0;
            let cap = self.peers.get(peer).filter(|_| queue_ms > 0).and_then(|p| {
                let idle = &idle[peer];
                let n = p.busy.max(p.fresh.len() - idle.len());
                let n = if busy { n.max(1) } else { n + 1 };
                let cap = p.cap(n, queue_ms, self.max)?;
                Some(if idle.contains(&Arc::as_ptr(counts)) {
                    cap.min(relay::LEG_CAP_MIN)
                } else {
                    cap
                })
            });
            if let Some(p) = self.peers.get(peer) {
                counts.anew.store(p.anew, Ordering::Relaxed);
            }
            let bound = self.bound(*peer, self.sending.contains(id));
            let grown = self.peers.get(peer).map_or(1.0, Peer::grown);
            give(counts, least(cap, bound), grown);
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
        let (queues, default) = (&self.queues, self.queue_ms);
        let limits = &self.limits;
        let passed = std::mem::take(&mut self.passed);
        let mut samples: BTreeMap<Ipv4Addr, BTreeMap<u8, u32>> = BTreeMap::new();
        for ((peer, lane), us) in floors {
            samples.entry(*peer).or_default().insert(*lane, *us);
        }
        for (peer, s) in &samples {
            self.peers.entry(*peer).or_default().floor.see(now, s);
        }
        // (Of every split: one whose peer is capped later counts from
        // then.)
        let moved = Self::moved(&mut self.seen, legs.iter());
        Self::hold(&mut self.held, &moved);
        // Only this tick consumes the marker. Faster cap samples must not
        // clear it, and an idle leg must not veto an unrelated transfer.
        let mut short: BTreeMap<Ipv4Addr, Short> = BTreeMap::new();
        for ((id, peer, counts), (_, _, d)) in legs.iter().zip(&moved) {
            let marked = counts.memory_bound.load(Ordering::Relaxed)
                && counts.memory_bound.swap(false, Ordering::Relaxed);
            if marked && (d.ns != 0 || d.out != 0) {
                trace!(
                    "Lane relay: split {id} to {peer} had less room than its cap: {} bytes, data waited {} ms",
                    d.out,
                    d.ns / 1_000_000
                );
            }
            short.entry(*peer).or_default().add(marked, d);
        }
        let run: BTreeSet<u64> = moved.iter().map(|(id, ..)| *id).collect();
        self.seen.retain(|id, _| run.contains(id));
        self.sampled.retain(|id, _| run.contains(id));
        self.held.retain(|id, _| run.contains(id));
        let per = Self::load(&self.held, &moved, ns(BUSY_MIN));
        let busy: BTreeSet<u64> = moved
            .iter()
            .filter(|(id, _, d)| d.ns >= ns(BUSY_MIN) && !Self::is_held(&self.held, *id))
            .map(|(id, ..)| *id)
            .collect();
        for peer in per.keys() {
            self.peers.entry(*peer).or_default();
        }
        // (Not `busy`: a leg that holds more than its share takes nothing
        // until that has left.)
        self.began.retain(|id, _| run.contains(id));
        self.sending.clear();
        let mut open: BTreeMap<Ipv4Addr, [usize; 3]> = BTreeMap::new();
        for (id, peer, d) in &moved {
            let began = *self.began.entry(*id).or_insert(now);
            let kind = if d.ns >= ns(BUSY_MIN) {
                self.sending.insert(*id);
                0
            } else if now.saturating_duration_since(began) < LIMIT_YOUNG {
                1
            } else {
                2
            };
            open.entry(*peer).or_default()[kind] += 1;
        }
        let max = f64::from(self.max);
        let on_line = self.wire.take();
        let took = self
            .at
            .replace(now)
            .map_or(1.0, |at| now.saturating_duration_since(at).as_secs_f64())
            .max(0.1);
        // (The legs to all peers check at once: those to one would find the
        // queue of those to another. Those whose number of lanes is tried do
        // not check, and the others do not wait for them.)
        let due = |p: &Peer| p.busy > 0 && !p.compared() && p.beside.is_some_and(|b| b.next <= 1);
        let check = self.peers.values().any(due);
        let mut ended = false;
        self.peers.retain(|peer, p| {
            let queue_ms = queue_of(queues, default, *peer);
            let load = per.get(peer).copied().unwrap_or_default();
            p.fresh.clear();
            p.open = open.get(peer).copied().unwrap_or_default();
            let carried = on_line.as_ref().map_or([load.out, load.back], |w| {
                w.get(peer).copied().unwrap_or_default()
            });
            p.idle.moved(now, carried, load.busy > 0);
            p.waited = p.waited.saturating_add(load.ns);
            p.only_held = load.held > 0 && load.busy == 0;
            p.memory_bound = short.get(peer).is_some_and(Short::limits);
            if queue_ms == 0 {
                // (Not capped: nothing of its transfers.)
                if p.window.is_some() {
                    p.forget();
                }
                p.busy = 0;
                p.unsettle();
                p.rtts.clear();
                p.answered = None;
                p.beside = None;
                p.freed = None;
                return per.contains_key(peer) || samples.contains_key(peer);
            }
            if p.busy > 0 && load.busy == 0 && p.window.is_some() {
                ended = true;
            }
            if p.beside.is_some() && p.busy == 0 && load.busy > 0 && p.gone() {
                // (The other's went while there was no transfer.)
                p.beside = None;
                p.window = None;
            }
            let wire = carried[0] as f64 / took;
            // (0: `auto` knows no rate yet.)
            let limit = limits.get(peer).map_or(0.0, |bps| *bps as f64 / 8.0);
            let passed = passed.get(peer);
            p.lets_out = passed.map_or(limit, |p| p.rate as f64 / 8.0);
            let full = passed
                .is_some_and(|p| p.allowed > 0 && p.bytes as f64 >= p.allowed as f64 * LIMIT_FULL);
            if limit > 0.0 && wire >= limit * LIMIT_NEAR || full {
                p.at_limit = Some(now);
            }
            // (A tunnel that has no limit any more holds nothing back.)
            let held = p.at_limit.is_some();
            p.at_limit = p
                .at_limit
                .filter(|at| p.lets_out > 0.0 && now < *at + LIMIT_HOLDS);
            if held && p.at_limit.is_none() {
                // (The pushes come as rarely as the limit needs them: from
                // here on the legs tell when one has to.)
                (p.next_push, p.interval) = (0, 0);
                p.growing = false;
            }
            if check && let Some(b) = &mut p.beside {
                b.next = b.next.min(1);
            }
            p.busy = load.busy;
            p.loaded = p.loaded.filter(|l| now < l.at + LOADED_HOLD);
            let smoothed = rtts.get(peer).and_then(|r| over(&p.floor, r));
            let seen = if p.busy > 0 {
                p.seen(now, smoothed)
            } else {
                p.rtts.clear();
                p.answered = None;
                None
            };
            if p.busy > 0 {
                p.used = Some(now);
                // (A peer without a round trip to aim at is not capped.)
                if p.window.is_none() && p.aim(p.busy, queue_ms).is_some() {
                    p.window = Some(p.first_window(now, p.busy));
                    p.legs = p.busy;
                    p.phase = Phase::Start;
                    p.started = 0;
                    p.tries = (0, 0);
                }
                if p.legs != p.busy {
                    p.window = p.window(p.busy);
                    if (p.legs > 1) != (p.busy > 1) {
                        p.ticks.clear();
                        p.end_push();
                    }
                    p.legs = p.busy;
                }
                let full = load.ns >= ns(FULL_MIN);
                if let Some((rtt, least)) = seen {
                    // (At a send limit the legs take what their sockets have
                    // room for, in bursts: what they carry on the line is
                    // their rate.)
                    let (rate, share) = if p.at_limit.is_some() {
                        (wire, p.share(p.legs))
                    } else {
                        let rate = load.rate();
                        let window = p.window.unwrap_or(f64::INFINITY);
                        (rate, rate * rtt / 1e6 / window)
                    };
                    let tick = Tick {
                        rate,
                        rtt,
                        least,
                        share,
                        wire,
                    };
                    if p.test.is_none() {
                        p.took.truncate(TOOK - 1);
                        p.took.push_front(rtt);
                    }
                    if !p.compared() {
                        p.steer(now, tick, full, queue_ms, *peer);
                    } else {
                        // (Longer than two numbers of lanes make it: the
                        // line got slower, or another's upload is there.
                        // The test gives way, and the caps see to it.)
                        let aim = p.aim(p.legs, queue_ms).unwrap_or(f64::INFINITY);
                        p.too_late = match p.lateness(rtt, aim) {
                            Some(0) => 0,
                            by => p.too_late.saturating_add(by.unwrap_or(0)),
                        };
                        p.follow_more(rtt, aim);
                    }
                } else if p.phase == Phase::Dip {
                    // (No probe told what it took.)
                    p.phase = Phase::Settle;
                    p.dip = None;
                }
                let most = max * count(p.legs);
                let least = (f64::from(relay::LEG_CAP_MIN) * count(p.legs)).min(most);
                // (Not while the number of lanes is tried: both numbers have
                // the same window, whichever of them reaches the limit.)
                let top = p
                    .aim(p.legs, queue_ms)
                    .filter(|_| !p.compared())
                    .map_or(f64::INFINITY, |aim| p.top(aim));
                p.window = p.window.map(|w| w.min(top).clamp(least, most));
                if p.phase == Phase::Steady
                    && p.test.is_none()
                    && p.beside.is_none()
                    && p.floor.wants_drain(now)
                {
                    p.floor.drained = true;
                    p.phase = Phase::Drain;
                    debug!(
                        "Lane relay: the legs to {peer} drain for a tick (the floor of a lane's round trip was not seen again)"
                    );
                }
            } else {
                // (The next transfer settles first: its slow start says
                // nothing of the window it has.)
                p.unsettle();
                if p.used
                    .is_some_and(|at| now.saturating_duration_since(at) >= PRIOR_HOLD)
                {
                    p.forget();
                }
            }
            if p.busy > 0
                && p.window.is_some()
                && (p.push.is_some()
                    || !matches!(p.phase, Phase::Steady | Phase::Settle)
                    || p.too_late >= LATE_TICKS)
            {
                p.varied = Some(now);
            }
            p.tell(now, &load, wire, seen.map(|s| s.0), queue_ms, *peer);
            per.contains_key(peer)
                || p.window.is_some()
                || p.seed.is_some()
                || samples.contains_key(peer)
        });
        if let Some(keep) = &mut self.keep {
            keep.due |= ended;
        }
        self.write_kept(now);
        self.put(legs, Some(&busy));
    }

    /// A new split to `peer` (its `counts`): its cap, and that of the
    /// others that began since the last tick, as shares of one more each.
    /// True where these are to be looked at again soon
    /// ([`Self::share_again`]) and nobody does yet.
    pub fn start(&mut self, peer: Ipv4Addr, counts: &Arc<Counts>) -> bool {
        let (queue_ms, max) = (self.queue(peer).0, self.max);
        let (limited, paced) = (self.limits.contains_key(&peer), self.paced(peer));
        if limited {
            self.peers.entry(peer).or_default();
        }
        let Some(p) = self.peers.get_mut(&peer) else {
            counts.cap.store(0, Ordering::Relaxed);
            return false;
        };
        let capped = queue_ms > 0 && p.aim(1, queue_ms).is_some();
        if !capped && !limited {
            counts.cap.store(0, Ordering::Relaxed);
            return false;
        }
        let first = p.busy == 0 && p.fresh.is_empty();
        if capped && first && p.met(Instant::now()) {
            p.uncap(OPEN_FIRST, 0.0, BESIDE_NEXT);
            p.legs = 1;
        } else if capped && p.window.is_none() {
            p.window = Some(p.first_window(Instant::now(), 1));
            p.legs = 1;
            p.phase = Phase::Start;
            p.started = 0;
        }
        counts.anew.store(p.anew, Ordering::Relaxed);
        p.fresh.push(counts.clone());
        p.apart = false;
        let look = capped
            && paced
            && p.fresh.len() > 1
            && p.look.replace(Instant::now() + SHARE_WAIT).is_none();
        let cap = capped
            .then(|| p.cap(p.busy + p.fresh.len(), queue_ms, max))
            .flatten();
        let cap = least(cap, self.bound(peer, true));
        if let Some(p) = self.peers.get(&peer) {
            for c in &p.fresh {
                give(c, cap, p.grown());
            }
        }
        look
    }

    /// The caps of the legs to `peer` that began since the last tick, by
    /// which of them had something to send once the last of them had
    /// [`SHARE_WAIT`] for it: these share the window, and one that only says a
    /// word now and then has the least of a leg, not a share the transfer it
    /// belongs to lacks. (iperf3 steers by a connection of its own, begun just
    /// before that of its data: the data had half the window until the next
    /// tick, up to a second, and a download of 4 s got 93.5 instead of 94.7
    /// Mbit/s.) One that sends later has its share from the next look on; until
    /// then all of them together have the window and that least. False where no
    /// two are left to look at (the tick came).
    ///
    /// Only while a send limit paces them ([`Self::paced`]). Without one the
    /// window grows over the share that lies idle, and at the tick the data has
    /// 2.7 times what it had: that fills the line, whose queue then sets the
    /// rate. With the whole from the start and no such step, downloads of 14 s
    /// got 1.9 ± 0.7 Mbit/s less.
    pub fn share_again(&mut self, peer: Ipv4Addr, now: Instant) -> bool {
        let (queue_ms, paced) = (self.queue(peer).0, self.paced(peer));
        let bound = self.bound(peer, true);
        let Some(p) = self.peers.get_mut(&peer) else {
            return false;
        };
        let from = p
            .look
            .filter(|_| queue_ms > 0 && paced && p.fresh.len() > 1);
        let Some(from) = from else {
            p.look = None;
            p.apart = false;
            return false;
        };
        p.apart = now >= from && p.fresh.iter().any(|c| waited(c));
        if p.apart {
            let cap = p.cap(p.busy + p.sharing(), queue_ms, self.max);
            let (each, grown) = (least(cap, bound), p.grown());
            let little = least(cap.map(|c| c.min(relay::LEG_CAP_MIN)), bound);
            for c in &p.fresh {
                give(c, if waited(c) { each } else { little }, grown);
            }
        }
        true
    }

    /// What the status shows of the caps of `peer`: where they hold.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    pub fn view(&self, peer: Ipv4Addr) -> Option<View> {
        let queue_ms = self.queue(peer).0;
        let p = self.peers.get(&peer).filter(|_| queue_ms > 0)?;
        let rate = p.rate(1).or(p.known(p.legs).best).filter(|r| *r > 0.0)?;
        Some(View {
            cap: p.allowed(p.legs, queue_ms)? as u64,
            rate: rate as u64,
            rtt_us: p.floor.rtt()?,
            aim_us: p.aim(p.legs, queue_ms)? as u32,
        })
    }
}

#[cfg(test)]
mod tests {
    use wanderlan_core::config::LaneAuto;

    use super::*;
    use crate::lanes::auto::{self, Law, Limits};

    const PEER: Ipv4Addr = Ipv4Addr::new(240, 0, 0, 2);

    /// What `legs` may hold together, in seconds at `rate` (bits/s; the
    /// kernel doubles what is set).
    fn holds(legs: &[Leg], rate: u64) -> f64 {
        legs.iter().map(|l| f64::from(cap(l)) * 16.0).sum::<f64>() / rate as f64
    }

    /// Under a send limit the legs together hold what leaves in half a
    /// second, capped by a queue or not: from their first byte on, also
    /// where a program opened all of them before it sends on any; one leg
    /// has it all, and without a limit nothing changes.
    #[test]
    fn under_a_send_limit_the_legs_hold_half_a_second_of_it() {
        const MAX: u32 = 4 << 20;
        let rate = 98_000_000;
        for queue_ms in [0, 10] {
            let mut caps = Caps::new(queue_ms, MAX);
            let mut now = Instant::now();
            let legs: Vec<Leg> = (0..60).map(leg).collect();
            // Without a limit: as before.
            caps.start(PEER, &legs[0].2);
            assert_eq!(cap(&legs[0]), 0, "{queue_ms}");
            caps.set_limits([(PEER, rate)].into());
            for l in &legs {
                caps.start(PEER, &l.2);
            }
            assert!((0.45..0.6).contains(&holds(&legs, rate)), "{queue_ms}");
            // Open and idle: the same at first, some times that later.
            now += S;
            caps.tick(now, &BTreeMap::new(), &BTreeMap::new(), &legs);
            let young = holds(&legs, rate);
            assert!((0.45..0.6).contains(&young), "{queue_ms}: {young}");
            now += LIMIT_YOUNG;
            caps.tick(now, &BTreeMap::new(), &BTreeMap::new(), &legs);
            let idle = holds(&legs, rate);
            assert!((1.0..2.5).contains(&idle), "{queue_ms}: {idle}");
            // They all send.
            for l in &legs {
                backlog(l, 900, 200_000);
            }
            now += S;
            caps.tick(now, &BTreeMap::new(), &BTreeMap::new(), &legs);
            let all = holds(&legs, rate);
            assert!((0.45..0.6).contains(&all), "{queue_ms}: {all}");
            // Most of them hold too much and take nothing for a while: they
            // count all the same.
            for _ in 0..6 {
                for (i, l) in legs.iter().enumerate() {
                    backlog(l, 1000, if i < 5 { 2_000_000 } else { 0 });
                }
                now += S;
                caps.tick(now, &BTreeMap::new(), &BTreeMap::new(), &legs);
            }
            let full = holds(&legs, rate);
            assert!((0.45..0.6).contains(&full), "{queue_ms}: {full}");
            // One goes on: what there is, as much as a leg has.
            for _ in 0..2 {
                backlog(&legs[7], 900, 12_000_000);
                now += S;
                caps.tick(now, &BTreeMap::new(), &BTreeMap::new(), &legs);
            }
            let one = holds(&legs[7..8], rate);
            assert!((0.45..0.6).contains(&one), "{queue_ms}: {one}");
            // The limit goes.
            caps.set_limits(BTreeMap::new());
            now += S;
            caps.tick(now, &BTreeMap::new(), &BTreeMap::new(), &legs);
            assert!(legs.iter().all(|l| cap(l) == 0), "{queue_ms}");
        }
    }

    /// A program opens a connection to steer by and one for its data: soon
    /// after its first bytes the data has the whole window, not only from the
    /// next tick on. Where the other one sends too, late or not, each has its
    /// half, and at no time do both have more than the window and the least of
    /// a leg.
    #[test]
    fn a_leg_with_nothing_to_send_leaves_the_window_to_the_one_that_has() {
        let mut caps = Caps::new(10, relay::LEG_SNDBUF);
        let now = Instant::now();
        caps.set_limits([(PEER, 1_000_000_000)].into());
        caps.tick(now, &floors(40_000), &Rtts::new(), &[]);
        let legs: Vec<Leg> = (0..3).map(leg).collect();
        let caps_of = |n: usize| legs[..n].iter().map(cap).collect::<Vec<_>>();
        assert!(!caps.start(PEER, &legs[0].2), "one has it all");
        let whole = cap(&legs[0]);
        assert!(!caps.share_again(PEER, now + S));
        assert_eq!(cap(&legs[0]), whole);
        assert!(caps.start(PEER, &legs[1].2), "two: looked at again");
        let half = cap(&legs[1]);
        assert!(half < whole / 10 * 7, "{half} of {whole}");
        assert!(caps.share_again(PEER, now + S));
        assert_eq!(caps_of(2), [half, half], "none sends yet");
        backlog(&legs[1], 60, 200_000);
        // What the device asked of the other may still be on its way.
        assert!(caps.share_again(PEER, now));
        caps.put(&legs[..2], None);
        assert_eq!(caps_of(2), [half, half], "too soon");
        assert!(caps.share_again(PEER, now + S));
        assert_eq!(caps_of(2), [relay::LEG_CAP_MIN, whole]);
        // What the probes between the ticks make of the window goes by the
        // same legs.
        caps.put(&legs[..2], None);
        assert_eq!(caps_of(2), [relay::LEG_CAP_MIN, whole]);
        backlog(&legs[0], 1, 2_000);
        assert!(caps.share_again(PEER, now + S));
        assert_eq!(caps_of(2), [half, half], "both send");
        // One more that begins has its share at once, nobody else looks, and
        // it has its time, too.
        assert!(!caps.start(PEER, &legs[2].2));
        let third = cap(&legs[2]);
        assert!(third < half);
        assert!(caps.share_again(PEER, now));
        assert_eq!(caps_of(3), [third; 3]);
        assert!(caps.share_again(PEER, now + S));
        assert_eq!(caps_of(3), [half, half, relay::LEG_CAP_MIN]);
        // From the tick on it goes by who was busy.
        caps.tick(now + S, &floors(40_000), &Rtts::new(), &legs);
        assert!(!caps.share_again(PEER, now + S));
        assert!(!caps.start(PEER, &legs[0].2));
        assert!(caps.start(PEER, &legs[1].2), "looked at again");
    }

    /// Without a send limit, and with one that has no rate yet, the legs that
    /// begin together share alike until the tick, and nobody looks. One whose
    /// limit goes in between has its share back.
    #[test]
    fn without_a_send_limit_the_new_legs_share_alike_until_the_tick() {
        for limits in [None, Some(0), Some(1_000_000_000)] {
            let mut caps = Caps::new(10, relay::LEG_SNDBUF);
            let now = Instant::now();
            caps.set_limits(limits.map(|rate| (PEER, rate)).into_iter().collect());
            caps.tick(now, &floors(40_000), &Rtts::new(), &[]);
            let legs: Vec<Leg> = (0..2).map(leg).collect();
            caps.start(PEER, &legs[0].2);
            let paced = limits.is_some_and(|rate| rate > 0);
            assert_eq!(caps.start(PEER, &legs[1].2), paced, "{limits:?}");
            let half = cap(&legs[1]);
            backlog(&legs[1], 60, 200_000);
            assert_eq!(caps.share_again(PEER, now + S), paced, "{limits:?}");
            caps.put(&legs, None);
            assert_eq!(cap(&legs[1]) > half, paced, "{limits:?}");
            assert_eq!(cap(&legs[0]) < half, paced, "{limits:?}");
            caps.set_limits(BTreeMap::new());
            assert!(!caps.share_again(PEER, now + S));
            caps.put(&legs, None);
            assert_eq!([cap(&legs[0]), cap(&legs[1])], [half; 2], "{limits:?}");
        }
    }

    /// How long this thread has computed so far: a clock that stands while a
    /// busy computer does something else.
    #[allow(unsafe_code)]
    fn computed() -> Duration {
        let mut t = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `t` lives for the call.
        assert_eq!(
            unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &raw mut t) },
            0
        );
        Duration::new(t.tv_sec as u64, t.tv_nsec as u32)
    }

    /// A burst of connections: a look at their shares costs their number, not
    /// its square (it holds the lock every new connection needs). So with 64
    /// times as many each costs the same, and not up to 64 times as much: two
    /// pointers compared for each pair already make it ten times as much.
    #[test]
    fn a_look_at_many_new_legs_is_cheap() {
        let each = [500, 32_000].map(|n| {
            let mut caps = Caps::new(10, relay::LEG_SNDBUF);
            let now = Instant::now();
            // (So high that what it leaves each of them is no bound here.)
            caps.set_limits([(PEER, 1_000_000_000_000)].into());
            caps.tick(now, &floors(40_000), &Rtts::new(), &[]);
            let legs: Vec<Leg> = (0..n).map(leg).collect();
            for l in &legs[..2] {
                caps.start(PEER, &l.2);
            }
            // (Starts do cost the square: each gives all before it a share.)
            let rest = legs[2..].iter().map(|l| l.2.clone());
            caps.peers.get_mut(&PEER).unwrap().fresh.extend(rest);
            backlog(&legs[0], 60, 200_000);
            let look = |_| {
                let began = computed();
                assert!(caps.share_again(PEER, now + 2 * S));
                caps.put(&legs, None);
                computed() - began
            };
            let least = (0..5).map(look).min().unwrap();
            assert!(cap(&legs[0]) > cap(&legs[1]));
            least / n as u32
        });
        assert!(each[1] < each[0] * 4, "{each:?} for each leg");
    }

    /// A limit without a rate yet: the legs together hold what one may; on
    /// a path that carried more lately, what that takes in half a second.
    #[test]
    fn a_send_limit_that_knows_no_rate_yet_bounds_the_legs_too() {
        const MAX: u32 = 4 << 20;
        let mut caps = Caps::new(0, MAX);
        let mut now = Instant::now();
        let legs: Vec<Leg> = (0..60).map(leg).collect();
        caps.set_limits([(PEER, 0)].into());
        caps.start(PEER, &legs[0].2);
        assert_eq!(cap(&legs[0]), MAX);
        for l in &legs[1..] {
            caps.start(PEER, &l.2);
        }
        assert!(legs.iter().all(|l| cap(l) == MAX / 60));
        // 60 legs that carry 250 MB a second: half of it, halved by what
        // the kernel doubles.
        for _ in 0..2 {
            for l in &legs {
                backlog(l, 900, 250_000_000 / 60);
            }
            now += S;
            caps.carried(Some([(PEER, [250_000_000, 0])].into()));
            caps.tick(now, &BTreeMap::new(), &BTreeMap::new(), &legs);
        }
        let all = legs.iter().map(|l| f64::from(cap(l))).sum::<f64>();
        assert!((60e6..65e6).contains(&all), "{all}");
    }

    /// A long path gets two round trips more; at a low rate no leg gets
    /// less than the least cap; the cap of a queue holds below the limit's.
    #[test]
    fn the_bound_of_a_send_limit_follows_the_path_and_has_a_least() {
        let legs = [leg(1)];
        let mut now = Instant::now();
        let mut caps = Caps::new(0, 64 << 20);
        let mut at = |rate: u64, floor: u32, sends: bool| {
            if sends {
                backlog(&legs[0], 900, 100_000);
            }
            now += S;
            caps.set_limits([(PEER, rate)].into());
            caps.tick(now, &floors(floor), &BTreeMap::new(), &legs);
            cap(&legs[0])
        };
        let long = f64::from(at(98_000_000, 200_000, true)) * 16.0 / 98e6;
        assert!((0.85..1.0).contains(&long), "{long}");
        // (The lowest of the floors holds from here on.)
        assert_eq!(at(1_000_000, 20_000, true), 1_000_000 / 16 * 54 / 100);
        assert_eq!(at(100_000, 20_000, true), LIMIT_LEAST);
        // One that sends nothing may begin at any time.
        assert_eq!(at(100_000, 20_000, false), relay::LEG_CAP_MIN);
        assert_eq!(
            [
                least(Some(7), Some(9)),
                least(Some(9), Some(7)),
                least(None, Some(7)),
                least(Some(7), None),
                least(None, None)
            ],
            [7, 7, 7, 7, 0]
        );
    }
    const S: Duration = Duration::from_secs(1);

    fn leg(id: u64) -> Leg {
        (id, PEER, Arc::new(Counts::default()))
    }

    /// `leg` was backlogged `ms` more and took `bytes` more.
    fn backlog(leg: &Leg, ms: u64, bytes: u64) {
        leg.2
            .backlog_ns
            .fetch_add(ms * 1_000_000, Ordering::Relaxed);
        leg.2.backlog_bytes.fetch_add(bytes, Ordering::Relaxed);
        leg.2.out.fetch_add(bytes, Ordering::Relaxed);
    }

    fn cap(leg: &Leg) -> u32 {
        leg.2.cap.load(Ordering::Relaxed)
    }

    fn floors(us: u32) -> BTreeMap<(Ipv4Addr, u8), u32> {
        (0..4)
            .map(|l| ((PEER, l), us + u32::from(l) * 100))
            .collect()
    }

    fn sending(us: f64) -> Rtts {
        [(PEER, (0..4).map(|l| (l, us as u32)).collect())].into()
    }

    /// The window of a CUBIC connection (packets): what it was at the last
    /// loss, and how long ago that is (s).
    #[derive(Debug, Clone, Copy)]
    struct Cubic {
        window: f64,
        most: f64,
        age: f64,
    }

    impl Cubic {
        const START: Self = Self {
            window: 10.0,
            most: 0.0,
            age: 0.0,
        };

        /// 10 ms at a round trip of `rtt` ms; `lost` where the FIFO
        /// overflows.
        fn step(&mut self, rtt: f64, lost: bool) {
            self.age += 0.01;
            if lost && self.age > rtt / 1e3 {
                self.most = self.window;
                self.window *= 0.7;
                self.age = 0.0;
            } else if self.most == 0.0 {
                self.window *= 2.0_f64.powf(10.0 / rtt);
            } else {
                let k = (self.most * 0.3 / 0.4).cbrt();
                self.window = self.window.max(0.4 * (self.age - k).powi(3) + self.most);
            }
        }
    }

    /// A line as the legs see it: what is on the way beyond what it holds
    /// waits in its FIFO, what is less leaves it idle.
    struct Line {
        /// Bytes per second.
        rate: f64,
        /// The round trip without a queue (ms): its least, and how much
        /// more it may take. The wait changes every 50 to 350 ms.
        base: f64,
        wait: f64,
        /// The FIFO (ms of the rate).
        fifo: f64,
        /// What another upload keeps in that FIFO (bytes).
        other: f64,
        /// One whose CUBIC fills it until it overflows.
        rival: Option<Cubic>,
        /// What its wait takes longer while the legs send at all (ms: a
        /// cable modem's grants, a busy mobile cell).
        loaded: f64,
        /// How often a wait is one of 150 to 500 ms instead (a mobile
        /// cell's: a ping of 829 ms where the median was 77).
        spike: f64,
        /// In how many ms it gets another rate, and which.
        change: Option<(f64, f64)>,
        now: f64,
        next: f64,
        random: u64,
    }

    impl Line {
        fn new(mbit: f64, base: f64, wait: f64) -> Self {
            Self {
                rate: mbit * 125_000.0,
                base,
                wait,
                fifo: 200.0,
                other: 0.0,
                rival: None,
                loaded: 0.0,
                spike: 0.0,
                change: None,
                now: 0.0,
                next: 0.0,
                random: 0x9e37_79b9_7f4a_7c15,
            }
        }

        /// From 0 to 1.
        fn roll(&mut self) -> f64 {
            self.random ^= self.random << 13;
            self.random ^= self.random >> 7;
            self.random ^= self.random << 17;
            (self.random >> 11) as f64 / (1u64 << 53) as f64
        }

        /// 10 ms with `bytes` on the way: the round trip (ms) and what it
        /// delivered.
        fn step(&mut self, bytes: f64) -> (f64, f64) {
            if let Some((ms, rate)) = &mut self.change {
                *ms -= 10.0;
                if *ms <= 0.0 {
                    self.rate = *rate;
                    self.change = None;
                }
            }
            self.next -= 10.0;
            if self.next <= 0.0 {
                self.next = 50.0 + 300.0 * self.roll();
                self.now = self.base + self.wait * self.roll();
                if self.spike > 0.0 && self.roll() < self.spike {
                    self.now = self.base + 150.0 + 350.0 * self.roll();
                }
            }
            let rival = self.rival.map_or(0.0, |r| r.window * 1500.0);
            let all = bytes + self.other + rival;
            let now = self.now + if bytes > 0.0 { self.loaded } else { 0.0 };
            let queued = (all - self.rate * now / 1e3).max(0.0);
            let queue = (queued / self.rate * 1e3).min(self.fifo);
            if let Some(r) = &mut self.rival {
                r.step(now + queue, queued / self.rate * 1e3 > self.fifo);
            }
            let took = (all / (now + queue) * 1e3).min(self.rate);
            (now + queue, took * bytes / all.max(1.0) / 100.0)
        }
    }

    /// The legs of a transfer over a line, under the caps.
    struct Lab {
        caps: Caps,
        line: Line,
        legs: Vec<Leg>,
        at: Instant,
        ids: u64,
        /// What the path keeps on the way per byte of buffer set, and how
        /// much more than [`SHARES`] it is.
        share: f64,
        over: f64,
        /// The floor of the subflows (ms), where it is not the line's least
        /// round trip.
        floor: Option<f64>,
        /// The probes are answered while the legs are busy.
        probes: bool,
        /// A split beside the transfers that brings what its seconds say,
        /// in turn (bytes).
        beside: Option<(Leg, &'static [u64])>,
        ticks: usize,
        /// What legs without a cap take into their buffers in the first
        /// second of a transfer beyond what the line carries (bytes), and
        /// what a transfer has on the way in its first second before the
        /// caps hold (bytes).
        fill: f64,
        burst: f64,
        /// What the line carried to the peer since the last tick (bytes).
        wire: f64,
        /// What the congestion control of the legs keeps on the way at most,
        /// in times what the path holds at the best rate of the last second
        /// (BBR: 2.3 with one leg on an emulated line, 2.9 with four), and
        /// that rate (bytes per second).
        keeps: f64,
        bandwidth: f64,
        /// The least round trip of each of the last ten seconds (ms): what
        /// that takes for the path beside another upload.
        least: VecDeque<f64>,
        /// The send limit of the tunnel (bytes per second): what the legs
        /// hold beyond it waits in the box, where no probe sees it.
        limit: f64,
        /// How long a packet waits there at most (ms), the rest stays in
        /// the sockets.
        in_box: f64,
        /// What a stream beside the legs takes of the limit first (bytes
        /// per second), whether others take what both leave of it, the
        /// limit in force in times itself (`auto` tries more), and what it
        /// counted.
        stream: f64,
        filled: bool,
        tried: f64,
        counted: Passed,
        /// The bytes in the sockets of the legs, where their writers fill
        /// them only once a third is free: they take them in bursts.
        sockets: Option<f64>,
        /// A lane is stuck: the legs get this part of what there is until
        /// they have more than twice the window of the second before, which
        /// is here, and the tick when they had.
        stuck: f64,
        before: f64,
        freed: Option<usize>,
        /// An outage of the path: in how many ms, for how long, and whether
        /// the path holds the probes until it is back (a mobile cell), not
        /// loses them.
        outage: Option<(f64, f64, bool)>,
    }

    /// The longest that a probe waits for its answer (ms).
    const PROBE_WAITS: f64 = 1000.0;

    /// A second of a transfer: the rate of the line it used, the median
    /// round trip (ms).
    #[derive(Debug, Clone, Copy)]
    struct Second {
        used: f64,
        rtt: f64,
    }

    impl Lab {
        /// (Its peer is ready only when the probes count, [`IDLE_FROM`].)
        fn new(line: Line) -> Self {
            let at = Instant::now();
            let mut caps = Caps::new(10, relay::LEG_SNDBUF);
            caps.from = at;
            Self {
                caps,
                line,
                legs: Vec::new(),
                at,
                ids: 0,
                share: 1.0,
                over: 1.0,
                floor: None,
                probes: true,
                beside: None,
                ticks: 0,
                fill: 0.0,
                burst: 0.0,
                wire: 0.0,
                keeps: f64::INFINITY,
                bandwidth: 0.0,
                least: VecDeque::new(),
                limit: f64::INFINITY,
                stream: 0.0,
                filled: false,
                tried: 1.0,
                counted: Passed::default(),
                sockets: None,
                stuck: 1.0,
                before: f64::INFINITY,
                freed: None,
                in_box: 100.0,
                outage: None,
            }
        }

        /// The tunnel has a send limit of `mbit` from here on, or none.
        fn limited(&mut self, mbit: Option<f64>) {
            self.limit = mbit.map_or(f64::INFINITY, |m| m * 125_000.0);
            let limits = mbit.map(|m| (PEER, (m * 1e6) as u64));
            self.caps.set_limits(limits.into_iter().collect());
        }

        /// 10 ms of an outage, where there is one now: whether it holds the
        /// probes; and whether it just ended.
        fn away(&mut self) -> (Option<bool>, bool) {
            let Some((until, lasts, holds)) = &mut self.outage else {
                return (None, false);
            };
            *until -= 10.0;
            if *until >= 0.0 {
                return (None, false);
            }
            *lasts -= 10.0;
            let holds = *holds;
            if *lasts >= 0.0 {
                return (Some(holds), false);
            }
            self.outage = None;
            (None, true)
        }

        /// `n` seconds without a transfer, a probe every 5 s.
        fn idle(&mut self, n: u32) {
            self.legs.clear();
            for i in 0..n {
                let mut rtt = Duration::ZERO;
                for j in 1..=100 {
                    rtt = Duration::from_secs_f64(self.line.step(0.0).0 / 1e3);
                    if j % 20 == 0 {
                        self.at += S / 5;
                        if self.caps.wanted().next().is_some() {
                            self.caps.answered(self.at, PEER, rtt, &[]);
                        }
                    }
                }
                if i % 5 == 0 {
                    self.caps.probed(&[(PEER, (self.at, rtt))].into());
                }
                self.tick(&Rtts::new());
            }
        }

        fn tick(&mut self, rtts: &Rtts) {
            let floors = (0..4)
                .map(|l| {
                    (
                        (PEER, l),
                        (self.floor.unwrap_or(self.line.base) * 1e3) as u32,
                    )
                })
                .collect();
            let mut legs = self.legs.clone();
            let mut back = 0;
            if let Some((leg, seconds)) = &self.beside {
                back = seconds[self.ticks % seconds.len()];
                leg.2.back.fetch_add(back, Ordering::Relaxed);
                legs.push(leg.clone());
            }
            self.ticks += 1;
            let out = std::mem::take(&mut self.wire) as u64;
            self.caps.carried(Some([(PEER, [out, back])].into()));
            let mut counted = BTreeMap::new();
            if self.limit.is_finite() {
                let allowed = self.limit * self.tried;
                let left = out as f64 + self.stream;
                let left = if self.filled { left.max(allowed) } else { left };
                self.counted.bytes += left as u64;
                self.counted.allowed += allowed as u64;
                self.counted.rate = (self.limit * 8.0) as u64;
                counted.insert(PEER, self.counted);
            }
            self.caps.let_out(counted);
            self.caps.tick(self.at, &floors, rtts, &legs);
        }

        fn begin(&mut self, legs: usize) {
            self.share = SHARES[legs.clamp(1, 4) - 1] * self.over;
            for _ in 0..legs {
                self.ids += 1;
                let l = leg(self.ids);
                self.caps.start(PEER, &l.2);
                self.legs.push(l);
            }
        }

        /// `n` seconds of `legs` connections.
        fn run(&mut self, legs: usize, n: usize) -> Vec<Second> {
            self.begin(legs);
            let legs = std::mem::take(&mut self.legs);
            self.seconds(legs, n, 20_000.0)
        }

        /// `n` seconds of `legs`, whose congestion control lets `ramp` on
        /// the way at first.
        fn seconds(&mut self, legs: Vec<Leg>, n: usize, mut ramp: f64) -> Vec<Second> {
            self.legs = legs;
            let fresh = ramp.is_finite();
            let mut out = Vec::with_capacity(n);
            // (The probes that the path holds, by how long: ms.)
            let mut held: Vec<f64> = Vec::new();
            for second in 0..n {
                let first = fresh && second == 0;
                let mut rtts = Vec::new();
                let (mut bytes, mut smooth, mut all) = (0.0, 0.0, 0.0);
                for i in 1..=100 {
                    let room: f64 = self
                        .legs
                        .iter()
                        .map(|l| match cap(l) {
                            0 => f64::from(relay::LEG_SNDBUF),
                            c => f64::from(c),
                        })
                        .sum();
                    // (A writer is woken in steps: what is on the way
                    // swings around its share.)
                    let swing = 0.9 + 0.2 * self.line.roll();
                    let mut on_way = (room * self.share * swing).min(ramp);
                    if first {
                        on_way = on_way.max(self.burst);
                    }
                    ramp *= 1.15;
                    let path = self.line.now + self.line.loaded;
                    let path = if self.line.rival.is_some() {
                        self.least
                            .iter()
                            .copied()
                            .fold(f64::INFINITY, f64::min)
                            .min(1e3)
                    } else {
                        path
                    };
                    let least = self.line.rate / 100.0;
                    let holds = self.bandwidth.max(least) * path.max(self.line.base) / 1e3;
                    on_way = on_way.min(self.keeps * holds);
                    let mut waits = 0.0;
                    if i == 1 && self.stuck < 1.0 {
                        if room > self.before * 2.0 {
                            self.stuck = 1.0;
                            self.freed = Some(self.ticks);
                        }
                        self.before = room;
                    }
                    if let Some(held) = self.sockets {
                        on_way = on_way.min(held.max(3_000.0));
                    }
                    let limit = (self.limit * self.tried - self.stream).max(1.0) * self.stuck;
                    if limit < self.line.rate {
                        let rtt = rtts.last().copied().unwrap_or(path);
                        let passes = on_way.min(limit * rtt.max(path) / 1e3);
                        waits = ((on_way - passes) / limit * 1e3).min(self.in_box);
                        on_way = passes;
                    }
                    let (gone, back) = self.away();
                    if let Some(holds) = gone {
                        // (The legs have a backlog, and take nothing.)
                        held.iter_mut().for_each(|ms| *ms += 10.0);
                        held.retain(|ms| *ms <= PROBE_WAITS);
                        if i % 20 == 0 {
                            self.at += S / 5;
                            self.take(200, bytes);
                            bytes = 0.0;
                            if holds {
                                held.push(0.0);
                            }
                        }
                        continue;
                    }
                    if back {
                        ramp = 20_000.0;
                        for ms in std::mem::take(&mut held) {
                            let rtt = Duration::from_secs_f64((ms + path) / 1e3);
                            self.caps.answered(self.at, PEER, rtt, &self.legs);
                        }
                    }
                    let (rtt, took) = self.line.step(on_way);
                    self.bandwidth = (self.bandwidth * 0.985).max(took * 100.0);
                    rtts.push(rtt);
                    all += took;
                    if let Some(held) = &mut self.sockets {
                        let full = room * self.share;
                        *held = (*held - took).max(0.0);
                        if *held <= full * 2.0 / 3.0 {
                            bytes += full - *held;
                            *held = full;
                        }
                    } else {
                        bytes += took;
                    }
                    smooth = if smooth == 0.0 {
                        rtt + waits
                    } else {
                        smooth + (rtt + waits - smooth) / 4.0
                    };
                    if i % 20 == 0 {
                        self.at += S / 5;
                        self.take(200, bytes);
                        bytes = 0.0;
                        if self.probes && self.caps.wanted().next().is_some() {
                            let rtt = Duration::from_secs_f64(rtt / 1e3);
                            self.caps.answered(self.at, PEER, rtt, &self.legs);
                        }
                    }
                }
                if first && self.legs.iter().all(|l| cap(l) == 0) {
                    let each = self.fill / self.legs.len() as f64;
                    for l in &self.legs {
                        l.2.out.fetch_add(each as u64, Ordering::Relaxed);
                    }
                }
                self.wire += all;
                // (What the kernel smooths reads too high.)
                self.tick(&sending(smooth * 1e3 + 15_000.0));
                rtts.sort_by(f64::total_cmp);
                if self.least.len() >= 10 {
                    self.least.pop_front();
                }
                self.least.extend(rtts.first());
                out.push(Second {
                    used: all / self.line.rate,
                    rtt: rtts.get(rtts.len() / 2).copied().unwrap_or(0.0),
                });
            }
            out
        }

        /// `n` seconds more of the same connections, the floor of their
        /// subflows still `floor` (ms).
        fn more(&mut self, n: usize, floor: f64) -> Vec<Second> {
            let legs = std::mem::take(&mut self.legs);
            let share = self.share;
            let base = self.floor.replace(floor);
            let run = self.seconds(legs, n, f64::INFINITY);
            self.floor = base;
            self.share = share;
            run
        }

        /// A restart of the daemon: what the caps kept goes through their
        /// file in `dir` into new ones, which measure the line anew
        /// (`idle` s).
        fn restart(&mut self, dir: &std::path::Path, idle: u32) {
            let path = dir.join(super::super::CAPS);
            self.caps.keep = Some(Keep {
                path: path.clone(),
                at: None,
                due: true,
                writing: None,
            });
            self.caps.write_kept(self.at);
            if let Some(w) = self.caps.keep.as_mut().and_then(|k| k.writing.take()) {
                w.join().unwrap();
            }
            self.caps = Caps::new(10, relay::LEG_SNDBUF);
            self.caps.keep_in(path);
            self.idle(idle);
        }

        /// The legs took `bytes` together, backlogged `ms`.
        fn take(&mut self, ms: u64, bytes: f64) {
            let each = bytes / self.legs.len() as f64;
            for l in &self.legs {
                backlog(l, ms, each as u64);
            }
        }
    }

    /// The share of the line used, and the median of the round trips.
    fn sums(seconds: &[Second]) -> (f64, f64) {
        let used = seconds.iter().map(|s| s.used).sum::<f64>() / seconds.len() as f64;
        let mut rtts: Vec<f64> = seconds.iter().map(|s| s.rtt).collect();
        rtts.sort_by(f64::total_cmp);
        (used, rtts[rtts.len() / 2])
    }

    #[test]
    fn a_line_whose_wait_grows_under_any_load_gets_its_rate_from_the_first_transfer_on() {
        // A real line (rec5): 33 ms and up to 30 more without load (48 in
        // the median), 15 more under any load (a cable modem's grants), 90
        // Mbit/s; four legs keep 0.6 on the way per byte of their buffers,
        // one 1.0. Single probes of 75 to 86 ms kept the start's window
        // there at 154 KB to 600 KB for 3 s, as if the queue were full; the
        // window after it waited for the share of 1.7 that was assumed,
        // and each push took a third of it (a lane seemed stuck below 1.0):
        // a first download got 43, 80, 80 and 90 Mbit/s per 5 s. A restart
        // of the daemons forgot the window of the transfers before, and a
        // long idle too.
        let dir = std::env::temp_dir().join(format!("wl-caps-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for seed in 1..=8u64 {
            for (legs, over) in [(4, 0.35), (1, 1.0)] {
                let mut lab = Lab::new(Line::new(90.0, 33.0, 30.0));
                lab.line.random = seed * 0x1234_5678_9abc_def1;
                lab.line.loaded = 15.0;
                lab.burst = 1.2e6;
                lab.over = over;
                lab.idle(70);
                for after in ["nothing", "a transfer", "a long idle", "a restart"] {
                    match after {
                        "a transfer" => lab.idle(10),
                        "a long idle" => lab.idle(PRIOR_HOLD.as_secs() as u32 + 60),
                        "a restart" => lab.restart(&dir, 70),
                        _ => {}
                    }
                    let run = lab.run(legs, 20);
                    let first = sums(&run[..5]).0;
                    let (used, rtt) = sums(&run);
                    let idle = lab.caps.peers[&PEER].unloaded().map_or(0.0, |u| u.0) / 1e3;
                    let what = format!(
                        "seed {seed}, {legs} legs after {after}: {first:.3} in 5 s, {used:.3}, {rtt:.1} ms (idle {idle:.1}): {:?}",
                        run.iter()
                            .map(|s| (s.used * 100.0).round())
                            .collect::<Vec<_>>()
                    );
                    assert!(rtt <= idle + 30.0, "{what}");
                    // (A peer never seen: its first 5 s are what the
                    // start finds out, the rest is the line's.)
                    if after == "nothing" {
                        assert!(first >= 0.7 && sums(&run[5..]).0 >= 0.95, "{what}");
                    } else {
                        // (Nor more ping in them.)
                        let early = sums(&run[..5]).1;
                        assert!(
                            first >= 0.93 && used >= 0.95 && early <= idle + 30.0,
                            "{what}, {early:.1} ms in 5 s"
                        );
                    }
                }
            }
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A busy mobile cell (rec6): 42 ms and up to 70 more without load
    /// (77 in the median), now and then 150 to 500 more, and 45 more under
    /// any load (others' traffic, the cell's grants), 40 Mbit/s. The probes
    /// beside one leg took 110 to 140 ms whatever its window was; the aim of
    /// 102 took a third of the window and a quarter of the rate (30 Mbit/s
    /// where legs without a cap got 40, at 260 ms), at a ping of 127.
    fn busy_cell(seed: u64) -> Lab {
        let mut lab = Lab::new(Line::new(40.0, 42.0, 70.0));
        lab.line.random = seed * 0x1234_5678_9abc_def1;
        lab.line.loaded = 45.0;
        lab.line.spike = 0.02;
        lab
    }

    #[test]
    fn on_a_busy_cell_that_takes_longer_under_any_load_the_legs_get_its_rate() {
        // Three transfers of 30 s, 15 s apart, of one leg and of four. (Before
        // the dips: 23 to 86 % of the line in each, 50 % in the mean, at the
        // idle median and 34 to 59 ms. The first finds out within some
        // seconds; a dip that comes late, or never, keeps one at 75 %. Where
        // one dip lifted the aim the first had 0.95 from their second 12 on,
        // but so did a line that only moves: [`Peer::takes`].)
        let (mut first, mut later) = (Vec::new(), Vec::new());
        for seed in 1..=8 {
            for (legs, over) in [(1, 1.0), (4, 0.6)] {
                let mut lab = busy_cell(seed);
                lab.over = over;
                lab.idle(120);
                for run in 0..3 {
                    let got = lab.run(legs, 30);
                    let idle = lab.caps.peers[&PEER].unloaded().map_or(0.0, |u| u.0) / 1e3;
                    let (used, rtt) = sums(&got);
                    let what = format!(
                        "seed {seed}, {legs} legs, run {run}: {used:.3}, {rtt:.1} ms (idle {idle:.1}): {:?}",
                        got.iter()
                            .map(|s| (s.used * 100.0).round())
                            .collect::<Vec<_>>()
                    );
                    assert!(rtt <= idle + OVER_BUSY / 1e3 + 10.0, "{what}");
                    if run == 0 {
                        let late = sums(&got[12..]).0;
                        assert!(late >= 0.7, "{what}");
                        first.push(late);
                    } else {
                        assert!(used >= 0.7, "{what}");
                        later.push(used);
                    }
                    lab.idle(15);
                }
            }
        }
        let mean = |v: &[f64]| v.iter().sum::<f64>() / v.len() as f64;
        let (first, later) = (mean(&first), mean(&later));
        assert!(first >= 0.88 && later >= 0.91, "{first:.3}, {later:.3}");
    }

    #[test]
    fn a_cell_that_calms_down_gets_its_short_round_trip_back() {
        for seed in 1..=8 {
            let mut lab = busy_cell(seed);
            lab.idle(120);
            lab.run(1, 30);
            // (A dip that by chance took less lifts it off again for some
            // seconds: from a moment on in which the aim stands on it.)
            for _ in 0..60 {
                if lab.caps.peers[&PEER].loaded.is_some() {
                    break;
                }
                lab.more(1, 42.0);
            }
            let p = &lab.caps.peers[&PEER];
            let busy = p.aim(1, 10).unwrap_or(0.0) / 1e3;
            let idle = p.unloaded().map_or(0.0, |u| u.0) / 1e3;
            assert!(
                busy >= idle + 40.0,
                "seed {seed}: aimed at {busy:.1}, idle {idle:.1}"
            );
            // No longer under load: the check of a minute finds it (or the
            // one after it: the wait alone takes up to 70 ms, and one dip in
            // ten sees long ones only), the window goes down in some seconds
            // after.
            lab.line.loaded = 0.0;
            lab.line.spike = 0.0;
            let mut got = Vec::new();
            for _ in 0..160 {
                got.extend(lab.more(1, 42.0));
            }
            let p = &lab.caps.peers[&PEER];
            let aim = p.aim(1, 10).unwrap_or(0.0) / 1e3;
            let (used, rtt) = sums(&got[150..]);
            let what = format!(
                "seed {seed}: {used:.3}, {rtt:.1} ms, aimed at {aim:.1} (idle {idle:.1}, {busy:.1} before)"
            );
            assert!(
                p.loaded.is_none() && aim <= idle + OVER_MAX / 1e3 + 1.0,
                "{what}"
            );
            assert!(used >= 0.95 && rtt <= idle + 30.0, "{what}");
        }
    }

    #[test]
    fn what_the_caps_kept_holds_a_week_and_only_where_it_makes_sense() {
        let dir = std::env::temp_dir().join(format!("wl-kept-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(super::super::CAPS);
        let now = unix_now();
        let old = now - SEED_HOLD.as_secs_f64() - 60.0;
        std::fs::write(
            &path,
            format!(
                r#"{{"240.0.0.2": {{"window": 1300000.0, "legs": 4, "shares": [1.0, 1.0, 1.0, 0.6], "t": {now}}},
                    "240.0.0.3": {{"window": 1300000.0, "legs": 4, "t": {old}}},
                    "240.0.0.4": {{"window": 900000.0, "legs": 9, "shares": [1.0, 1.0, 1.0, 0.1], "t": {now}}},
                    "240.0.0.5": {{"window": -1.0, "legs": 1, "t": {now}}}}}"#
            ),
        )
        .unwrap();
        let mut caps = Caps::new(10, relay::LEG_SNDBUF);
        caps.keep_in(path.clone());
        let peer = |n: u8| caps.peers.get(&Ipv4Addr::new(240, 0, 0, n));
        let p = peer(2).unwrap();
        assert_eq!(p.seed.map(|s| (s.0, s.1)), Some((1_300_000.0, 4)));
        assert_eq!(p.shares, Some([1.0, 1.0, 1.0, 0.6]));
        // (Three quarters of it, by what four legs keep.)
        let mut p2 = Peer {
            seed: p.seed,
            shares: p.shares,
            ..Peer::default()
        };
        assert!((p2.first_window(Instant::now(), 4) - 975_000.0).abs() < 1.0);
        assert!(peer(3).is_none() && peer(5).is_none());
        let p = peer(4).unwrap();
        assert_eq!(p.seed.map(|s| s.1), Some(4));
        assert!(p.shares.is_none());
        // (A file that is no such one: nothing, and the caps run.)
        std::fs::write(&path, "[1, 2").unwrap();
        let mut caps = Caps::new(10, relay::LEG_SNDBUF);
        caps.keep_in(path);
        assert!(caps.peers.is_empty() && caps.keep.is_some());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn on_a_line_whose_wait_varies_the_legs_keep_its_rate_and_a_short_round_trip() {
        // A mobile line: 36 ms and 0 to 40 more (56 in the median), one
        // connection and four, both its rates, a first transfer and those
        // after it.
        for mbit in [46.0, 98.0] {
            for seed in 1..=8 {
                let mut lab = Lab::new(Line::new(mbit, 36.0, 40.0));
                lab.line.random = seed * 0x1234_5678_9abc_def1;
                lab.idle(300);
                for legs in [1, 4, 1, 4] {
                    let run = lab.run(legs, 60);
                    let (used, rtt) = sums(&run);
                    let what =
                        format!("{mbit} Mbit/s, {legs} legs, seed {seed}: {used:.3}, {rtt:.1} ms");
                    assert!(used >= 0.95, "{what}");
                    assert!(rtt <= 56.0 + 30.0, "{what}");
                    for five in run[5..].chunks(5) {
                        assert!(sums(five).0 >= 0.9, "{what}: {five:?}");
                    }
                    lab.idle(5);
                }
            }
        }
    }

    /// What a stream from the peer brought in the seconds of a real upload
    /// beside it (bytes; traced on the line of
    /// [`a_stream_beside_keeps_neither_the_wait_nor_the_rate_from_the_legs`]).
    const BESIDE: [u64; 22] = [
        507_000, 3_000, 129_000, 422_000, 127_000, 643_000, 130_000, 430_000, 130_000, 587_000,
        55_000, 338_000, 257_000, 130_000, 428_000, 130_000, 646_000, 0, 109_000, 612_000, 130_000,
        428_000,
    ];

    #[test]
    fn a_stream_beside_keeps_neither_the_wait_nor_the_rate_from_the_legs() {
        // A real line: 58 Mbit/s up, a round trip of 30 ms and up to 40 more
        // (50 in the median), and beside the transfers a stream from the
        // peer of 2.3 Mbit/s in bursts. Its probes without load were too few
        // (the relay moved more than next to nothing all the time), the aim
        // was the floor and 25 ms (and 10 for four legs), and the legs got
        // half of the line, also after transfers that told what the line
        // carries.
        for seed in 1..=8 {
            let mut lab = Lab::new(Line::new(58.0, 30.0, 40.0));
            lab.line.random = seed * 0x1234_5678_9abc_def1;
            lab.beside = Some((leg(1_000), &BESIDE));
            lab.idle(45);
            // (The first transfer after the start: nothing tells yet what
            // the line carries, the probes while no leg was busy the wait.)
            let (used, rtt) = sums(&lab.run(4, 15)[3..]);
            let idle = lab.caps.peers[&PEER].unloaded().map_or(0.0, |u| u.0) / 1e3;
            let what = format!("seed {seed}, the first: {used:.3}, {rtt:.1} ms, {idle:.1}");
            assert!(used >= 0.95, "{what}");
            assert!(
                (45.0..=56.0).contains(&idle) && rtt <= idle + 30.0,
                "{what}"
            );
            for legs in [1, 4, 1] {
                lab.idle(45);
                let run = lab.run(legs, 20);
                let (used, rtt) = sums(&run[3..]);
                // (The median of the probes without load: about 50 ms.)
                let p = &lab.caps.peers[&PEER];
                let idle = p.unloaded().map_or(0.0, |u| u.0) / 1e3;
                let what = format!("seed {seed}, {legs} legs: {used:.3}, {rtt:.1} ms, {idle:.1}");
                assert!(used >= 0.95, "{what}");
                assert!(
                    (45.0..=56.0).contains(&idle) && rtt <= idle + 30.0,
                    "{what}"
                );
                // (After a transfer the stream is next to nothing.)
                assert!(p.idle.rtts.len() >= IDLE_MIN, "{what}");
            }
        }
    }

    #[test]
    fn a_dip_lasts_until_its_probes_see_what_the_legs_wrote_before_gone() {
        // 2.7 MB at 52 Mbit/s (410 ms), probes of 212 ms: in a dip of one
        // second those of its second half still had 112 ms where the line
        // was empty at 60.
        assert_eq!(drains(0.41, 0.147, 212_000.0), 2);
        assert_eq!(drains(0.41, 0.147, 0.0), 1);
        // (A busy cell's: one, as before.)
        assert_eq!(drains(0.154, 0.5, 150_000.0), 1);
    }

    #[test]
    fn a_drop_around_a_dip_opens_the_legs_to_no_other() {
        // What the probes took before and in the dip, and the part of their
        // rate the legs had in it: another's upload; a drop in the dip; a drop
        // before it, whose queue did not leave in it.
        for (before, late, part, opens, asked) in [
            (150.0, 148.0, 0.5, true, true),
            (106.0, 169.0, 0.5, false, false),
            (219.0, 148.0, 0.9, false, true),
        ] {
            let mut lab = Lab::new(Line::new(300.0, 60.0, 0.0));
            lab.idle(60);
            lab.run(4, 20);
            let now = lab.at;
            let p = lab.caps.peers.get_mut(&PEER).unwrap();
            // (They deliver far less than their best, as beside another.)
            let dip = Tick {
                rate: p.known(4).best.unwrap() * 0.6,
                rtt: before * 1e3,
                least: before * 1e3,
                ..p.ticks.back().copied().unwrap()
            };
            (p.dip, p.dip_last) = (Some(dip), dip.rate);
            (p.late, p.late_least) = (Some(late * 1e3), late * 1e3);
            let wire = dip.rate * part;
            p.dipped(now, Tick { wire, ..dip }, 10, PEER);
            assert_eq!(p.beside.is_some(), opens, "{before} ms, {late} in the dip");
            assert_eq!(p.asked, asked);
        }
    }

    #[test]
    fn a_line_that_got_faster_forgets_the_upload_that_may_come_back() {
        // A check found the legs alone at 49 Mbit/s; 38 at 190 ms look like
        // the other's return, but not after the line was faster meanwhile.
        for faster in [false, true] {
            let mut lab = Lab::new(Line::new(50.0, 60.0, 0.0));
            lab.idle(60);
            lab.run(4, 20);
            let p = lab.caps.peers.get_mut(&PEER).unwrap();
            p.freed = Some(Freed {
                left: FREE_TICKS,
                wire: 49.0 * 125_000.0,
                every: BESIDE_NEXT,
            });
            if faster {
                p.faster();
            }
            let fall = Tick {
                rate: 38.0 * 125_000.0,
                rtt: 190_000.0,
                least: 190_000.0,
                share: 1.0,
                wire: 38.0 * 125_000.0,
            };
            p.phase = Phase::Steady;
            p.ticks = [fall].into();
            assert_eq!(p.back_again(fall, 75_000.0, PEER), !faster);
        }
    }

    #[test]
    fn the_first_transfer_of_a_daemon_gets_most_of_a_busy_cell() {
        // 40 Mbit/s, 42 ms and up to 70 more, 45 more under any load: the
        // start ended on its first window, as 125 ms are over the aim of 105
        // without a byte of queue, and a dip told that the line takes that
        // long after 5 to 20 s. In the seconds 3 to 18 one leg had 0.76 of
        // the line and four 0.64 of it. (0.90 and 0.82 where one dip, or any
        // gain of the start's larger window, lifted the aim: [`Peer::takes`].)
        for (legs, over, keeps, least) in [(1, 1.28, 2.3, 0.84), (4, 0.6, 2.9, 0.75)] {
            let mut used = Vec::new();
            for seed in 1..=40u64 {
                let mut line = Line::new(40.0, 42.0, 70.0);
                (line.loaded, line.spike) = (45.0, 0.02);
                line.random = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
                let mut lab = Lab::new(line);
                (lab.over, lab.keeps) = (over, keeps);
                lab.idle(60);
                used.push(sums(&lab.run(legs, 18)[3..]).0);
            }
            let all = mean(used.iter().copied()).unwrap();
            assert!(all >= least, "{legs} legs: {all:.3}, {used:.2?}");
        }
    }

    #[test]
    fn no_first_transfer_on_a_busy_cell_stays_at_a_small_window() {
        // One in eight did in the lab ([`TRIES`]): from second 12 on these had
        // less than 0.7 of the line, some of them less than a half.
        for (legs, over, keeps) in [(1, 1.28, 2.3), (4, 0.6, 2.9)] {
            let mut used = Vec::new();
            for seed in 1..=120u64 {
                let mut line = Line::new(40.0, 42.0, 70.0);
                (line.loaded, line.spike) = (45.0, 0.02);
                line.random = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
                let mut lab = Lab::new(line);
                (lab.over, lab.keeps) = (over, keeps);
                lab.idle(60);
                used.push(sums(&lab.run(legs, 39)[12..]).0);
            }
            let all = mean(used.iter().copied()).unwrap();
            let under = |part: f64| used.iter().filter(|u| **u < part).count();
            let (low, half) = (under(0.7), under(0.5));
            assert!(
                all >= 0.9 && low <= 8 && half == 0,
                "{legs} legs: {all:.3}, {low} under 0.7, {half} under 0.5: {used:.2?}"
            );
        }
    }

    #[test]
    fn a_switch_to_no_cap_and_back_keeps_what_the_relay_knows_of_the_path() {
        // The real test: runs with the cap and without in turn (the tunnel's
        // queue off, then back to the default), the stream beside all the
        // time. Off took the probes without load and the floor with it,
        // beside the stream they did not come back, and the runs with the
        // cap after it aimed at the floor and 25 ms: half of the line.
        for seed in 1..=8 {
            let mut lab = Lab::new(Line::new(58.0, 30.0, 40.0));
            lab.line.random = seed * 0x1234_5678_9abc_def1;
            lab.beside = Some((leg(1_000), &BESIDE));
            lab.idle(60);
            lab.run(4, 60);
            for round in 1..=3 {
                for legs in [4, 1] {
                    lab.caps.set_queues([(PEER, 0)].into());
                    lab.idle(45);
                    let (off, _) = sums(&lab.run(legs, 15)[3..]);
                    assert!(lab.caps.view(PEER).is_none() && lab.caps.wanted().count() == 0);
                    lab.caps.set_queues(BTreeMap::new());
                    lab.idle(45);
                    let (used, rtt) = sums(&lab.run(legs, 15)[3..]);
                    let idle = lab.caps.peers[&PEER].unloaded().map_or(0.0, |u| u.0) / 1e3;
                    let what = format!(
                        "seed {seed}, round {round}, {legs} legs: {used:.3} ({off:.3} without), {rtt:.1} ms, {idle:.1}"
                    );
                    assert!(used >= 0.95 * off, "{what}");
                    assert!(
                        (45.0..=56.0).contains(&idle) && rtt <= idle + 30.0,
                        "{what}"
                    );
                }
            }
        }
    }

    #[test]
    fn what_legs_without_a_cap_took_into_their_buffers_leaves_the_idle_round_trip() {
        // The real test of an upload over a line of 58 Mbit/s (30 ms and up
        // to 40 more, 50 in the median): 20 s with the cap and without in
        // turn, 6 s between. Legs without a cap took 30 MB into their
        // buffers in the first second while the line carried 60 Mbit/s. A
        // quarter of that was more than a transfer with the cap moved in a
        // second: its probes counted as ones without load, the round trip
        // without load went from 50 to 80 ms, the aim from 75 to 105, the
        // ping of a single upload to 102-146 ms.
        for seed in 1..=8 {
            let mut lab = Lab::new(Line::new(58.0, 30.0, 40.0));
            lab.line.random = seed * 0x1234_5678_9abc_def1;
            lab.fill = 30e6;
            lab.idle(60);
            for legs in [4, 1] {
                for (i, capped) in [true, false, false, true, true, false]
                    .into_iter()
                    .enumerate()
                {
                    let queues = if capped {
                        BTreeMap::new()
                    } else {
                        [(PEER, 0)].into()
                    };
                    lab.caps.set_queues(queues);
                    lab.idle(6);
                    let run = lab.run(legs, 20);
                    let (used, rtt) = sums(&run[3..]);
                    let idle = lab.caps.peers[&PEER].unloaded().map_or(0.0, |u| u.0) / 1e3;
                    let what = format!(
                        "seed {seed}, {legs} legs, run {i}: {used:.3}, {rtt:.1} ms, {idle:.1}"
                    );
                    assert!((45.0..=56.0).contains(&idle), "{what}");
                    if capped {
                        assert!(used >= 0.95 && rtt <= idle + 30.0, "{what}");
                    }
                }
            }
        }
    }

    #[test]
    fn what_the_line_still_carries_from_full_buffers_is_no_idle_line() {
        // A transfer without a cap ends: its legs move nothing more, and
        // none is busy, but the line carries what waits in their buffers
        // for seconds yet, at its rate and with its queue.
        let mut caps = Caps::new(10, relay::LEG_SNDBUF);
        let mut at = Instant::now();
        let quiet = |caps: &mut Caps, at: &mut Instant, carried: u64, ms: u64| {
            for i in 1..=5 {
                let rtt = Duration::from_millis(ms);
                caps.probed(&[(PEER, (*at + S * i / 5, rtt))].into());
            }
            *at += S;
            caps.carried(Some([(PEER, [carried, 0])].into()));
            caps.tick(*at, &floors(30_000), &Rtts::new(), &[]);
        };
        for _ in 0..30 {
            quiet(&mut caps, &mut at, 7_000_000, 200);
        }
        // (Ten seconds: 35 of the 120 probes kept.)
        for _ in 0..10 {
            quiet(&mut caps, &mut at, 0, 50);
        }
        let p = &caps.peers[&PEER];
        assert_eq!(p.unloaded().map(|u| u.0), Some(50_000.0));
        assert!(
            p.idle.rtts.iter().all(|r| *r == 50_000),
            "{:?}",
            p.idle.rtts
        );
        // (Busy legs: never, whatever the line carried.)
        let mut idle = Idle::default();
        idle.moved(at, [0, 0], true);
        assert!(idle.since.is_none() && idle.calm.is_none());
    }

    /// A peer that is ready at once after the start is asked as long as one
    /// that was ready only after [`IDLE_FROM`]: a transfer in that time still
    /// hears of its round trip at once. What the path takes without load is
    /// known as soon as before, and told by as many probes.
    #[test]
    fn a_peer_that_is_ready_early_is_asked_as_long_as_one_that_was_ready_late() {
        let mut lab = Lab::new(Line::new(40.0, 42.0, 70.0));
        lab.caps.from = lab.at + IDLE_FROM;
        lab.idle(6);
        assert!(lab.caps.peers[&PEER].unloaded().is_some());
        // (9.8 s, and 120 of them at five a second.)
        lab.idle(26);
        assert_eq!(lab.caps.wanted().count(), 1, "1.5.4 still asks then");
        assert_eq!(lab.caps.peers[&PEER].idle.rtts.len(), IDLE_KEPT);
        lab.idle(3);
        assert_eq!(lab.caps.wanted().count(), 0, "and no longer");
    }

    #[test]
    fn a_transfer_gets_the_rate_of_the_line_within_two_seconds_from_the_start_on() {
        // The first transfer after a start: four legs that had 1.2 MB on the
        // way before their caps held (100 ms of round trip where the aim was
        // 75), which ended the start at once; then the window grew once a
        // tick after three of them, and a download over 95 Mbit/s got 52,
        // 49, 77 and 91 in its four times 5 s. Also one leg, and after a
        // long idle that forgot the window. Four legs with 0.4 times what
        // they were assumed to have on the way (0.5 to 0.9 per byte of
        // buffer on the real line, where 1.7 was assumed: the window of the
        // first download stayed at 154 KB for 5 s and got 31, 47, 68 and 79
        // Mbit/s per 5 s). One leg with 1.6 times its
        // window on the way (on an emulated line: 1.0 to 1.9 times; the
        // start took the longer round trips for ones that its window did
        // not make, dropped them, grew on the short ones and got 44, 66, 80
        // and 78 Mbit/s in its first seconds of 88). The rate from the
        // third second on: a start that grew by 15 % a probe at most got a
        // first download of 31, 47, 68 and 79 Mbit/s on the real line.
        for (mbit, burst) in [(95.0, 1.2e6), (58.0, 0.8e6)] {
            for seed in 1..=8 {
                for (legs, share) in [(4, 1.0), (4, 0.4), (1, 1.0), (1, 1.6)] {
                    let mut lab = Lab::new(Line::new(mbit, 30.0, 40.0));
                    lab.line.random = seed * 0x1234_5678_9abc_def1;
                    lab.burst = burst;
                    lab.over = share;
                    lab.idle(60);
                    for after in ["a start", "a long idle"] {
                        let run = lab.run(legs, 20);
                        let (used, rtt) = sums(&run[2..]);
                        let idle = lab.caps.peers[&PEER].unloaded().map_or(0.0, |u| u.0) / 1e3;
                        let what = format!(
                            "{mbit} Mbit/s, seed {seed}, {legs} legs ({share} on the way) after {after}: {used:.3}, {rtt:.1} ms: {:?}",
                            run.iter()
                                .map(|s| (s.used * 100.0).round())
                                .collect::<Vec<_>>()
                        );
                        assert!(used >= 0.95 && rtt <= idle + 30.0, "{what}");
                        // (Most in the third second, all in the
                        // fourth.)
                        assert!(run[2].used >= 0.85 && run[3].used >= 0.95, "{what}");
                        lab.idle(PRIOR_HOLD.as_secs() as u32 + 60);
                        assert!(lab.caps.peers[&PEER].window.is_none());
                    }
                }
            }
        }
    }

    #[test]
    fn on_a_steady_line_the_legs_keep_its_rate_and_about_10_ms_of_queue() {
        for (mbit, base) in [(100.0, 28.0), (400.0, 30.0), (40.0, 60.0)] {
            for legs in [1, 4] {
                let mut lab = Lab::new(Line::new(mbit, base, 0.0));
                lab.idle(60);
                let (used, rtt) = sums(&lab.run(legs, 60)[3..]);
                let what = format!("{mbit} Mbit/s, {base} ms, {legs} legs: {used:.3}, {rtt:.1} ms");
                assert!(used >= 0.97, "{what}");
                let queue = rtt - base;
                let most = (base * SWING[legs - 1]).max(10.0) + 5.0;
                assert!((3.0..=most).contains(&queue), "{what}");
            }
        }
    }

    #[test]
    fn where_no_probe_told_the_wait_the_rate_holds() {
        // (A daemon that just started: no probe without load yet. Until
        // there are some, the aim is the floor's.)
        for seed in 1..=8 {
            let mut lab = Lab::new(Line::new(46.0, 36.0, 60.0));
            lab.line.random = seed * 0x1234_5678_9abc_def1;
            lab.idle(1);
            let run = lab.run(1, 120);
            let (used, rtt) = sums(&run[20..]);
            assert!(used >= 0.75, "seed {seed}: {used:.3}, {rtt:.1} ms");
        }
    }

    #[test]
    fn a_wait_that_grows_in_a_transfer_costs_no_lasting_rate() {
        // Steady at 36 ms, then every packet takes 60 ms more without any
        // queue: the window of before holds a third of what the line needs.
        let mut lab = Lab::new(Line::new(46.0, 36.0, 0.0));
        lab.idle(60);
        lab.run(1, 30);
        lab.line.base = 96.0;
        // (The floor of five minutes stays at 36 ms.)
        let mut got = Vec::new();
        for _ in 0..60 {
            got.extend(lab.more(1, 36.0));
        }
        let (late, _) = sums(&got[30..]);
        assert!(late >= 0.95, "{late:.3}: {got:?}");
    }

    #[test]
    fn a_line_that_gets_faster_begins_a_new_start() {
        // 50, then 300 Mbit/s at 60 ms. By 15 % a probe the window brought 85
        // % of the line in the second and the third second with one leg, and
        // 75 % with four.
        for seed in 1..=8 {
            for (legs, over, keeps, early) in [(1, 1.28, 2.3, 0.95), (4, 0.6, 2.9, 0.8)] {
                let mut lab = Lab::new(Line::new(50.0, 60.0, 0.0));
                lab.line.random = seed * 0x1234_5678_9abc_def1;
                (lab.over, lab.keeps) = (over, keeps);
                lab.idle(60);
                lab.run(legs, 40);
                let anew = lab.caps.peers[&PEER].anew;
                lab.line.rate = 300.0 * 125_000.0;
                let got = lab.more(20, 60.0);
                assert_eq!(
                    lab.caps.peers[&PEER].anew,
                    anew + 1,
                    "seed {seed}, {legs} legs"
                );
                let (first, _) = sums(&got[1..3]);
                let (used, rtt) = sums(&got[2..]);
                assert!(
                    first >= early && used >= 0.95 && rtt <= 60.0 + 45.0,
                    "seed {seed}, {legs} legs: {first:.3}, then {used:.3} at {rtt:.1} ms: {:?}",
                    got.iter()
                        .map(|s| (s.used * 100.0).round())
                        .collect::<Vec<_>>()
                );
            }
        }
    }

    #[test]
    fn a_line_that_gets_faster_in_a_push_begins_a_new_start_too() {
        for seed in 1..=8 {
            for (legs, over, keeps) in [(1, 1.28, 2.3), (4, 0.6, 2.9)] {
                let mut lab = Lab::new(Line::new(50.0, 60.0, 0.0));
                lab.line.random = seed * 0x1234_5678_9abc_def1;
                (lab.over, lab.keeps) = (over, keeps);
                lab.idle(60);
                lab.run(legs, 30);
                // A push as for a stuck lane.
                let mut pushed = false;
                for _ in 0..30 {
                    let p = lab.caps.peers.get_mut(&PEER).unwrap();
                    (p.next_push, p.check) = (0, true);
                    lab.more(1, 60.0);
                    pushed = lab.caps.peers[&PEER].phase == Phase::Push;
                    if pushed {
                        break;
                    }
                }
                assert!(pushed, "seed {seed}, {legs} legs: no push");
                let anew = lab.caps.peers[&PEER].anew;
                lab.line.rate = 300.0 * 125_000.0;
                let got = lab.more(20, 60.0);
                assert_eq!(
                    lab.caps.peers[&PEER].anew,
                    anew + 1,
                    "seed {seed}, {legs} legs: {:?}",
                    got.iter()
                        .map(|s| (s.used * 100.0).round())
                        .collect::<Vec<_>>()
                );
            }
        }
    }

    /// The second from which the round trip is `most` ms at most for three.
    fn back_after(got: &[Second], most: f64) -> usize {
        (0..got.len() - 2)
            .find(|&i| got[i..i + 3].iter().all(|s| s.rtt <= most))
            .unwrap_or(got.len())
    }

    #[test]
    fn a_line_that_gets_slower_around_a_dip_or_a_push_is_seen_at_once() {
        // 300, then 50 Mbit/s at 60 ms, from 300 ms before a dip or a push
        // begins to 2 s after it. (12 s in the second of a dip: no other
        // dip asked.)
        for what in [Phase::Dip, Phase::Push] {
            for (legs, over, keeps, most) in [(1, 1.28, 2.3, 110.0), (4, 0.6, 2.9, 95.0)] {
                for ms in (-3..=20).map(|i| f64::from(i) * 100.0) {
                    let mut lab = Lab::new(Line::new(300.0, 60.0, 0.0));
                    (lab.over, lab.keeps) = (over, keeps);
                    lab.idle(60);
                    lab.run(legs, 21);
                    for _ in 0..30 {
                        let now = lab.at;
                        let p = lab.caps.peers.get_mut(&PEER).unwrap();
                        if what == Phase::Dip {
                            // (What a dip found is checked after a minute.)
                            p.loaded = Some(Loaded {
                                rtt: 75_000.0,
                                at: now - DIP_CHECK,
                            });
                        } else {
                            (p.next_push, p.check) = (0, true);
                        }
                        if ms < 0.0 {
                            lab.line.change = Some((1010.0 + ms, 50.0 * 125_000.0));
                        }
                        lab.more(1, 60.0);
                        if ms < 0.0 || lab.caps.peers[&PEER].phase == what {
                            break;
                        }
                    }
                    if ms >= 0.0 {
                        assert_eq!(lab.caps.peers[&PEER].phase, what, "{legs} legs");
                        lab.line.change = Some((10.0 + ms, 50.0 * 125_000.0));
                    }
                    let back = back_after(&lab.more(40, 60.0), most);
                    assert!(
                        back <= 6,
                        "{ms} ms after a {what:?} began, {legs} legs: back after {back} s"
                    );
                }
            }
        }
    }

    #[test]
    fn a_line_that_gets_slower_soon_after_it_got_faster_is_seen_at_once() {
        // 50, 300 for 2 to 13 s, 50 Mbit/s again. (The best rate was still
        // that of the slow line for 8 s: up to a minute.)
        for (legs, over, keeps, most) in [(1, 1.28, 2.3, 110.0), (4, 0.6, 2.9, 95.0)] {
            for n in 2..=13 {
                for ms in [10.0, 340.0, 670.0] {
                    let mut lab = Lab::new(Line::new(50.0, 60.0, 0.0));
                    (lab.over, lab.keeps) = (over, keeps);
                    lab.idle(60);
                    lab.run(legs, 30);
                    lab.line.rate = 300.0 * 125_000.0;
                    lab.more(n, 60.0);
                    lab.line.change = Some((ms, 50.0 * 125_000.0));
                    let back = back_after(&lab.more(40, 60.0), most);
                    assert!(
                        back <= 6,
                        "after {n} s and {ms} ms, {legs} legs: back after {back} s"
                    );
                }
            }
        }
    }

    #[test]
    fn a_line_that_gets_slower_gets_its_short_round_trip_back() {
        let mut lab = Lab::new(Line::new(46.0, 36.0, 0.0));
        lab.idle(60);
        lab.run(1, 30);
        lab.line.rate /= 2.0;
        let mut got = Vec::new();
        for _ in 0..60 {
            got.extend(lab.more(1, 36.0));
        }
        let (used, rtt) = sums(&got[30..]);
        assert!(used >= 0.97 && rtt <= 66.0, "{used:.3}, {rtt:.1} ms");
        // And faster again: the rate at once.
        lab.line.rate *= 3.0;
        let mut got = Vec::new();
        for _ in 0..30 {
            got.extend(lab.more(1, 36.0));
        }
        let (used, rtt) = sums(&got[10..]);
        assert!(used >= 0.97 && rtt <= 66.0, "{used:.3}, {rtt:.1} ms");
    }

    #[test]
    fn a_line_that_falls_far_gets_it_back_where_the_legs_do_not_fill_their_window() {
        // An emulated line of 60 ms that went from 50 to 300 Mbit/s and back
        // to 50 in one transfer. BBR keeps two to three times what the path
        // holds, far less than the window of 300 Mbit/s: that stayed (the
        // legs were short of their best), the dips halved it without a
        // trace, and the ping stayed at 137 ms with one leg and 175 with
        // four, where 95 and 82 were before. (Legs that fill their window,
        // as in the test above, get their queue halved by the first dip.)
        for (legs, keeps, over) in [(1, 2.3, 1.28), (4, 2.9, 0.6)] {
            for (slow, fast) in [
                (50.0, 300.0),
                (100.0, 300.0),
                (150.0, 300.0),
                (20.0, 100.0),
                (25.0, 50.0),
            ] {
                let mut lab = Lab::new(Line::new(slow, 60.0, 0.0));
                (lab.keeps, lab.over) = (keeps, over);
                lab.idle(60);
                let (_, before) = sums(&lab.run(legs, 60)[20..]);
                lab.line.rate = fast * 125_000.0;
                let (used, _) = sums(&lab.more(60, 60.0)[10..]);
                lab.line.rate = slow * 125_000.0;
                let got = lab.more(60, 60.0);
                let (kept, _) = sums(&got[10..]);
                let what = format!(
                    "{legs} legs, {slow} to {fast} Mbit/s ({used:.3}) and back ({kept:.3}), {before:.0} ms before: {:?}",
                    got.iter().map(|s| s.rtt.round()).collect::<Vec<_>>()
                );
                // (The push that checks for a stuck lane takes a second.)
                let longer = got[10..].iter().filter(|s| s.rtt > before + 10.0);
                assert!(longer.count() <= 1, "{what}");
                assert!(used >= 0.95 && kept >= 0.95, "{what}");
            }
        }
    }

    /// A line of `mbit` and `base` ms under legs whose congestion control
    /// keeps what BBR does.
    fn with_bbr(mbit: f64, base: f64, legs: usize) -> Lab {
        let mut lab = Lab::new(Line::new(mbit, base, 0.0));
        (lab.over, lab.keeps) = if legs == 1 { (1.28, 2.3) } else { (0.6, 2.9) };
        lab.idle(60);
        lab
    }

    #[test]
    fn a_line_that_falls_below_the_send_limit_gets_its_short_round_trip_back() {
        // What the legs hold beyond the limit waits in the box and in the
        // sockets, and no probe sees it: it counted as not kept, the window
        // grew to several times what the limit needs, and a dip of that took
        // nothing off the line.
        for (legs, in_box) in [(1, 100.0), (4, 100.0), (1, 10.0), (4, 10.0)] {
            for (line, limit, low) in [
                (300.0, 280.0, 50.0),
                (300.0, 100.0, 50.0),
                (100.0, 95.0, 40.0),
                (50.0, 47.0, 25.0),
            ] {
                for n in [20, 23, 26, 45] {
                    for ms in [10.0, 340.0, 670.0] {
                        let mut lab = with_bbr(line, 60.0, legs);
                        lab.limited(Some(limit));
                        lab.in_box = in_box;
                        let under = sums(&lab.run(legs, n)[8..]).0 * line / limit;
                        lab.line.change = Some((ms, low * 125_000.0));
                        let got = lab.more(40, 60.0);
                        let (back, after) = (back_after(&got[1..], 110.0), sums(&got[5..]).0);
                        assert!(
                            under >= 0.99 && back <= 8 && after >= 0.95,
                            "{line} to {low} Mbit/s under {limit} after {n} s and {ms} ms, {legs} legs, {in_box} ms in the box: {under:.3} of the limit before, back after {back} s, {after:.3} of the line"
                        );
                    }
                }
            }
        }
    }

    /// Legs behind a send limit of `limit` Mbit/s that a stream takes
    /// `stream` of, on a line of 300 Mbit/s and `base` ms.
    fn beside_a_stream(limit: f64, stream: f64, base: f64, legs: usize) -> Lab {
        let mut lab = with_bbr(300.0, base, legs);
        lab.sockets = Some(0.0);
        lab.limited(Some(limit));
        lab.stream = stream * 125_000.0;
        lab.idle(5);
        lab
    }

    #[test]
    fn a_push_of_four_legs_cannot_set_the_best_rate_of_one() {
        // A lane stopped in one direction. Six ticks after a push began
        // with four busy legs, only one was busy. It took 4.8 Mbit/s for a
        // second into its socket with nothing on the line. Its best became
        // the 37.6 Mbit/s of all four before the push.
        let mut lab = beside_a_stream(98.0, 40.0, 40.0, 4);
        lab.begin(4);
        let p = lab.caps.peers.get_mut(&PEER).unwrap();
        p.legs = 4;
        p.window = Some(377_753.0);
        p.phase = Phase::Push;
        p.full = 1;
        p.at_limit = Some(lab.at - 2 * S);
        p.known[1].best = Some(46.3 * 125_000.0);
        let before = Tick {
            rate: 37.6 * 125_000.0,
            wire: 37.6 * 125_000.0,
            rtt: 40_200.0,
            least: 40_100.0,
            share: 1.7,
        };
        p.push = Some(Push {
            before,
            with: None,
            aim: 50_600.0,
            asks: false,
        });
        p.prior = Some((before, None));
        for (busy, took, wire) in [
            (3, 11.5, 1.0),
            (3, 0.0, 0.0),
            (4, 0.0, 0.0),
            (1, 0.0, 0.0),
            (1, 4.8, 0.0),
            (1, 0.0, 0.0),
        ] {
            // The fourth leg was quiet in the first two ticks. It is the
            // one still counted after the other three have stood for three.
            let first = if busy == 1 { 3 } else { 0 };
            for l in &lab.legs[first..first + busy] {
                backlog(l, 1000, (took * 125_000.0) as u64 / busy as u64);
            }
            lab.at += S;
            lab.wire = wire * 125_000.0;
            lab.caps.peers.get_mut(&PEER).unwrap().rtts.push(40_200.0);
            lab.tick(&Rtts::new());
            assert_eq!(lab.caps.peers[&PEER].busy, busy);
        }
        let p = &lab.caps.peers[&PEER];
        assert!(p.push.is_none());
        let best = p.known[0].best.unwrap_or(0.0) * 8e-6;
        assert!(best <= 4.8, "one leg learned {best} Mbit/s");
    }

    #[test]
    fn after_forty_seconds_without_delivery_the_same_legs_keep_their_rate() {
        for legs in [1, 4] {
            for stream in [0.0, 40.0] {
                let mut lab = beside_a_stream(98.0, stream, 40.0, legs);
                lab.run(legs, 25);
                // The TCP legs cannot send. The tunnel still carries the
                // other stream and answers probes throughout the pause.
                for _ in 0..40 {
                    for _ in 0..5 {
                        lab.at += S / 5;
                        lab.take(200, 0.0);
                        lab.caps.answered(lab.at, PEER, S / 25, &lab.legs);
                    }
                    lab.tick(&Rtts::new());
                }
                assert!(lab.caps.peers[&PEER].at_limit.is_none());
                let resumed = lab.more(180, 40.0);
                for (i, ten) in resumed.as_chunks::<10>().0.iter().enumerate() {
                    let rate = sums(ten).0 * 300.0;
                    let least = if i == 0 { 0.85 } else { 0.95 };
                    assert!(
                        rate >= least * (98.0 - stream),
                        "{legs} legs, stream {stream}, block {i}: {rate} Mbit/s"
                    );
                }
            }
        }
    }

    #[test]
    fn a_send_limit_is_full_by_all_that_left_the_tunnel() {
        let mut lab = beside_a_stream(98.0, 45.0, 40.0, 1);
        let held = |lab: &Lab| lab.caps.peers[&PEER].at_limit.is_some();
        lab.run(1, 10);
        assert!(held(&lab));
        // Less than nine tenths: for as long as one second may carry less.
        lab.line.change = Some((0.0, 30.0 * 125_000.0));
        lab.more(4, 40.0);
        assert!(held(&lab));
        lab.more(4, 40.0);
        assert!(!held(&lab));
        // Full again, then the limit is gone: so is what it held back.
        lab.line.change = Some((0.0, 300.0 * 125_000.0));
        lab.more(10, 40.0);
        assert!(held(&lab));
        lab.limited(None);
        lab.more(1, 40.0);
        assert!(!held(&lab));
    }

    #[test]
    fn beside_a_stream_that_fills_the_send_limit_the_window_stays_at_what_that_lets_out() {
        // (What waits in the sockets looked like a lane that is stuck, what
        // the legs took after the push for it like a faster line: the window
        // had 4 MB, and the rate of one connection fell by a third for 10 s.)
        for legs in [1, 4] {
            for (limit, stream, base, most) in [
                (98.0, 10.0, 40.0, 1500.0),
                (98.0, 20.0, 40.0, 1500.0),
                (98.0, 45.0, 40.0, 1500.0),
                (98.0, 70.0, 40.0, 1500.0),
                (47.0, 20.0, 60.0, 950.0),
            ] {
                // (And where `auto` tries more for a second, then less.)
                for auto in [false, true] {
                    let mut lab = beside_a_stream(limit, stream, base, legs);
                    let (mut used, mut window) = (Vec::new(), 0.0f64);
                    for i in 0..60 {
                        lab.tried = match i % 8 {
                            4 if auto => 1.08,
                            5 if auto => 1.32,
                            6 | 7 if auto => 0.85,
                            _ => 1.0,
                        };
                        let got = if i == 0 {
                            lab.run(legs, 1)
                        } else {
                            lab.more(1, base)
                        };
                        let free = (limit * lab.tried - stream) / 300.0;
                        used.push((got[0].used / free).min(1.1));
                        window = window.max(lab.caps.peers[&PEER].window.unwrap());
                    }
                    let rate = used[5..].iter().sum::<f64>() / 55.0;
                    let anew = lab.caps.peers[&PEER].anew;
                    assert!(
                        rate >= 0.98 && window <= most * 1024.0 && anew == 0,
                        "{legs} legs beside {stream} of {limit} Mbit/s, {base} ms, auto {auto}: {rate:.3} of the rest, a window of {:.0} KB, {anew} new starts",
                        window / 1024.0
                    );
                }
            }
        }
    }

    #[test]
    fn legs_that_begin_where_a_stream_fills_the_send_limit_get_the_rest_at_once() {
        // (They carry nothing yet: their own rate says nothing of the window
        // they need.)
        for legs in [1, 4] {
            for stream in [60.0, 90.0] {
                let mut lab = beside_a_stream(98.0, stream, 40.0, legs);
                lab.idle(20);
                let got = sums(&lab.run(legs, 10)).0 * 300.0 / (98.0 - stream);
                assert!(
                    got >= 0.97,
                    "{legs} legs beside {stream} Mbit/s: {got:.3} of the rest"
                );
            }
        }
    }

    #[test]
    fn a_lane_that_is_stuck_at_the_send_limit_gets_its_push() {
        // Also where others take what the legs leave of it, so that it stays
        // full: in a transfer, and from its start on.
        for legs in [1, 4] {
            for (stream, filled) in [(40.0, true), (40.0, false), (0.0, true), (0.0, false)] {
                for part in [0.67, 0.25] {
                    for from in [0, 20, 23, 26, 29, 32, 35] {
                        let mut lab = beside_a_stream(98.0, stream, 40.0, legs);
                        lab.filled = filled;
                        if from > 0 {
                            lab.run(legs, from);
                        }
                        lab.stuck = part;
                        let at = lab.ticks;
                        if from > 0 {
                            lab.more(20, 40.0);
                        } else {
                            lab.run(legs, 20);
                        }
                        let freed = lab.freed.map(|tick| tick - at);
                        let most = if from > 0 { 8 } else { 16 };
                        assert!(
                            freed.is_some_and(|s| s <= most),
                            "{legs} legs beside {stream} Mbit/s, others {filled}, {part} of the rate from {from} s on: freed after {freed:?} s"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn legs_whose_lane_was_stuck_from_the_start_get_all_the_limit_leaves_them() {
        // (The start ended on the window for a quarter of the rate, and at
        // the limit nothing let it grow once the lane was free: 0.95.)
        for legs in [1, 4] {
            for filled in [true, false] {
                let mut lab = beside_a_stream(98.0, 0.0, 40.0, legs);
                lab.filled = filled;
                lab.stuck = 0.25;
                lab.run(legs, 40);
                let got = sums(&lab.more(10, 40.0)).0 * 300.0 / 98.0;
                assert!(
                    lab.freed.is_some() && got >= 0.99,
                    "{legs} legs, others {filled}: {got:.3} of what the limit leaves them"
                );
            }
        }
    }

    #[test]
    fn a_line_that_falls_below_the_send_limit_beside_a_stream_gets_its_short_round_trip_back() {
        for legs in [1, 4] {
            for (stream, low) in [(20.0, 20.0), (45.0, 25.0)] {
                for n in [20, 23, 26] {
                    let mut lab = beside_a_stream(98.0, stream, 40.0, legs);
                    lab.run(legs, n);
                    lab.line.change = Some((340.0, low * 125_000.0));
                    let got = lab.more(40, 40.0);
                    let (back, after) = (back_after(&got[1..], 75.0), sums(&got[5..]).0);
                    assert!(
                        back <= 9 && after >= 0.95,
                        "{legs} legs beside {stream} Mbit/s, {low} left of the line after {n} s: back after {back} s, {after:.3} of the line"
                    );
                }
            }
        }
    }

    #[test]
    fn a_send_limit_that_goes_leaves_no_window_too_large_for_the_line() {
        // (The ping stayed for 40 s and more.)
        for (legs, in_box) in [(1, 100.0), (4, 100.0), (1, 10.0), (4, 10.0)] {
            for (line, limit) in [(100.0, 80.0), (300.0, 150.0), (100.0, 10.0)] {
                let mut lab = with_bbr(line, 60.0, legs);
                lab.in_box = in_box;
                lab.run(legs, 25);
                lab.limited(Some(limit));
                let under = sums(&lab.more(40, 60.0)[2..]).0 * line / limit;
                lab.limited(None);
                let got = lab.more(40, 60.0);
                let (back, after) = (back_after(&got, 110.0), sums(&got[2..]).0);
                assert!(
                    under >= 0.99 && back <= 3 && after >= 0.97,
                    "{limit} on {line} Mbit/s, {legs} legs, {in_box} ms in the box: {under:.3} of the limit, then back after {back} s with {after:.3} of the line"
                );
            }
        }
    }

    #[test]
    fn after_an_outage_the_legs_have_their_rate_within_seconds_also_where_it_met_a_dip() {
        // The path loses what is sent in it, or holds it until it is back (a
        // mobile cell: probes of up to a second).
        for (legs, limit) in [(1, None), (4, None), (1, Some(80.0)), (4, Some(80.0))] {
            for holds in [false, true] {
                for dip in [false, true] {
                    for lasts in [500.0, 1000.0, 3000.0, 8000.0] {
                        for ms in [0.0, 500.0, 1000.0] {
                            let mut lab = with_bbr(100.0, 40.0, legs);
                            lab.limited(limit);
                            lab.run(legs, 25);
                            for _ in 0..30 {
                                if !dip || lab.caps.peers[&PEER].phase == Phase::Dip {
                                    break;
                                }
                                let at = lab.at - DIP_CHECK;
                                let p = lab.caps.peers.get_mut(&PEER).unwrap();
                                p.loaded = Some(Loaded { rtt: 55_000.0, at });
                                lab.more(1, 40.0);
                            }
                            assert_eq!(lab.caps.peers[&PEER].phase == Phase::Dip, dip);
                            lab.outage = Some((ms, lasts, holds));
                            let got = lab.more(40, 40.0);
                            let got = &got[((ms + lasts) / 1e3).ceil() as usize..];
                            let of = limit.unwrap_or(100.0) / 100.0;
                            let full = |s: &Second| s.used >= 0.9 * of;
                            let back = (0..got.len() - 1).find(|&i| got[i..i + 2].iter().all(full));
                            let later = sums(&got[10..]).0 / of;
                            assert!(
                                back.is_some_and(|s| s <= 3) && later >= 0.97,
                                "{lasts} ms, held {holds}, in a dip {dip} ({ms}), {legs} legs, limit {limit:?}: the rate after {back:?} s, {later:.3} later"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn beside_another_upload_that_fills_the_line_the_legs_keep_a_share() {
        // Another's bytes wait in the FIFO: the round trip is 100 ms over
        // the floor whatever the legs do. Going by it alone they would send
        // next to nothing.
        let mut lab = Lab::new(Line::new(46.0, 36.0, 0.0));
        lab.idle(60);
        lab.run(1, 20);
        lab.line.other = lab.line.rate * 0.1;
        let mut got = Vec::new();
        for _ in 0..90 {
            got.extend(lab.more(1, 36.0));
        }
        let (used, _) = sums(&got[30..]);
        assert!(used >= 0.25, "{used:.3}");
    }

    /// Whether the legs have no cap for another's upload.
    fn beside(lab: &Lab) -> bool {
        lab.caps.peers[&PEER].beside.is_some()
    }

    /// A line of 50 Mbit/s and 36 ms with a FIFO of `fifo` ms, and legs whose
    /// congestion control keeps what BBR does.
    fn shared(seed: u64, legs: usize, fifo: f64, queue_ms: u32) -> Lab {
        let mut lab = Lab::new(Line::new(50.0, 36.0, 0.0));
        lab.line.random = seed * 0x1234_5678_9abc_def1;
        lab.line.fifo = fifo;
        (lab.over, lab.keeps) = if legs == 1 { (1.28, 2.3) } else { (0.6, 2.9) };
        lab.caps = Caps::new(queue_ms, relay::LEG_SNDBUF);
        lab.idle(60);
        lab
    }

    #[test]
    fn beside_an_upload_that_fills_the_line_the_legs_compete_and_get_their_cap_back() {
        // An upload of CUBIC comes after 20 s and goes after 40 more. (The
        // cap before held the window down for an aim that its queue did not
        // allow: 42 and 35 % of the line in the mean for one leg and four, at
        // the round trip that legs without a cap have there.)
        for legs in [1, 4] {
            let (mut used, mut after) = (Vec::new(), Vec::new());
            for seed in 1..=10 {
                let mut lab = shared(seed, legs, 200.0, 10);
                lab.run(legs, 20);
                assert!(!beside(&lab), "seed {seed}, {legs} legs: alone");
                lab.line.rival = Some(Cubic::START);
                let mut opened = None;
                for second in 0..40 {
                    used.push(lab.more(1, 36.0)[0].used);
                    if beside(&lab) {
                        opened.get_or_insert(second);
                    }
                }
                assert!(
                    opened.is_some_and(|s| s <= 12),
                    "seed {seed}, {legs} legs: no cap after {opened:?} s"
                );
                lab.line.rival = None;
                let got = lab.more(30, 36.0);
                assert!(!beside(&lab), "seed {seed}, {legs} legs: alone again");
                after.push(sums(&got[15..]).1);
            }
            let used = used.iter().sum::<f64>() / used.len() as f64;
            let after = after.iter().sum::<f64>() / after.len() as f64;
            assert!(
                used >= 0.5 && after <= 36.0 + 40.0,
                "{legs} legs: {used:.3} of the line beside it, {after:.1} ms after it"
            );
        }
    }

    #[test]
    fn a_small_buffer_shared_with_another_upload_opens_the_legs_on_trial() {
        // (100 ms of buffer: its queue is not over any aim.)
        for legs in [1, 4] {
            let mut used = Vec::new();
            for seed in 1..=10 {
                let mut lab = shared(seed, legs, 100.0, 10);
                lab.run(legs, 20);
                lab.line.rival = Some(Cubic::START);
                used.push(sums(&lab.more(40, 36.0)).0);
            }
            let used = used.iter().sum::<f64>() / used.len() as f64;
            assert!(used >= 0.55, "{legs} legs: {used:.3}");
        }
    }

    /// A peer whose path takes 46 ms without load, in a dip after ticks of
    /// `rate` Mbit/s at `before` ms, that took `late` ms.
    fn in_a_dip(p: &mut Peer, rate: f64, before: f64, late: f64) -> Tick {
        let tick = Tick {
            rate: rate * 125_000.0,
            rtt: before * 1e3,
            least: before * 1e3,
            share: 1.0,
            wire: rate * 125_000.0,
        };
        p.dip = Some(tick);
        p.dip_part = 0.45;
        p.dip_last = tick.wire;
        p.late = Some(late * 1e3);
        p.late_least = late * 1e3;
        // (With less on the way they carry less.)
        Tick {
            wire: tick.wire * 0.65,
            ..tick
        }
    }

    #[test]
    fn one_dip_that_finds_the_line_slow_lifts_no_aim() {
        // The dips of three uploads on a real line of 60 to 70 Mbit/s that
        // moves all the time (Mbit/s and ms before, ms in it): the aim went
        // from 71 to 98, 90 and 100 ms.
        let mut p = Peer {
            window: Some(600_000.0),
            legs: 1,
            ..Peer::default()
        };
        p.idle.rtts = (0..20).map(|i| 33_000 + 1_300 * i).collect();
        let mut now = Instant::now();
        let aim = p.aim(1, 10).unwrap();
        assert!((68_000.0..75_000.0).contains(&aim), "{aim}");
        for (rate, before, late) in [
            (68.9, 95.0, 67.0),
            (48.7, 90.0, 73.0),
            (69.1, 119.0, 49.0),
            (65.0, 90.0, 61.0),
            (57.4, 84.0, 65.0),
            (64.6, 128.0, 68.0),
            (59.0, 111.0, 69.0),
            (66.0, 93.0, 85.0),
            (63.4, 119.0, 60.0),
        ] {
            let tick = in_a_dip(&mut p, rate, before, late);
            p.dipped(now, tick, 10, PEER);
            assert_eq!(p.aim(1, 10), Some(aim), "{before} ms, {late} in the dip");
            now += 5 * S;
        }
        // Two in a row do, by the less of them; one that denies it takes it
        // back at once.
        for (before, late, lifted) in [(130.0, 110.0, false), (125.0, 100.0, true)] {
            let tick = in_a_dip(&mut p, 60.0, before, late);
            p.dipped(now, tick, 10, PEER);
            assert_eq!(p.loaded.map(|l| l.rtt), lifted.then_some(100_000.0));
            assert_eq!(p.next_dip, DIP_FIRST, "the next one comes soon");
            now += 5 * S;
        }
        assert!(p.aim(1, 10) > Some(aim + 20_000.0));
        let tick = in_a_dip(&mut p, 69.0, 120.0, 50.0);
        p.dipped(now, tick, 10, PEER);
        assert_eq!(p.aim(1, 10), Some(aim));
        // So does one that took less than is aimed at without it, whosever the
        // rest was.
        for (before, late, lifted) in [
            (130.0, 110.0, false),
            (125.0, 100.0, true),
            (120.0, 68.0, false),
        ] {
            let tick = in_a_dip(&mut p, 60.0, before, late);
            p.dipped(now, tick, 10, PEER);
            assert_eq!(p.loaded.is_some(), lifted, "{late} ms in the dip");
            now += 5 * S;
        }
        // One long ago is none in a row.
        for _ in 0..2 {
            let tick = in_a_dip(&mut p, 60.0, 125.0, 105.0);
            p.dipped(now, tick, 10, PEER);
            assert!(p.loaded.is_none());
            now += DIP_CHECK + S;
        }
    }

    #[test]
    fn no_dip_of_a_real_line_that_moves_lifts_the_aim() {
        // All dips of some thirty uploads there (Mbit/s and ms before, ms in
        // it, ms without load): 49 to 85 ms where 71 to 74 were aimed at.
        for dips in [
            vec![
                (68.9, 95.0, 67.0, 48.0),
                (48.7, 90.0, 73.0, 48.0),
                (69.1, 119.0, 49.0, 48.0),
                (65.9, 106.0, 53.0, 48.0),
                (65.0, 90.0, 61.0, 46.0),
                (60.2, 84.0, 60.0, 46.0),
                (57.4, 84.0, 65.0, 46.0),
                (64.6, 128.0, 68.0, 46.0),
                (59.0, 111.0, 69.0, 46.0),
                (66.0, 93.0, 85.0, 46.0),
                (63.4, 119.0, 60.0, 46.0),
                (62.3, 99.0, 67.0, 46.0),
                (57.5, 103.0, 62.0, 46.0),
            ],
            vec![
                (43.4, 103.0, 68.0, 46.0),
                (63.9, 91.0, 51.0, 46.0),
                (56.1, 84.0, 55.0, 46.0),
            ],
            vec![
                (62.9, 89.0, 60.0, 49.0),
                (48.5, 108.0, 70.0, 48.0),
                (69.1, 87.0, 63.0, 48.0),
                (66.9, 88.0, 76.0, 48.0),
                (65.4, 87.0, 75.0, 48.0),
                (68.3, 113.0, 66.0, 47.0),
                (51.2, 113.0, 62.0, 47.0),
                (60.7, 90.0, 54.0, 48.0),
            ],
            vec![
                (64.4, 85.0, 51.0, 47.0),
                (47.3, 97.0, 62.0, 47.0),
                (59.6, 86.0, 66.0, 47.0),
                (65.5, 87.0, 57.0, 47.0),
            ],
            vec![(61.5, 84.0, 54.0, 42.0)],
        ] {
            let mut p = Peer {
                window: Some(600_000.0),
                legs: 4,
                ..Peer::default()
            };
            let mut now = Instant::now();
            for (rate, before, late, idle) in dips {
                let median = (idle * 1e3) as u32;
                p.idle.rtts = (0..21).map(|i| median - 13_000 + 1_300 * i).collect();
                let aim = p.aim(4, 10).unwrap();
                let tick = in_a_dip(&mut p, rate, before, late);
                p.dipped(now, tick, 10, PEER);
                assert_eq!(p.aim(4, 10), Some(aim), "{before} ms, {late} in the dip");
                now += 5 * S;
            }
        }
    }

    #[test]
    fn dips_that_take_just_longer_than_the_aim_lift_nothing() {
        // Two dips on that line, 13 s apart: 76 and 75 ms where 74 were aimed
        // at, and the aim went to 100 for 23 s, the ping to 106.
        let mut p = Peer {
            window: Some(700_000.0),
            legs: 4,
            ..Peer::default()
        };
        p.idle.rtts = (0..20).map(|i| 35_900 + 1_300 * i).collect();
        let mut now = Instant::now();
        let aim = p.aim(4, 10).unwrap();
        assert!((73_000.0..74_900.0).contains(&aim), "{aim}");
        let mut dip = |p: &mut Peer, rate, before, late| {
            let tick = in_a_dip(p, rate, before, late);
            p.dipped(now, tick, 10, PEER);
            now += 13 * S;
            (p.aim(4, 10).unwrap(), p.again)
        };
        for (rate, before, late) in [(66.9, 88.0, 76.0), (65.4, 87.0, 75.0)] {
            assert_eq!(dip(&mut p, rate, before, late), (aim, false), "{late} ms");
        }
        // Nor do they confirm one that took longer: the next one tells, for a
        // minute, and no dip follows dip after that.
        assert_eq!(dip(&mut p, 60.0, 130.0, 110.0), (aim, true));
        for again in [true, true, true, true, false] {
            assert_eq!(dip(&mut p, 60.0, 88.0, 76.0), (aim, again));
        }
        assert_eq!(dip(&mut p, 60.0, 130.0, 110.0), (aim, true));
        // Of a lift each takes half, and then the rest: none stays on them.
        let (lifted, _) = dip(&mut p, 60.0, 130.0, 95.0);
        assert!(lifted > aim + 30_000.0, "{aim} to {lifted}");
        let found = p.loaded.unwrap().at;
        let (half, _) = dip(&mut p, 60.0, 90.0, 76.0);
        assert!(half > aim && half < lifted - 8_000.0, "{lifted} to {half}");
        assert!(p.loaded.is_some_and(|l| l.at > found), "a check of it");
        for _ in 0..3 {
            dip(&mut p, 60.0, 90.0, 75.0);
        }
        assert_eq!(p.aim(4, 10), Some(aim));
    }

    #[test]
    fn a_start_that_ends_while_it_tries_a_larger_window_goes_back_from_it() {
        let mut p = Peer {
            window: Some(510_000.0 * WIDER),
            legs: 1,
            wider: Some((85_000.0, 7.5e6, 0)),
            started: STEADY - 1,
            ..Peer::default()
        };
        p.idle.rtts = [46_000; 20].into();
        let now = Instant::now();
        let tick = Tick {
            rate: 8.8e6,
            rtt: 97_000.0,
            least: 90_000.0,
            share: 1.1,
            wire: 8.8e6,
        };
        // It has two ticks more to be told, then it is taken back.
        for _ in 0..2 {
            p.steer(now, tick, true, 10, PEER);
            assert!(p.phase == Phase::Start && p.wider.is_some());
        }
        p.steer(now, tick, true, 10, PEER);
        assert!(p.phase == Phase::Settle && p.wider.is_none());
        assert!(
            (p.window.unwrap() - 510_000.0).abs() < 1.0,
            "{:?}",
            p.window
        );
    }

    #[test]
    fn a_dip_opens_the_legs_on_trial_only_where_the_wait_of_the_line_is_not_it() {
        // What dips found (Mbit/s and ms before, ms in it), the best rate:
        // beside an upload on a line of 36 ms with 100 ms of buffer, and on a
        // busy cell of 75 ms whose probes without load spread by 56.
        let quiet = [36_000; 20];
        let cell: [u32; 20] = std::array::from_fn(|i| 40_000 + 3_700 * i as u32);
        let runs = [
            (
                &quiet,
                42.3,
                [(24.4, 118.0, 85.0), (24.3, 102.0, 79.0)],
                true,
            ),
            (
                &cell,
                35.0,
                [(12.3, 417.0, 142.0), (12.4, 124.0, 100.0)],
                false,
            ),
            (
                &cell,
                35.0,
                [(25.4, 204.0, 124.0), (20.0, 150.0, 130.0)],
                false,
            ),
        ];
        let now = Instant::now();
        for (idle, best, dips, opens) in runs {
            for (rate, before, late) in dips {
                let mut p = Peer {
                    window: Some(350_000.0),
                    legs: 1,
                    dip: Some(Tick {
                        rate: rate * 125_000.0,
                        rtt: before * 1e3,
                        least: before * 1e3,
                        share: 1.0,
                        wire: rate * 125_000.0,
                    }),
                    dip_part: 0.3,
                    dip_last: rate * 125_000.0,
                    late: Some(late * 1e3),
                    late_least: late * 1e3,
                    ..Peer::default()
                };
                p.idle.rtts = idle.iter().copied().collect();
                p.known[0].best = Some(best * 125_000.0);
                // (With a third on the way they carry half.)
                let tick = Tick {
                    wire: rate * 62_500.0,
                    ..p.dip.unwrap()
                };
                p.dipped(now, tick, 10, PEER);
                assert_eq!(
                    p.beside.is_some(),
                    opens,
                    "{rate} Mbit/s at {before} ms, {late} in the dip"
                );
            }
        }
    }

    #[test]
    fn a_busy_cell_jitter_or_a_quiet_line_is_no_upload_of_another() {
        let jitter = || {
            let mut line = Line::new(40.0, 40.0, 100.0);
            line.spike = 0.03;
            Lab::new(line)
        };
        let lines: [(&str, &dyn Fn() -> Lab); 4] = [
            ("a busy cell", &|| busy_cell(1)),
            ("a wait of 70 ms", &|| Lab::new(Line::new(50.0, 36.0, 70.0))),
            ("a wait of 100 ms and spikes", &jitter),
            ("a quiet line", &|| Lab::new(Line::new(50.0, 60.0, 0.0))),
        ];
        for (name, make) in lines {
            for legs in [1, 4] {
                // (After 10 s few probes told the wait of the line.)
                for idle in [10, 120] {
                    for seed in 1..=10 {
                        let mut lab = make();
                        lab.line.random = seed * 0x1234_5678_9abc_def1;
                        lab.over = if legs == 1 { 1.0 } else { 0.6 };
                        lab.idle(idle);
                        lab.run(legs, 1);
                        for second in 1..60 {
                            lab.more(1, lab.line.base);
                            assert!(
                                !beside(&lab),
                                "{name}, {legs} legs, idle {idle} s, seed {seed}: no cap in second {second}"
                            );
                        }
                    }
                }
            }
        }
    }

    /// A tick of a second after `at`, in which `legs` were backlogged and
    /// took `rate` bytes together, the floor `floor` (µs).
    fn second(caps: &mut Caps, at: &mut Instant, legs: &[Leg], rate: u64, floor: u32) {
        for l in legs {
            backlog(l, 1000, rate / legs.len() as u64);
        }
        *at += S;
        caps.tick(*at, &floors(floor), &Rtts::new(), legs);
    }

    #[test]
    fn the_recorded_seconds_that_the_cap_before_followed_down_leave_the_window() {
        // What the legs delivered (Mbit/s) and the lowest round trip of
        // their subflows (ms) in an emulated upload of 46 Mbit/s whose round
        // trip varies by 40 ms. The cap before took the first second, a probe
        // that found no more, for the path's rate, and the wait for its
        // queue: 737 kB to 287 within eight seconds, and the rate after it.
        const SEEN: [(f64, f64); 24] = [
            (37.5, 70.0),
            (38.2, 70.0),
            (44.3, 75.0),
            (43.1, 66.0),
            (38.4, 49.0),
            (37.2, 74.0),
            (33.1, 68.0),
            (30.8, 49.0),
            (28.4, 56.0),
            (30.8, 50.0),
            (30.6, 66.0),
            (31.1, 37.0),
            (30.7, 51.0),
            (26.6, 60.0),
            (30.5, 64.0),
            (27.9, 69.0),
            (31.3, 46.0),
            (31.4, 52.0),
            (30.2, 45.0),
            (19.3, 52.0),
            (27.4, 64.0),
            (31.8, 37.0),
            (34.3, 44.0),
            (33.0, 60.0),
        ];
        let mut lab = Lab::new(Line::new(46.0, 36.0, 40.0));
        lab.idle(60);
        lab.run(1, 60);
        let before = lab.caps.peers[&PEER].window.unwrap();
        for (i, (mbit, rtt)) in SEEN.into_iter().enumerate() {
            let legs = lab.legs.clone();
            for _ in 0..5 {
                let rtt = Duration::from_secs_f64(rtt / 1e3);
                lab.caps.answered(lab.at, PEER, rtt, &legs);
            }
            let rate = (mbit * 125_000.0) as u64;
            second(&mut lab.caps, &mut lab.at, &legs, rate, 36_000);
            let now = lab.caps.peers[&PEER].window.unwrap();
            assert!(now >= before * 0.95, "{i}: {before:.0} to {now:.0}");
        }
    }

    #[test]
    fn a_lane_that_is_stuck_gets_a_push_and_the_rate_is_back() {
        // One leg and four on a line of 96 Mbit/s and 30 ms. While a lane is
        // stuck they deliver two thirds of that, whatever their window is,
        // until they have more than twice as much for a second: from their
        // start on, and in the middle of a transfer.
        for (n, share, ms_stuck) in [(1, 1.0, 45.0), (4, 1.5, 36.0)] {
            for from in [0, 30] {
                let mut caps = Caps::new(10, relay::LEG_SNDBUF);
                let mut at = Instant::now();
                let legs: Vec<Leg> = (0..n).map(leg).collect();
                let window = || legs.iter().map(|l| f64::from(cap(l))).sum::<f64>();
                caps.tick(at, &floors(30_000), &Rtts::new(), &[]);
                for l in &legs {
                    caps.start(PEER, &l.2);
                }
                let (mut stuck, mut freed, mut last) = (false, None, window());
                let mut run = Vec::new();
                for i in 0..60 {
                    stuck |= i == from;
                    let push = caps.peers[&PEER].phase == Phase::Push;
                    if stuck && push && window() > last * 2.0 {
                        stuck = false;
                        freed = Some(i);
                    }
                    last = window();
                    let mut took = 0.0;
                    for _ in 0..5 {
                        let on_way = window() * share;
                        let free = (12_000.0, (on_way / 12_000.0).max(30.0));
                        let (rate, ms) = if stuck { (8_000.0, ms_stuck) } else { free };
                        let bytes = (rate * 200.0_f64).min(on_way * 200.0 / ms);
                        for l in &legs {
                            backlog(l, 200, (bytes / n as f64) as u64);
                        }
                        took += bytes / 12_000_000.0;
                        caps.answered(at, PEER, Duration::from_secs_f64(ms / 1e3), &legs);
                    }
                    at += S;
                    caps.tick(at, &floors(30_000), &Rtts::new(), &legs);
                    run.push(took);
                }
                let what = format!("{n} legs, stuck from {from}, freed {freed:?}: {run:?}");
                let freed = freed.expect(&what);
                assert!(freed <= from + 15, "{what}");
                assert!(run[freed + 3..].iter().all(|used| *used >= 0.95), "{what}");
                // (A push alone raises no aim.)
                let known = caps.peers[&PEER].known;
                assert!(known.iter().all(|k| k.raised.is_none()), "{what}");
            }
        }
    }

    #[test]
    fn a_lane_that_is_stuck_behind_the_legs_own_queue_gets_its_push_after_the_dip() {
        // As above, but the probes told the round trip without load, and the
        // other lanes keep a queue over the aim: the rate is two thirds and
        // the queue the legs' own, as where a line got slower. The dip says
        // so, and the push after it frees the lane.
        for (n, share) in [(1, 1.0), (4, 1.5)] {
            let mut caps = Caps::new(10, relay::LEG_SNDBUF);
            let mut at = Instant::now();
            caps.tick(at, &floors(30_000), &Rtts::new(), &[]);
            for _ in 0..=IDLE_MIN {
                at += IDLE_AFTER * 2;
                caps.tick(at, &floors(30_000), &Rtts::new(), &[]);
                caps.probed(&[(PEER, (at, S * 3 / 100))].into());
            }
            let legs: Vec<Leg> = (0..n).map(leg).collect();
            let window = || legs.iter().map(|l| f64::from(cap(l))).sum::<f64>();
            for l in &legs {
                caps.start(PEER, &l.2);
            }
            let (mut stuck, mut freed, mut last) = (false, None, window());
            let (mut run, mut dips) = (Vec::new(), 0);
            for i in 0..90 {
                stuck |= i == 40;
                let phase = caps.peers[&PEER].phase;
                if stuck && phase == Phase::Push && window() > last * 2.0 {
                    stuck = false;
                    freed = Some(i);
                }
                dips += usize::from(stuck && phase == Phase::Dip);
                last = window();
                let mut took = 0.0;
                for _ in 0..5 {
                    let on_way = window() * share;
                    let rate = if stuck { 8_000.0 } else { 12_000.0 };
                    let ms = (on_way * if stuck { 0.95 } else { 1.0 } / rate).max(30.0);
                    let bytes = (rate * 200.0_f64).min(on_way * 200.0 / ms);
                    for l in &legs {
                        backlog(l, 200, (bytes / n as f64) as u64);
                    }
                    took += bytes / 12_000_000.0;
                    caps.answered(at, PEER, Duration::from_secs_f64(ms / 1e3), &legs);
                }
                at += S;
                caps.tick(at, &floors(30_000), &Rtts::new(), &legs);
                run.push(took);
            }
            let what = format!("{n} legs, {dips} dips, freed {freed:?}: {run:?}");
            let freed = freed.expect(&what);
            assert!(freed <= 60, "{what}");
            assert!(run[freed + 5..].iter().all(|used| *used >= 0.95), "{what}");
        }
    }

    #[test]
    fn lanes_that_get_stuck_again_and_again_raise_the_aim_to_its_limit_only() {
        // One leg and four on a line of 96 Mbit/s and 30 ms that deliver two
        // thirds of it in every second without a push, for ten minutes.
        for n in [1, 4] {
            let mut caps = Caps::new(10, relay::LEG_SNDBUF);
            let mut at = Instant::now();
            caps.tick(at, &floors(30_000), &Rtts::new(), &[]);
            for _ in 0..=IDLE_MIN {
                at += IDLE_AFTER * 2;
                caps.tick(at, &floors(30_000), &Rtts::new(), &[]);
                caps.probed(&[(PEER, (at, S * 3 / 100))].into());
            }
            let legs: Vec<Leg> = (0..n).map(leg).collect();
            for l in &legs {
                caps.start(PEER, &l.2);
            }
            let mut most = 0.0_f64;
            for i in 0..600 {
                let push = caps.peers[&PEER].phase == Phase::Push;
                for _ in 0..5 {
                    let window = legs.iter().map(|l| f64::from(cap(l))).sum::<f64>();
                    let ms = (window * 0.8 / 12_000.0).max(30.0);
                    let rate = if push { 12_000.0 } else { 8_000.0 };
                    let bytes = (window * 0.8 / ms).min(rate) * 200.0;
                    for l in &legs {
                        backlog(l, 200, (bytes / n as f64) as u64);
                    }
                    caps.answered(at, PEER, Duration::from_secs_f64(ms / 1e3), &legs);
                }
                at += S;
                caps.tick(at, &floors(30_000), &Rtts::new(), &legs);
                let aim = caps.view(PEER).map_or(0.0, |v| f64::from(v.aim_us));
                assert!(aim <= 30_000.0 + OVER_MAX + 1.0, "{n} legs, {i} s: {aim}");
                most = most.max(aim);
            }
            assert!(most >= 30_000.0 + OVER_MAX - 1.0, "{n} legs: {most}");
        }
    }

    /// `n` seconds on a line of 96 Mbit/s and 30 ms: `live` legs share what
    /// their caps let on the way, those of `dead` are full and take nothing.
    /// What each second took of the line.
    fn share_of(
        caps: &mut Caps,
        at: &mut Instant,
        (live, dead): (&[Leg], &[Leg]),
        n: usize,
    ) -> Vec<f64> {
        let all: Vec<Leg> = live.iter().chain(dead).cloned().collect();
        let mut out = Vec::new();
        for _ in 0..n {
            let mut took = 0.0;
            for _ in 0..5 {
                let window: f64 = live.iter().map(|l| f64::from(cap(l))).sum();
                let ms = (window / 12_000.0).max(30.0);
                let bytes = window / ms * 200.0;
                for l in live {
                    backlog(l, 200, (bytes / live.len() as f64) as u64);
                }
                for l in dead {
                    backlog(l, 200, 0);
                }
                took += bytes;
                caps.answered(*at, PEER, Duration::from_secs_f64(ms / 1e3), &all);
            }
            *at += S;
            caps.tick(*at, &floors(30_000), &Rtts::new(), &all);
            out.push(took / 12_000_000.0);
        }
        out
    }

    #[test]
    fn legs_whose_devices_take_nothing_have_no_share_of_the_window() {
        let mut caps = Caps::new(10, relay::LEG_SNDBUF);
        let mut at = Instant::now();
        let legs: Vec<Leg> = (0..5).map(leg).collect();
        let (live, dead) = legs.split_at(1);
        caps.tick(at, &floors(30_000), &Rtts::new(), &[]);
        for l in &legs {
            caps.start(PEER, &l.2);
        }
        // One healthy leg beside four dead ones, from their start on: the
        // rate of the line within some seconds, as alone.
        let run = share_of(&mut caps, &mut at, (live, dead), 30);
        assert!(run[8..].iter().all(|used| *used >= 0.97), "{run:?}");
        assert_eq!(caps.peers[&PEER].busy, 1);
        let window = caps.peers[&PEER].window.unwrap();
        assert!(f64::from(cap(&live[0])) >= window * 0.99);
        // (A dead one is capped as one more leg would be.)
        assert!(cap(&dead[0]) > 0 && cap(&dead[0]) < cap(&live[0]));
        // A device takes again: its leg counts from that second on.
        let (live, dead) = legs.split_at(2);
        let run = share_of(&mut caps, &mut at, (live, dead), 10);
        assert!(run.iter().all(|used| *used >= 0.97), "{run:?}");
        assert_eq!(caps.peers[&PEER].busy, 2);
        // And it stops in the middle of a transfer.
        let (live, dead) = legs.split_at(1);
        let run = share_of(&mut caps, &mut at, (live, dead), 20);
        assert!(run[8..].iter().all(|used| *used >= 0.97), "{run:?}");
        // None of them moves: no transfer, so the probes are those of the
        // path without load.
        share_of(&mut caps, &mut at, (&[], &legs), 10);
        assert_eq!(caps.peers[&PEER].busy, 0);
        assert!(caps.peers[&PEER].idle.since.is_some());
    }

    #[test]
    fn where_no_probe_is_answered_the_round_trips_of_the_subflows_steer() {
        let mut lab = Lab::new(Line::new(100.0, 30.0, 0.0));
        lab.idle(60);
        lab.probes = false;
        let run = lab.run(1, 60);
        // (They read 15 ms too high: the window stays smaller, the rate
        // lower, but bounded both ways.)
        let (used, rtt) = sums(&run[30..]);
        assert!(used >= 0.9 && rtt <= 60.0, "{used:.3}, {rtt:.1} ms");
    }

    #[test]
    fn a_binding_grant_only_blocks_the_interval_and_peer_that_used_it() {
        let mut caps = Caps::new(0, relay::LEG_SNDBUF);
        let at = Instant::now();
        let legs = [leg(1), leg(2)];
        legs[1].2.memory_bound.store(true, Ordering::Relaxed);
        backlog(&legs[0], 900, 1_000_000);
        caps.tick(at, &floors(30_000), &Rtts::new(), &legs);
        assert!(!caps.worked(at, PEER).memory_bound, "idle leg");
        legs[1].2.memory_bound.store(true, Ordering::Relaxed);
        backlog(&legs[1], 900, 1_000_000);
        caps.tick(at + S, &floors(30_000), &Rtts::new(), &legs);
        assert!(caps.worked(at + S, PEER).memory_bound);
        assert!(!caps.worked(at + S, Ipv4Addr::LOCALHOST).memory_bound);
        backlog(&legs[1], 900, 1_000_000);
        caps.tick(at + S * 2, &floors(30_000), &Rtts::new(), &legs);
        assert!(!caps.worked(at + S * 2, PEER).memory_bound);
    }

    #[test]
    fn memory_limits_a_transfer_only_where_it_holds_back_much_of_it() {
        // As on a real line: four uploads, and a console beside them that
        // slept and sent some bytes from a buffer of 64 KiB. Its mark let no
        // comparison of two numbers of lanes begin.
        let mut caps = Caps::new(0, relay::LEG_SNDBUF);
        let mut at = Instant::now();
        let legs: Vec<Leg> = (1..=5).map(leg).collect();
        let mut second = |marked: &[(usize, u64, u64)], uploads: u64| {
            at += S;
            for l in &legs[..4] {
                backlog(l, if uploads > 0 { 950 } else { 0 }, uploads);
            }
            for (i, ms, bytes) in marked {
                backlog(&legs[*i], *ms, *bytes);
                legs[*i].2.memory_bound.store(true, Ordering::Relaxed);
            }
            caps.tick(at, &floors(30_000), &Rtts::new(), &legs);
            caps.worked(at, PEER).memory_bound
        };
        assert!(!second(&[(4, 0, 128)], 1_300_000));
        assert!(!second(&[(4, 0, 496)], 1_300_000));
        // One that waits for its buffer and carries next to nothing beside
        // the others, and one of the uploads.
        assert!(!second(&[(4, 900, 60_000)], 1_300_000));
        assert!(second(&[(0, 0, 0)], 1_300_000));
        assert!(second(&[(4, 900, 600_000)], 1_300_000));
        // Alone it is the transfer.
        assert!(second(&[(4, 900, 60_000)], 0));
        assert!(!second(&[(4, 0, 60_000)], 0));
    }

    /// What the caps need to know of the lanes of [`PEER`].
    fn on_lanes(n: u8, needs: Option<Needs>) -> BTreeMap<Ipv4Addr, (u8, Option<Needs>)> {
        [(PEER, (n, needs))].into()
    }

    fn try_something(lab: &Lab) -> bool {
        lab.caps.worked(lab.at, PEER).tries
    }

    #[test]
    fn where_a_test_of_the_lanes_is_due_the_caps_hold_still() {
        let mut like = 0;
        for seed in 1..=8 {
            let mut lab = busy_cell(seed);
            lab.over = 0.6;
            lab.idle(120);
            // As they like, then asked: what runs ends, one dip at most.
            lab.run(4, 60);
            for _ in 0..60 {
                lab.more(1, 42.0);
                like += u32::from(try_something(&lab));
            }
            let (mut tried, mut late) = (0, 0);
            for t in 1..=70 {
                lab.caps.set_lanes(&on_lanes(4, Some(Needs::Quiet)));
                let ran = lab.more(1, 42.0)[0];
                // (They have to see to a round trip that is too long.)
                let p = &lab.caps.peers[&PEER];
                if p.lateness(ran.rtt * 1e3, p.aim(4, 10).unwrap()) != Some(0) {
                    late = t + 8;
                }
                tried += u32::from(try_something(&lab) && t > 15.max(late));
            }
            assert!(tried <= 8, "seed {seed}: still at it for {tried} s");
        }
        assert!(like >= 3, "{like} s of 480 without a test");
    }

    #[test]
    fn only_a_test_of_more_lanes_gets_a_larger_window() {
        let mut lab = with_bbr(90.0, 40.0, 4);
        lab.run(4, 40);
        let window = lab.caps.peers[&PEER].window;
        let caps = |lab: &Lab| lab.legs.iter().map(cap).sum::<u32>();
        let needs = |lab: &Lab| {
            let each = lab.legs.iter().map(|l| l.2.needs.load(Ordering::Relaxed));
            each.sum::<u32>()
        };
        lab.caps.set_lanes(&on_lanes(4, None));
        while lab.caps.peers[&PEER].phase != Phase::Steady || try_something(&lab) {
            lab.caps.set_lanes(&on_lanes(4, Some(Needs::Quiet)));
            lab.more(1, 40.0);
        }
        let before = caps(&lab);
        for (test, n, gain) in [
            (Needs::Fewer, 2, 1.0),
            (Needs::More, 8, 1.0),
            (Needs::More, 8, 1.6),
        ] {
            let rate = lab.line.rate;
            for (t, lanes) in [4, 4, 4, 4, 4, n, n, n, n, n].into_iter().enumerate() {
                lab.caps.set_lanes(&on_lanes(lanes, Some(test)));
                lab.line.rate = if lanes == n { rate * gain } else { rate };
                let ran = lab.more(1, 40.0)[0];
                assert!(!try_something(&lab), "{test:?}");
                let p = &lab.caps.peers[&PEER];
                let (aim, grown) = (p.aim(4, 10).unwrap() / 1e3, p.grown());
                let now = f64::from(caps(&lab)) / f64::from(before);
                let what = format!(
                    "{test:?}, {gain}, {t}: {:.2}, {:.0} ms, aim {aim:.0}, {now:.2}",
                    ran.used, ran.rtt
                );
                // (What more lanes carry more fits in, and the queue is no
                // longer than the caps aim at.)
                assert!((now / grown - 1.0).abs() < 0.05, "{what}");
                let more = test == Needs::More && lanes == 8;
                assert!(more || (grown - 1.0).abs() < 1e-9, "{what}");
                assert!(gain > 1.1 || (0.8..=1.2).contains(&grown), "{what}");
                assert!(t < 9 || gain < 1.1 || grown >= 1.3, "{what}");
                assert!(
                    t % 5 < 3 || ran.used >= 0.9 && ran.rtt <= aim + 5.0,
                    "{what}"
                );
                // (Memory: half more than it was is enough for a test.)
                let needs = f64::from(needs(&lab)) / f64::from(caps(&lab));
                assert!((needs - (1.5 / grown).min(1.0)).abs() < 0.01, "{needs:.2}");
            }
            lab.line.rate = rate;
            // The same number after it: the window is the one it was, and no
            // push comes at once.
            lab.caps.peers.get_mut(&PEER).unwrap().next_push = 7;
            lab.caps.set_lanes(&on_lanes(4, None));
            assert_eq!(lab.caps.peers[&PEER].next_push, 7, "{test:?}");
            lab.more(1, 40.0);
            let now = f64::from(caps(&lab)) / f64::from(before);
            assert!((now - 1.0).abs() < 0.05, "after {test:?}: {now:.2}");
        }
        assert!(window.is_some());
        // Another number: the window may not fit.
        lab.caps.set_lanes(&on_lanes(8, Some(Needs::More)));
        lab.caps.set_lanes(&on_lanes(8, None));
        assert_eq!(lab.caps.peers[&PEER].next_push, 0);
    }

    #[test]
    fn more_lanes_get_a_smaller_window_where_theirs_makes_the_queue() {
        // Each lane has a limit, and what waits there the probe does not see:
        // the window on four lanes is twice what the line holds, and on eight
        // the queue is in the line.
        let mut lab = with_bbr(90.0, 40.0, 4);
        lab.run(4, 40);
        lab.caps.set_lanes(&on_lanes(4, None));
        while lab.caps.peers[&PEER].phase != Phase::Steady || try_something(&lab) {
            lab.caps.set_lanes(&on_lanes(4, Some(Needs::Quiet)));
            lab.more(1, 40.0);
        }
        let fits = lab.caps.peers[&PEER].window.unwrap();
        lab.caps.set_lanes(&on_lanes(4, Some(Needs::More)));
        lab.caps.peers.get_mut(&PEER).unwrap().window = Some(fits * 2.0);
        for t in 0..9 {
            lab.caps.set_lanes(&on_lanes(8, Some(Needs::More)));
            let ran = lab.more(1, 40.0)[0];
            let p = &lab.caps.peers[&PEER];
            let aim = p.aim(4, 10).unwrap() / 1e3;
            let what = format!("{t}: {:.2}, {:.0} ms, {:.2}", ran.used, ran.rtt, p.grown);
            assert!((0.5..=1.0).contains(&p.grown), "{what}");
            assert!(ran.used >= 0.9, "{what}");
            assert!(t < 5 || ran.rtt <= aim + 5.0, "{what}, aim {aim:.0}");
        }
        // On the lanes there were it is the one they had, and where eight
        // stay it is theirs.
        lab.caps.set_lanes(&on_lanes(4, Some(Needs::More)));
        assert!((lab.caps.peers[&PEER].grown() - 1.0).abs() < 1e-9);
        lab.caps.set_lanes(&on_lanes(8, None));
        let stays = lab.caps.peers[&PEER].window.unwrap();
        assert!((0.9..=1.3).contains(&(stays / fits)), "{stays} {fits}");
    }

    #[test]
    fn a_test_of_the_lanes_ends_where_the_round_trip_gets_long() {
        // The line falls to a sixth, or by half, in the middle of a
        // comparison: the caps get it back as without one.
        let fall = |test: Option<Needs>, part: f64| {
            // (Legs whose congestion control lets the whole window on the way.)
            let mut lab = Lab::new(Line::new(90.0, 40.0, 0.0));
            lab.idle(60);
            lab.run(4, 40);
            // (In turns on the lanes there were, and on the other number.)
            let other = if test == Some(Needs::More) { 8 } else { 2 };
            let on = |t: usize| if (t / 5).is_multiple_of(2) { 4 } else { other };
            lab.caps.set_lanes(&on_lanes(4, None));
            for t in 0..30 {
                lab.caps.set_lanes(&on_lanes(on(t), test));
                lab.more(1, 40.0);
                assert!(
                    t < 5 || test.is_none() || !try_something(&lab),
                    "{test:?}: {t}"
                );
            }
            lab.line.rate /= part;
            let mut ended = None;
            let mut got = Vec::new();
            for t in 1..=40 {
                let test = test.filter(|_| ended.is_none());
                let lanes = if test.is_some() { on(t) } else { 4 };
                lab.caps.set_lanes(&on_lanes(lanes, test));
                got.extend(lab.more(1, 40.0));
                if test.is_some() && try_something(&lab) {
                    ended = Some(t);
                }
            }
            let (used, rtt) = sums(&got[12..]);
            (ended, used, rtt)
        };
        for (test, part, least) in [
            (Needs::Fewer, 6.0, 4),
            (Needs::More, 6.0, 4),
            (Needs::Fewer, 2.0, 10),
        ] {
            let (_, alone, took) = fall(None, part);
            let (ended, used, rtt) = fall(Some(test), part);
            let what = format!("{test:?} / {part}: {ended:?}, {used:.2}, {rtt:.0} ms");
            assert!(ended.is_some_and(|t| t <= least), "{what}");
            assert!(
                used >= alone - 0.05 && rtt <= took + 10.0,
                "{what}, alone {alone:.2}, {took:.0} ms"
            );
        }
    }

    /// What [`with_the_law`] told: what the legs used of what the lanes that
    /// hold carry, the round trip, the law, its changes, and when its trials
    /// ended.
    struct Ran {
        used: f64,
        rtt: f64,
        law: Law,
        changes: Vec<(usize, u8)>,
        ends: Vec<usize>,
    }

    /// `secs` of four legs on `lab`, whose line carries `rate` (Mbit/s) with
    /// so many lanes, under the caps and the law of the lanes.
    fn with_the_law(
        lab: &mut Lab,
        seed: u64,
        secs: usize,
        floor: f64,
        rate: impl Fn(u8) -> f64,
    ) -> Ran {
        let limits = Limits::new(&LaneAuto::default(), 8, 4);
        let mut law = Law::new(limits, None, 0.0, seed);
        lab.line.rate = rate(4) * 125_000.0;
        lab.begin(4);
        let (mut waited, mut used, mut rtts) = (0, 0.0, Vec::new());
        let (mut changes, mut ends, mut before) = (Vec::new(), Vec::new(), false);
        for t in 1..=secs {
            let lanes = law.lanes();
            lab.line.rate = rate(lanes) * 125_000.0;
            let ran = lab.more(1, floor)[0];
            used += ran.used * rate(lanes) / rate(law.active());
            rtts.push(ran.rtt);
            let worked = lab.caps.worked(lab.at, PEER);
            let backlog = worked.backlog_ns - std::mem::replace(&mut waited, worked.backlog_ns);
            let s = auto::Second {
                span: 1.0,
                bytes: (ran.used * lab.line.rate) as u64,
                backlog: (backlog as f64 / 1e9).min(1.0),
                relayed: 1.0,
                receiver: worked.held,
                memory_bound: worked.memory_bound,
                ping_us: Some((ran.rtt * 1e3) as u32),
                aim_us: worked.aim_us,
                shaped: false,
                spread: 8,
                there: 8,
                full: false,
                room: true,
                free: !worked.beside,
                tries: worked.tries,
                learns: false,
                firm: 0.0,
            };
            if let Some(change) = law.tick(t as f64, &s) {
                changes.push((t, change.to));
            }
            if std::mem::replace(&mut before, law.trying()) && !law.trying() {
                ends.push(t);
            }
            lab.caps.set_lanes(&on_lanes(law.lanes(), law.needs()));
        }
        rtts.sort_by(f64::total_cmp);
        Ran {
            used: used / secs as f64,
            rtt: rtts[rtts.len() / 2],
            law,
            changes,
            ends,
        }
    }

    #[test]
    fn under_the_caps_a_test_of_the_lanes_gets_its_result_within_minutes() {
        // A line whose wait varies as that of the real one does, and a busy
        // cell. Without a limit per lane two carry as much as four, with one
        // eight carry more.
        // The test costs the transfers nothing.
        let steady = |seed: u64| {
            let mut lab = Lab::new(Line::new(90.0, 40.0, 20.0));
            lab.line.random = seed * 0x1234_5678_9abc_def1;
            lab.keeps = 2.9;
            lab
        };
        for (name, floor, all) in [("steady", 40.0, 90.0), ("cell", 42.0, 40.0)] {
            let line: fn(u64) -> Lab = if name == "steady" { steady } else { busy_cell };
            let (mut with, mut without) = (0.0, 0.0);
            for seed in 1..=8 {
                let lab = || {
                    let mut lab = line(seed);
                    lab.over = 0.6;
                    lab.idle(120);
                    lab
                };
                let what = |ran: &Ran| {
                    format!(
                        "{name} {seed}: {:.3}, {:.0} ms, {:?}, {:?}, {:?}, {:?}",
                        ran.used,
                        ran.rtt,
                        ran.changes,
                        ran.ends,
                        ran.law.test(600.0),
                        ran.law.pairs()
                    )
                };
                let mut alone = lab();
                alone.begin(4);
                let alone = sums(&alone.more(600, floor));
                let free = with_the_law(&mut lab(), seed, 600, floor, |_| all);
                let told = format!("{}, alone {alone:.3?}", what(&free));
                assert!([2, 4].contains(&free.law.active()), "{told}");
                assert!(free.ends.first().is_some_and(|t| *t <= 360), "{told}");
                assert!(free.used >= alone.0 - 0.06, "{told}");
                assert!(free.rtt <= alone.1 + 10.0, "{told}");
                (with, without) = (with + free.used / 8.0, without + alone.0 / 8.0);
                let each = |lanes: u8| (f64::from(lanes) * all / 7.0).min(all);
                let limited = with_the_law(&mut lab(), seed, 600, floor, each);
                assert_eq!(limited.law.active(), 8, "{}", what(&limited));
            }
            assert!(
                with >= without - 0.02,
                "{name}: {with:.3}, alone {without:.3}"
            );
        }
    }

    #[test]
    fn without_a_round_trip_or_with_a_queue_of_0_there_is_no_cap() {
        let mut at = Instant::now();
        let a = [leg(1)];
        let other = [((Ipv4Addr::new(240, 0, 0, 3), 0), 5000)].into();
        let mut caps = Caps::new(10, relay::LEG_SNDBUF);
        caps.start(PEER, &a[0].2);
        for _ in 0..3 {
            backlog(&a[0], 1000, 12_500_000);
            at += S;
            caps.tick(at, &other, &Rtts::new(), &a);
            assert_eq!(cap(&a[0]), 0);
        }
        // Off: never, and nothing is asked for.
        let mut caps = Caps::new(0, relay::LEG_SNDBUF);
        caps.start(PEER, &a[0].2);
        for _ in 0..3 {
            caps.probed(&[(PEER, (at, S / 30))].into());
            second(&mut caps, &mut at, &a, 12_500_000, 30_000);
            assert_eq!(cap(&a[0]), 0);
            assert_eq!(caps.wanted().count(), 0);
        }
        assert_eq!(caps.view(PEER), None);
        // (What is known of the path holds for when it is capped again.)
        let p = &caps.peers[&PEER];
        assert!(p.window.is_none() && p.busy == 0 && p.ticks.is_empty());
        assert_eq!((p.floor.rtt(), p.idle.rtts.len()), (Some(30_000), 0));
    }

    #[test]
    fn the_floor_holds_five_minutes_and_a_busy_peer_drains_where_it_was_not_seen_again() {
        let mut caps = Caps::new(10, relay::LEG_SNDBUF);
        let t0 = Instant::now();
        let mut at = t0;
        let a = [leg(1)];
        // The floor of the start, then a queue of 10 ms under the load.
        caps.tick(at, &floors(30_000), &Rtts::new(), &a);
        let mut drained = Vec::new();
        let mut usual = 0;
        for i in 1..=400 {
            // (The drain's tick: the floor is seen again.)
            let drains = caps.peers[&PEER].phase == Phase::Drain;
            let seen = if drains { 30_000 } else { 40_000 };
            if !drains {
                usual = cap(&a[0]);
            }
            for _ in 0..5 {
                caps.answered(at, PEER, Duration::from_millis(55), &a);
            }
            second(&mut caps, &mut at, &a, 12_500_000, seen);
            if caps.peers[&PEER].phase == Phase::Drain {
                drained.push(i);
                assert!(cap(&a[0]) < usual * 3 / 4, "{usual} {}", cap(&a[0]));
            }
            assert_eq!(caps.peers[&PEER].floor.rtt(), Some(30_000), "at {i} s");
        }
        // Not in the first half (the floor of the start is in it); in the
        // second, which has not seen it again, 10 s before its end; not in
        // the third, which has the drain's sample.
        assert_eq!(drained, vec![290]);
        // Without load no drain: a floor that rose is taken.
        let mut caps = Caps::new(10, relay::LEG_SNDBUF);
        caps.tick(t0, &floors(30_000), &Rtts::new(), &[]);
        caps.tick(t0 + FLOOR_HALF, &floors(40_000), &Rtts::new(), &[]);
        caps.tick(t0 + FLOOR_HALF * 2, &floors(40_000), &Rtts::new(), &[]);
        assert_eq!(caps.peers[&PEER].floor.rtt(), Some(40_000));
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
        let mut at = Instant::now();
        let both = [leg(1), (2, other, Arc::new(Counts::default()))];
        let mut lanes = floors(30_000);
        lanes.extend((0..4).map(|l| ((other, l), 30_000)));
        for _ in 0..3 {
            for l in &both {
                backlog(l, 1000, 12_500_000);
            }
            at += S;
            caps.tick(at, &lanes, &Rtts::new(), &both);
        }
        assert_eq!((cap(&both[0]), cap(&both[1])), (START, 0));
        assert!(
            caps.peers[&other].window.is_none(),
            "an uncapped peer has no window"
        );
        // Off for that tunnel too, live: its legs get their buffers back at
        // the next tick, its window goes.
        caps.set_queues([(PEER, 0)].into());
        assert_eq!(caps.queue(PEER), (0, true));
        at += S;
        caps.tick(at, &lanes, &Rtts::new(), &both);
        assert_eq!(cap(&both[0]), 0);
        assert!(caps.peers.values().all(|p| p.window.is_none()));
        assert_eq!(caps.view(PEER), None);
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
        let of = |value: Option<&str>| {
            super::super::Settings::from_vars(|name| {
                value
                    .filter(|_| name == relay::QUEUE_ENV)
                    .map(str::to_string)
            })
            .unwrap()
        };
        let settings = of(None);
        assert_eq!((settings.queue_ms, settings.queue_env), (10, false));
        let empty = of(Some(" "));
        assert_eq!((empty.queue_ms, empty.queue_env), (10, false));
        let local = wanderlan_core::config::Local::default();
        let own = local
            .relay_queue(wanderlan_core::identity::SiteId::provisional("lab"))
            .ms();
        assert_eq!(own, None, "auto: the box's");
        let mut caps = Caps::new(settings.queue_ms, relay::LEG_SNDBUF);
        caps.set_queues(own.map(|q| (PEER, q)).into_iter().collect());
        assert_eq!(caps.queue(PEER), (10, false));
        // A transfer is capped from its begin on, its legs together.
        let mut at = Instant::now();
        caps.tick(at, &floors(30_000), &Rtts::new(), &[]);
        let legs: Vec<Leg> = (0..4).map(leg).collect();
        for l in &legs {
            caps.start(PEER, &l.2);
        }
        let together = |legs: &[Leg]| legs.iter().map(cap).sum::<u32>();
        assert!(together(&legs) <= START && together(&legs) > 0);
        second(&mut caps, &mut at, &legs, 12_500_000, 30_000);
        assert!(together(&legs) <= START && together(&legs) > 0);
        // The variable at 0: no cap where a tunnel sets none.
        let off = of(Some("0"));
        assert_eq!((off.queue_ms, off.queue_env), (0, true));
        assert_eq!(
            Caps::new(off.queue_ms, relay::LEG_SNDBUF).queue(PEER),
            (0, false)
        );
    }
}
