//! The memory the box's TCP has, and what of it the relay's legs may take.
//!
//! The kernel counts the buffers of all TCP and MPTCP sockets of the box
//! together, over every network namespace, against the three marks of
//! `net.ipv4.tcp_mem`: by default about 4.7, 6.2 and 9.4 % of the RAM (97,
//! 130 and 195 MB of 2 GB). Beyond the second it clamps the windows of all
//! of them to a few segments until they hold less than the first again;
//! beyond the third it refuses every socket more to send, also the few
//! bytes of a new connection. What MPTCP receives it takes in all the
//! same, up to the socket's own buffer. A leg whose device takes nothing
//! (paused, or gone without a word: its TCP gives up after a quarter of an
//! hour) fills its receive buffer, and a few of them held all there was: no
//! leg sent any more, no hello was answered, and no new split began until
//! their devices' connections timed out.
//!
//! What the relay holds is sized by what each leg needs and by the marks,
//! not by fixed numbers. (Before 1.5.0 a leg received with 32 MiB, 64 in
//! the kernel: more than the first mark of a box of 1 GB, 40 MiB; one
//! connection at 3 Gbit/s whose splice lagged took 45 MiB within a
//! second, the connections in the LAN of eight that were slower than
//! their devices 47, and the leg that was cut to 128 KiB for it under 33
//! MiB in order stood for seconds.)
//!
//! - **A leg receives with what it needs** ([`need_of`]): [`NEED_PER_BYTE`]
//!   times what it delivered in a round trip lately ([`need_rtt`]: twice
//!   the mean of the last seconds and [`RTT_ALLOWANCE`], so also what the
//!   path takes under load), as its worker measures it every 100 ms, and at
//!   least
//!   with an equal share of the budget among the legs that move something
//!   ([`floor_now`]: half of the budget at most). The other box has a
//!   quarter of that window on the way at most (see below), so where the
//!   path or the cap is the limit the window is several times what that has
//!   on the way. It sends with what it needs where the budget is short
//!   ([`send_need_of`]), else as before, and the connection in the LAN
//!   receives with twice that ([`lan_receive`]).
//! - **A leg that moves little keeps its buffer**: up to Linux 6.18 a
//!   window grown larger than the buffer when the kernel last measured the
//!   segments (the first data, and after a run of small ones) never comes,
//!   so an idle one that was cut would be slow for good once it is busy
//!   again. For the same reason a leg keeps its full buffer until
//!   [`JOIN_BYTES`] came, and only then takes the size it told.
//! - **Only splits that need more than the least count** ([`light`],
//!   [`Share::active`]): a site has hundreds of connections open that carry
//!   nothing for minutes, or little. What such a one holds is what it has on
//!   the way. It joins again as soon as it moves more, or its device takes
//!   nothing, with a share like a new one's ([`wake_now`]).
//! - **A window offered stays offered**, whatever buffer the leg has since:
//!   a warm leg offers 32 MiB before any split has it, an idle one what it
//!   had when it was busy. A leg that sent by such a window sent 1.3 MB to
//!   one that had 64 KiB: the lanes dropped it there and waited longer and
//!   longer to send it again (connections stood up to 39 s). So a leg sends
//!   by the window only once that ends later than what was offered before
//!   ([`super::sock::Window::moved`]). Until then it sends with a quarter of
//!   what the other box told, after [`SLEEP_AFTER`] without much to send
//!   with a little of that ([`wake_send_of`]), both by half for each second,
//!   and in both cases with what it needs by its own rate
//!   ([`stale_send_of`]): a quarter of what the other box gives a leg
//!   whatever is left ([`always_of`]). (That has to be more than what the
//!   rate has on the way under load, else the leg gets slower by its own
//!   buffer, and the buffer smaller by its rate. By twice the floor of the
//!   lanes it was not: 68 ms on a line whose round trip was 70 to 170 ms
//!   beside four downloads, and two or three of them fell from 20 to 3 to 6
//!   Mbit/s until 30 MB had gone by. And the rate is what the other box
//!   got, not what the leg took from the LAN: that fills a buffer that
//!   grew, and would make it grow again.)
//! - **A leg that is full and has nothing in order gets room** at the next
//!   look ([`room_for`]), whatever is left of the budget: MPTCP takes
//!   nothing from the subflows while it holds more than its buffer, not
//!   even the segment that all it holds waits for (see below), and what
//!   the lanes hold for it is there anyway.
//! - **The splits share a budget** ([`Share`]): half of the first mark, as
//!   set (the kernel doubles it: all buffers full hold the mark, below
//!   which the kernel limits none). A split costs its leg's receive buffer
//!   and [`SEND_COST`] times its send buffer ([`cost`]). Where the needs of
//!   all of them are more, each gets that part of its need, [`COST_MIN`] at
//!   least ([`part_of`]). A new split starts with a share of what is left
//!   below three quarters of the budget ([`start_of`]; the legs' own buffer
//!   at most, [`LEG_RCVBUF`](wanderlan_core::relay::LEG_RCVBUF) or what the
//!   environment sets), its worker sizes it by its need from then on, and
//!   the others give up what they hold beyond their part. A buffer grows at
//!   once, as far as the budget has it left ([`grown`]), and shrinks by half
//!   at most a [`HELD`], and only while it holds less than a quarter of
//!   itself (what the other box may still have on the way then fits:
//!   nothing is dropped), or where little of the budget is left ([`tight`])
//!   and its device is slower than the path. So the buffers stay within the
//!   budget but for the least of those that begin while it is all given
//!   out, and however many devices stop at once, the splits hold less than
//!   the second mark. A peer of 1.4.0 or older says nothing and sends with
//!   its own buffer: there the leg keeps its buffers, and its share counts
//!   them.
//! - **The other box sends with a quarter of the window it is offered**:
//!   the split's header or its OK tells what the leg receives with at the
//!   start ([`send_buffer_to`](wanderlan_core::relay::send_buffer_to)), then the window its subflows see
//!   (the largest of the last half second to second,
//!   [`super::sock::peer_window`]) bounds the send buffer, and the cap where
//!   it is less. (Up to 7.4 MPTCP may send past the window its peer
//!   announced, see [`LEG_SNDBUF`](wanderlan_core::relay::LEG_SNDBUF).)
//! - **New connections go the plain way** ([`plain_now`]) only where one
//!   more split would not find [`COST_MIN`] in the budget beside those that
//!   carry data ([`room`]: about 78 at the same time on a box of 512 MB, 160
//!   at 1 GB, 350 at 2 GB, 700 at 4 GB), or the kernel is under pressure
//!   already (the box's TCP holds more than the second mark, or than the
//!   first where the budget is all given out: [`TcpMemory::closes`]): the
//!   interception lets them pass (where the budget ran out at once, else at
//!   its next tick), and the tunnel carries them as any other traffic. Those
//!   the relay carries go on. The status and the log say so ([`observe`],
//!   [`state`]).
//! - **A leg is cut at once only where its device takes nothing**: the
//!   connection in the LAN took nothing for [`HELD`] while the leg had bytes
//!   for it. Then it gets at most what is left below half of the first mark
//!   ([`TcpMemory::waiting_leg`]), but never less than it holds. A leg that
//!   moves keeps what it needs, also where its splice is slower than the
//!   path. MPTCP takes nothing from its subflows while it holds
//!   more than its buffer, not even the one segment all it holds waits for
//!   (`__mptcp_move_skbs_from_subflow`): legs cut to 4 MiB and to 128 KiB
//!   under what they held (8 to 33 MiB) stood still at that, their subflows
//!   dropped 4,000 segments in half a second, and the connections stood for
//!   seconds. (A leg of a peer of 1.4.0 or older, which keeps its buffer, is
//!   cut so as soon as its device lags while the memory is short: no budget
//!   bounds it.)

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tracing::{info, warn};

/// The receive buffer of a leg that waits for its device at least
/// (`SO_RCVBUF` as set; each of its subflows holds as much once more).
const WAITING_MIN: u32 = 128 << 10;
/// What a leg that keeps its buffer (of a peer of 1.4.0 or older) holds in
/// order at least where it is cut before [`HELD`] went by.
pub const WAITING: usize = 1 << 20;
/// A leg waits for its device where the connection in the LAN took nothing
/// for this long while the leg had bytes for it (its splice into the LAN
/// stood). One that only lags takes some every few milliseconds. A leg
/// shrinks by half at most once in this time too.
pub const HELD: Duration = Duration::from_secs(1);
/// The receive buffer of a split's leg at least (as set): four times the
/// least send buffer ([`SEND_MIN`]).
pub const RECEIVE_MIN: u32 = 64 << 10;
/// The send buffer of a split's leg at least (as set).
pub const SEND_MIN: u32 = RECEIVE_MIN / 4;
/// What a split costs per byte of its leg's send buffer (as set): the
/// kernel doubles it, the subflows hold what is on the way once more, and
/// the connection in the LAN receives with twice of it ([`lan_receive`]).
pub const SEND_COST: u64 = 4;
/// What a split costs at least: [`RECEIVE_MIN`] and [`SEND_MIN`].
pub const COST_MIN: u64 = RECEIVE_MIN as u64 + SEND_COST * SEND_MIN as u64;
/// What a leg needs to receive per byte it delivers in a round trip, and
/// to send.
pub const NEED_PER_BYTE: f64 = 8.0;
pub const SEND_PER_BYTE: f64 = 2.0;
/// The round trip of a leg's need ([`need_rtt`]): twice the mean of its path
/// lately and this, at least twice the floor of its lanes and this
/// ([`RTT_DEFAULT`] where no floor is known yet), and at most
/// [`LOADED_MOST`] times that. (MPTCP takes a quarter of the window it is
/// offered at most, see [`super::splice`]: so the window grows where it is
/// the limit while the round trip under load is less than about three times
/// this.)
pub const RTT_ALLOWANCE: Duration = Duration::from_millis(2);
pub const RTT_DEFAULT: Duration = Duration::from_millis(20);
/// (A path with a long queue, of the other traffic or its own, takes no
/// more memory than this.)
const LOADED_MOST: u32 = 3;
/// The receive buffer of a split's connection in the LAN, at least and at
/// most (as set; twice the leg's send buffer between).
pub const LAN_MIN: u32 = 128 << 10;
pub const LAN_MAX: u32 = 4 << 20;
/// So much of it follows the leg's send buffer at once ([`Lasting`]).
const LAN_QUICK: u32 = 512 << 10;
/// A send buffer that held for this long at least lasts.
const LASTS: Duration = Duration::from_secs(2);
/// A leg that moves something gets this part of the budget at most as its
/// least ([`floor_now`]: alone it leaves as much for the next).
const START_PART: u64 = 2;
/// A way of a split counts for this long after it last moved more than any
/// may ([`light`]) or stood ([`Share::active`]).
pub const ACTIVE_FOR: Duration = Duration::from_secs(2);
/// A new split counts for this long, whatever it moves: those that begin
/// together get no more together than there is.
pub const START_FOR: Duration = Duration::from_millis(200);
/// What a way that did not count may move before its worker looks again,
/// before it counts at once.
pub const JOIN_BYTES: u64 = RECEIVE_MIN as u64 / 2;
/// A leg that sent little for this long sleeps: it sends with [`WAKE_SEND`]
/// at most from then on, until the window of the other box says what buffer
/// it has there ([`super::splice`]). (Earlier than [`ACTIVE_FOR`]: the other
/// box takes the share of a way back only that is surely sent so.)
pub const SLEEP_AFTER: Duration = Duration::from_secs(1);
/// The send buffer of a leg that sleeps at most ([`wake_send_of`]): about
/// what its lanes send at once after a pause anyway.
pub const WAKE_SEND: u32 = RECEIVE_MIN;
/// The bytes of a connection in the LAN that its device did not make room
/// for yet, at least ([`lan_unsent`]).
pub const UNSENT_MIN: u32 = RECEIVE_MIN / 4;
/// How often a closing of the gate is said at most ([`observe`]).
const TELL_EVERY: Duration = Duration::from_secs(60);

/// The budget of the splits' buffers (as set) where the first mark is
/// `low`: half of it (the kernel doubles them: all of them full hold the
/// mark, below which it limits none).
pub fn budget_of(low: u64) -> u64 {
    low / 2
}

/// The least round trip of a leg's need: by the floor of its lanes.
fn floor_rtt(floor: Option<Duration>) -> Duration {
    floor.map_or(RTT_DEFAULT, |f| 2 * f + RTT_ALLOWANCE)
}

/// The round trip of what a leg needs on a path whose lanes have the
/// floor `floor` (none known: [`RTT_DEFAULT`]) and whose probes took `mean`
/// lately ([`super::trips`]; `None`: none was answered yet).
pub fn need_rtt(floor: Option<Duration>, mean: Option<Duration>) -> Duration {
    let least = floor_rtt(floor);
    mean.map_or(least, |m| {
        (2 * m + RTT_ALLOWANCE).clamp(least, LOADED_MOST * least)
    })
}

/// The round trip by which a way counts ([`light`]) where what it needs goes
/// by `need` ([`need_rtt`]): half of that, but no less than by the floor.
/// (What such a way has on the way is what counts there, without the double
/// for its growth: else 160 connections at 78 KB/s would all count beside a
/// load, and close the way to new ones on a box of 1 GB.)
pub fn light_rtt(floor: Option<Duration>, need: Duration) -> Duration {
    floor_rtt(floor).max(need / 2)
}

/// `rate` bytes a second for `rtt`, `per` times, from `least` to `most`.
fn sized(rate: f64, rtt: Duration, per: f64, least: u32, most: u32) -> u32 {
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let bytes = (rate.max(0.0) * rtt.as_secs_f64() * per) as u64;
    u32::try_from(bytes)
        .unwrap_or(u32::MAX)
        .clamp(least, most.max(least))
}

/// What a leg needs to receive with (as set) that delivered `rate` bytes a
/// second into the LAN on a path of `rtt` ([`need_rtt`]): [`NEED_PER_BYTE`]
/// times what it delivers in a round trip, [`RECEIVE_MIN`] to `most`.
pub fn need_of(rate: f64, rtt: Duration, most: u32) -> u32 {
    sized(rate, rtt, NEED_PER_BYTE, RECEIVE_MIN, most)
}

/// What a leg needs to send with (as set) of which the other box got `rate`
/// bytes a second: [`SEND_PER_BYTE`] times what it got in a round trip,
/// [`SEND_MIN`] to `most`.
pub fn send_need_of(rate: f64, rtt: Duration, most: u32) -> u32 {
    sized(rate, rtt, SEND_PER_BYTE, SEND_MIN, most)
}

/// What a leg sends with (as set) of which the other box got `rate` bytes a
/// second and that knows nothing of the buffer it has there: a quarter of
/// what that gives whatever is left by the same rate ([`always_of`]). (What
/// is on the way takes up to 4.6 times its bytes there, small segments in
/// large pieces of memory, and all of it waits in the leg's buffer where the
/// first segment is missing: a sender with half as much as its receiver had
/// 72 of 100 legs standing.)
pub fn stale_send_of(rate: f64, rtt: Duration, most: u32) -> u32 {
    (always_of(rate, rtt, u32::MAX) / 4).clamp(SEND_MIN, most.max(SEND_MIN))
}

/// The send buffer (as set) of a leg that sleeps, which began with `told`:
/// a sixteenth of that, [`SEND_MIN`] to [`WAKE_SEND`] (that already where
/// the other box has 1 GB and nothing else to carry then). A box that had
/// little left for the leg at its start has no more for it when many of them
/// wake at once.
pub fn wake_send_of(told: u32) -> u32 {
    (told / 16).clamp(SEND_MIN, WAKE_SEND)
}

/// What a leg receives with (as set) that `held` bytes of memory fill (as
/// the kernel counts) while it delivers nothing: it waits for a segment
/// that MPTCP does not take from the subflows before there is room
/// ([`super::splice`]). Twice what it holds, as the kernel doubles it;
/// `None`: it is not full.
pub fn room_for(held: u32, receive: u32, most: u32) -> Option<u32> {
    (held / 2 >= receive && receive < most).then_some(held.min(most))
}

/// Whether a way that moves `rate` bytes a second on a path of `rtt`
/// ([`light_rtt`]) needs no more than the least every split has
/// ([`RECEIVE_MIN`]): it counts nothing (all of them
/// together hold no more than what they have on the way).
pub fn light(rate: f64, rtt: Duration) -> bool {
    rate.max(0.0) * rtt.as_secs_f64() * NEED_PER_BYTE <= f64::from(RECEIVE_MIN)
}

/// What a leg that delivers `rate` bytes a second receives with whatever is
/// left of the budget: four times what the other box sends with by the same
/// rate ([`stale_send_of`]). (All of them together: four times what the box's
/// lines have on the way.)
pub fn always_of(rate: f64, rtt: Duration, most: u32) -> u32 {
    sized(rate, rtt, 2.0 * SEND_PER_BYTE, RECEIVE_MIN, most)
}

/// The part of their needs the splits get where all of them together need
/// `needs` of `budget`: all where they fit (1), else the budget's part.
pub fn part_of(needs: u64, budget: u64) -> f64 {
    if needs <= budget {
        1.0
    } else {
        #[allow(clippy::cast_precision_loss)]
        let part = budget as f64 / needs as f64;
        part
    }
}

/// `part` of `need`, from `least` to `most`.
pub fn scaled(need: u32, part: f64, least: u32, most: u32) -> u32 {
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let bytes = (f64::from(need) * part.clamp(0.0, 1.0)) as u32;
    bytes.clamp(least, most.max(least))
}

/// The receive buffer of a split's connection in the LAN whose leg sends
/// with `send` (as set): twice that, [`LAN_MIN`] to [`LAN_MAX`] (the kernel
/// lets one grow to 6 MiB by default: eight connections whose legs were
/// slower than their devices held 47 MiB on a box of 1 GB).
pub fn lan_receive(send: u32) -> u32 {
    send.saturating_mul(2).clamp(LAN_MIN, LAN_MAX)
}

/// The send buffer of a leg with a cap (as set) that lasted: the least of the
/// last [`LASTS`] to twice that. The connection in the LAN receives by it: a
/// device faster than the leg fills its buffer at once, and a full one cannot
/// shrink, so the one second in which a cap is three times what it was, to
/// see whether the line gives more, would leave the queue of that for the
/// rest of the connection. (By what the other box offers, not the cap, four
/// uploads had 26 MB waiting in the box where the legs took 6.7 MB/s.)
#[derive(Debug, Clone, Copy)]
pub struct Lasting {
    least: u32,
    since: Instant,
    before: u32,
}

impl Lasting {
    /// Nothing seen yet.
    pub fn new(now: Instant) -> Self {
        Self {
            least: u32::MAX,
            since: now,
            before: u32::MAX,
        }
    }

    /// The leg sends with `send` now: what the connection in the LAN is to
    /// receive with ([`lan_receive`]), up to [`LAN_QUICK`] by `send` itself.
    pub fn lan_receive(&mut self, send: u32, now: Instant) -> u32 {
        if now.saturating_duration_since(self.since) >= LASTS {
            (self.before, self.least, self.since) = (self.least, send, now);
        } else {
            self.least = self.least.min(send);
        }
        let lasted = lan_receive(self.least.min(self.before));
        lasted.max(lan_receive(send).min(LAN_QUICK))
    }
}

/// The least receive buffer (as set) of a leg that moves something where
/// `active` legs do and the budget is `budget`: an equal share, a quarter of
/// the budget at most, [`RECEIVE_MIN`] to `most`.
pub fn floor_of(active: u64, budget: u64, most: u32) -> u32 {
    let share = (budget / START_PART).min(budget / active.max(1));
    u32::try_from(share)
        .unwrap_or(u32::MAX)
        .clamp(RECEIVE_MIN, most.max(RECEIVE_MIN))
}

/// The bytes a connection in the LAN holds at most that its device has no
/// room for yet (`TCP_NOTSENT_LOWAT`), where the leg receives with
/// `receive`: a quarter of that, [`UNSENT_MIN`] at least. (Else the kernel
/// lets a connection that was fast hold up to 4 MiB for a device that
/// stopped, beside what the leg holds, and no budget counts it.)
pub fn lan_unsent(receive: u32) -> u32 {
    (receive / 4).max(UNSENT_MIN)
}

/// What of the budget is for the starts of new splits: three quarters. (So
/// many that begin at once and whose devices all stop hold less than the
/// second mark together, however many the budget has room for.)
fn for_starts(budget: u64) -> u64 {
    budget - budget / 4
}

/// The receive buffer a new split's leg starts with (and tells), and one
/// that slept wakes with, where `active` splits move something, `granted` is
/// given to them and the budget is `budget`: what is left below three
/// quarters of it ([`for_starts`]), shared with as many more as there are
/// and one, its share with them at most ([`floor_of`]), as a power of two,
/// [`RECEIVE_MIN`] to `most`. (Alone: 32 MiB on a box of 4 GB.)
pub fn start_of(active: u64, granted: u64, budget: u64, most: u32) -> u32 {
    let left = for_starts(budget).saturating_sub(granted) / active.saturating_add(2);
    let left = u32::try_from(left).unwrap_or(u32::MAX);
    let share = floor_of(active.saturating_add(1), budget, most);
    power_below(share.min(left)).clamp(RECEIVE_MIN.min(most), most)
}

/// A power of two at most `n` (`n` itself where it is one), what a header
/// or its OK can say of a buffer ([`Takes::receive`](wanderlan_core::relay::Takes::receive)).
pub fn power_below(n: u32) -> u32 {
    n.checked_ilog2().map_or(0, |e| 1 << e)
}

/// The budget of the splits' receive buffers (as set; none known yet: no
/// bound), how many splits there are, and of those that move something
/// ([`Share::active`]): what is given to them, what they need together, how
/// many they are.
static BUDGET: AtomicU64 = AtomicU64::new(u64::MAX);
static GRANTED: AtomicU64 = AtomicU64::new(0);
static NEEDS: AtomicU64 = AtomicU64::new(0);
static SPLITS: AtomicU64 = AtomicU64::new(0);
static ACTIVE: AtomicU64 = AtomicU64::new(0);

/// A split's part of the budget: what it costs now (its leg's receive
/// buffer and [`SEND_COST`] times its send buffer, as set), and what it
/// needs. It counts while the split moves something or holds bytes for its
/// device ([`Self::active`]), and is given back when it ends. (An idle one
/// holds nothing: a site has hundreds of them open for one that moves.)
#[derive(Debug)]
pub struct Share {
    has: u64,
    need: u64,
    /// The receive buffer of a leg that keeps its buffers (of a peer that
    /// says nothing of them).
    fixed: Option<u32>,
    active: bool,
}

impl Share {
    /// The start of a new split's leg, which receives with `receive` and
    /// sends with `send`.
    pub fn start(receive: u32, send: u32) -> Self {
        Self::new(receive, send, None)
    }

    /// A leg that keeps its buffers (a peer that says nothing of them).
    pub fn fixed(receive: u32, send: u32) -> Self {
        Self::new(receive, send, Some(receive))
    }

    /// (It is about to move something.)
    fn new(receive: u32, send: u32, fixed: Option<u32>) -> Self {
        let has = cost(receive, send);
        SPLITS.fetch_add(1, Ordering::Relaxed);
        let mut share = Self {
            has,
            need: has,
            fixed,
            active: false,
        };
        share.active(true);
        share
    }

    /// The receive buffer it keeps, where it keeps its buffers.
    pub fn kept(&self) -> Option<u32> {
        self.fixed
    }

    /// What it needs now (to receive and to send with): the part of it
    /// the budget gives ([`part_of`]; 1 for a fixed one).
    pub fn needs(&mut self, receive: u32, send: u32) -> f64 {
        if self.fixed.is_some() {
            return 1.0;
        }
        let need = cost(receive, send);
        if self.active && need != self.need {
            NEEDS.fetch_add(need, Ordering::Relaxed);
            NEEDS.fetch_sub(self.need, Ordering::Relaxed);
        }
        self.need = need;
        part_of(
            NEEDS.load(Ordering::Relaxed),
            BUDGET.load(Ordering::Relaxed),
        )
    }

    /// Whether it moved something lately ([`ACTIVE_FOR`]) or holds bytes for
    /// its device: it counts among those that share the budget
    /// ([`floor_now`]), with what it has and needs.
    pub fn active(&mut self, active: bool) {
        if active != self.active {
            self.active = active;
            if active {
                GRANTED.fetch_add(self.has, Ordering::Relaxed);
                NEEDS.fetch_add(self.need, Ordering::Relaxed);
                ACTIVE.fetch_add(1, Ordering::Relaxed);
            } else {
                GRANTED.fetch_sub(self.has, Ordering::Relaxed);
                NEEDS.fetch_sub(self.need, Ordering::Relaxed);
                ACTIVE.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }

    /// Its leg receives with `receive` now and sends with `send`.
    pub fn has_now(&mut self, receive: u32, send: u32) {
        let has = cost(receive, send);
        if self.active {
            GRANTED.fetch_add(has, Ordering::Relaxed);
            GRANTED.fetch_sub(self.has, Ordering::Relaxed);
        }
        self.has = has;
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        self.active(false);
        SPLITS.fetch_sub(1, Ordering::Relaxed);
    }
}

/// What a split whose leg receives with `receive` and sends with `send`
/// costs of the budget.
pub fn cost(receive: u32, send: u32) -> u64 {
    u64::from(receive) + SEND_COST * u64::from(send)
}

/// The receive buffer a leg starts or wakes with now ([`start_of`]).
pub fn start_now(most: u32) -> u32 {
    start_of(
        ACTIVE.load(Ordering::Relaxed),
        GRANTED.load(Ordering::Relaxed),
        BUDGET.load(Ordering::Relaxed),
        most,
    )
}

/// The receive buffer a leg that counted nothing and had `has` goes on with
/// now ([`start_now`]). Where no other moves something it keeps up to half
/// of the budget: the window it offered is that of its buffer then, and the
/// other box sends by it at once.
pub fn wake_now(has: u32, most: u32) -> u32 {
    let share = start_now(most);
    if ACTIVE.load(Ordering::Relaxed) > 0 {
        return share;
    }
    has.min(floor_of(1, BUDGET.load(Ordering::Relaxed), most))
        .max(share)
}

/// How far a receive buffer of `has` may grow toward `want` now: by what is
/// left of the budget.
pub fn grown(has: u32, want: u32) -> u32 {
    let left = BUDGET
        .load(Ordering::Relaxed)
        .saturating_sub(GRANTED.load(Ordering::Relaxed));
    want.min(has.saturating_add(u32::try_from(left).unwrap_or(u32::MAX)))
}

/// Whether little of the budget is left (what is given out is more than
/// the part for new splits, [`for_starts`]): a leg whose device is slower
/// than the path gives up what it does not need then, else it keeps it
/// ([`super::splice`]).
pub fn tight() -> bool {
    GRANTED.load(Ordering::Relaxed) > for_starts(BUDGET.load(Ordering::Relaxed))
}

/// The least receive buffer of a leg that moves something now
/// ([`floor_of`]; this one counted among them already).
pub fn floor_now(most: u32) -> u32 {
    floor_of(
        ACTIVE.load(Ordering::Relaxed),
        BUDGET.load(Ordering::Relaxed),
        most,
    )
}

/// Whether one more split finds what it costs at least ([`COST_MIN`]) in
/// the budget, as every split that moves something. (Not the idle ones: up
/// to 1.4.0 only the file descriptors bounded how many there are.)
pub fn room() -> bool {
    fits(
        ACTIVE.load(Ordering::Relaxed),
        BUDGET.load(Ordering::Relaxed),
    )
}

/// Whether `splits` and one more fit in `budget` with [`COST_MIN`] each.
pub fn fits(splits: u64, budget: u64) -> bool {
    splits.saturating_add(1).saturating_mul(COST_MIN) <= budget
}

/// The TCP memory of the box (bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpMemory {
    /// What its sockets hold now.
    pub used: u64,
    /// The first mark of `tcp_mem`: the kernel limits none of them below.
    pub low: u64,
    /// The second: it clamps all of them beyond, until below the first.
    pub pressure: u64,
}

impl TcpMemory {
    /// As it is now; none where the kernel does not say.
    pub fn now() -> Option<Self> {
        let read = |path| std::fs::read_to_string(path).ok();
        // (The marks are the box's: a network namespace of its own, as
        // that of a container, does not show them.)
        let marks = read("/proc/sys/net/ipv4/tcp_mem")
            .as_deref()
            .and_then(marks)
            .or_else(|| default_marks(&read("/proc/meminfo")?, page_size()))?;
        let used = used(&read("/proc/net/sockstat")?)?;
        Some(Self::of(used, marks, page_size()))
    }

    /// From pages.
    fn of(used: u64, (low, pressure): (u64, u64), page: u64) -> Self {
        Self {
            used: used.saturating_mul(page),
            low: low.saturating_mul(page),
            pressure: pressure.saturating_mul(page),
        }
    }

    /// The receive buffer of a leg that waits for its device now
    /// (`SO_RCVBUF` as set, which the kernel doubles), `most` where there is
    /// room for it: what is left below half of the first mark, in powers of
    /// two (so that it changes seldom), [`WAITING_MIN`] at least.
    pub fn waiting_leg(&self, most: u32) -> u32 {
        let share = (self.low / 2).saturating_sub(self.used) / 2;
        if share >= u64::from(most) {
            return most;
        }
        let share = u32::try_from(share).unwrap_or(u32::MAX);
        share
            .checked_ilog2()
            .map_or(0, |n| 1 << n)
            .max(WAITING_MIN)
            .min(most)
    }

    /// Whether it is short, as the kernel has it: from the second mark on
    /// until below the first again (`was`: it was short before).
    pub fn short(&self, was: bool) -> bool {
        self.used > if was { self.low } else { self.pressure }
    }

    /// Whether new connections go the plain way for it: where it is short
    /// ([`Self::short`]), and from the first mark on where the budget is
    /// `spent` (one more split only adds to it); until an eighth below the
    /// first (`was`: they went so before).
    pub fn closes(&self, was: bool, spent: bool) -> bool {
        let from = if was {
            self.low - self.low / 8
        } else if spent {
            self.low
        } else {
            self.pressure
        };
        self.used > from
    }
}

/// The gate of new connections by the box's TCP memory
/// ([`TcpMemory::closes`]), as the last look found it;
/// whether the gate was closed at the last look (by it or by the budget);
/// how often it closed since the start.
static PRESSED: AtomicBool = AtomicBool::new(false);
static CLOSED_NOW: AtomicBool = AtomicBool::new(false);
static CLOSED: AtomicU64 = AtomicU64::new(0);
/// The last look: the box's TCP memory.
static LAST: Mutex<Option<TcpMemory>> = Mutex::new(None);
/// When a closing was said last, and how many came since.
static TOLD: Mutex<(Option<Instant>, u64)> = Mutex::new((None, 0));

/// The box's TCP memory as the relay's tick found it (`None`: the kernel
/// does not say): the budget and the gate of new connections follow it,
/// and the log says when the gate closes (once a minute at most, with how
/// often it closed since) and opens. Whether new connections go the plain
/// way now ([`plain_now`]).
pub fn observe(memory: Option<TcpMemory>) -> bool {
    if let Some(m) = memory {
        BUDGET.store(budget_of(m.low), Ordering::Relaxed);
        *LAST
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(m);
        let was = PRESSED.load(Ordering::Relaxed);
        let spent = GRANTED.load(Ordering::Relaxed) >= BUDGET.load(Ordering::Relaxed);
        PRESSED.store(m.closes(was, spent), Ordering::Relaxed);
    }
    let now = plain_now();
    if CLOSED_NOW.swap(now, Ordering::Relaxed) == now {
        return now;
    }
    if !now {
        info!("Lane relay: new connections ride the relay again (the box's TCP memory has room)");
        return now;
    }
    CLOSED.fetch_add(1, Ordering::Relaxed);
    let mut told = TOLD
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if told.0.is_some_and(|at| at.elapsed() < TELL_EVERY) {
        told.1 += 1;
        return now;
    }
    let since = std::mem::take(&mut told.1);
    told.0 = Some(Instant::now());
    drop(told);
    let last = *LAST
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let why = match last {
        Some(m) if PRESSED.load(Ordering::Relaxed) => format!(
            "its TCP holds {} MiB, and the marks of net.ipv4.tcp_mem are {} and {} MiB: until it holds less than the first again",
            m.used >> 20,
            m.low >> 20,
            m.pressure >> 20
        ),
        _ => format!(
            "{} splits move something, and with {} KiB each one more would not fit in the {} MiB of their budget: until fewer do",
            ACTIVE.load(Ordering::Relaxed),
            COST_MIN >> 10,
            BUDGET.load(Ordering::Relaxed) >> 20
        ),
    };
    warn!(
        "Lane relay: the TCP memory of this box is short for more splits ({why}): new connections go the plain way, through the tunnel as without the relay; those it carries go on{}",
        if since > 0 {
            format!(" ({since} more times since the last such line)")
        } else {
            String::new()
        }
    );
    now
}

/// Whether new connections go the plain way now: the kernel is under
/// pressure, or the budget has no room for another split ([`room`]).
pub fn plain_now() -> bool {
    PRESSED.load(Ordering::Relaxed) || !room()
}

/// What is given out of the budget, the budget (bytes as set; `u64::MAX`:
/// none known yet), and the splits that share it.
pub fn shared() -> (u64, u64, u64) {
    (
        GRANTED.load(Ordering::Relaxed),
        BUDGET.load(Ordering::Relaxed),
        SPLITS.load(Ordering::Relaxed),
    )
}

/// The last look at the box's TCP memory ([`observe`]), whether new
/// connections go the plain way, and how often that began since the
/// start.
pub fn state() -> Option<(TcpMemory, bool, u64)> {
    let last = *LAST
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    last.map(|m| (m, plain_now(), CLOSED.load(Ordering::Relaxed)))
}

/// The pages TCP holds, from `/proc/net/sockstat` (`TCP: inuse 5 orphan 0
/// tw 0 alloc 9 mem 3`).
fn used(sockstat: &str) -> Option<u64> {
    let tcp = sockstat.lines().find_map(|l| l.strip_prefix("TCP: "))?;
    let mut words = tcp.split_whitespace();
    words.find(|w| *w == "mem")?;
    words.next()?.parse().ok()
}

/// The first two marks of `tcp_mem` (pages).
fn marks(tcp_mem: &str) -> Option<(u64, u64)> {
    let mut n = tcp_mem.split_whitespace().map(str::parse);
    Some((n.next()?.ok()?, n.next()?.ok()?))
}

/// The marks the kernel sets itself (`tcp_init_mem`: 3/64 and 1/16 of the
/// memory), from `/proc/meminfo`.
fn default_marks(meminfo: &str, page: u64) -> Option<(u64, u64)> {
    let total = meminfo.lines().find_map(|l| l.strip_prefix("MemTotal:"))?;
    let kib: u64 = total.split_whitespace().next()?.parse().ok()?;
    let pages = kib.saturating_mul(1024) / page.max(1);
    Some((pages * 3 / 64, pages / 16))
}

/// The bytes of a page (4096; 16384 on a Raspberry Pi 5).
#[allow(unsafe_code)]
fn page_size() -> u64 {
    // SAFETY: a plain argument.
    u64::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap_or(4096)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1 << 20;
    const MOST: u32 = wanderlan_core::relay::LEG_RCVBUF;

    /// A box with `gib` of RAM whose TCP holds `used` MiB.
    fn of_ram(gib: u64, used: u64) -> TcpMemory {
        let mut m = of_ram_mib(gib << 10);
        m.used = used * MIB;
        m
    }

    /// A box with `mib` of RAM whose TCP holds nothing.
    fn of_ram_mib(mib: u64) -> TcpMemory {
        let meminfo = format!("MemTotal:       {} kB\nMemFree: 1 kB\n", mib << 10);
        let marks = default_marks(&meminfo, 4096).unwrap();
        TcpMemory::of(0, marks, 4096)
    }

    #[test]
    fn what_the_kernel_says_is_read() {
        let sockstat =
            "sockets: used 9\nTCP: inuse 5 orphan 0 tw 1 alloc 7 mem 10000\nUDP: inuse 2 mem 4\n";
        assert_eq!(used(sockstat), Some(10000));
        assert_eq!(used("UDP: inuse 2 mem 4\n"), None);
        assert_eq!(marks("6000\t8000\t12000\n"), Some((6000, 8000)));
        assert_eq!(marks("6000\n"), None);
        // (Pages of 16 KiB, as a Raspberry Pi 5 has.)
        let m = TcpMemory::of(10000, (6000, 8000), 16384);
        assert_eq!((m.used, m.low), (163_840_000, 98_304_000));
        // (About what that box has, from its RAM.)
        let m = of_ram(2, 0);
        assert_eq!((m.low / MIB, m.pressure / MIB), (96, 128));
        // (This box, whatever it has.)
        let here = TcpMemory::now().unwrap();
        assert!(here.low > 0 && here.low < here.pressure, "{here:?}");
    }

    #[test]
    fn a_waiting_leg_keeps_its_full_buffer_where_there_is_room() {
        for used in [0, 100] {
            assert_eq!(of_ram(8, used).waiting_leg(MOST), MOST);
        }
        assert_eq!(of_ram(64, 1000).waiting_leg(MOST), MOST);
        // (One set smaller stays so.)
        assert_eq!(of_ram(8, 500).waiting_leg(64 << 10), 64 << 10);
    }

    #[test]
    fn the_share_of_a_waiting_leg_falls_with_what_is_used() {
        assert_eq!(
            [0, 15, 17, 30, 33, 40, 48, 500].map(|used| of_ram(2, used).waiting_leg(MOST) >> 10),
            [16384, 16384, 8192, 8192, 4096, 4096, 128, 128]
        );
    }

    #[test]
    fn a_leg_needs_eight_times_what_it_delivers_in_a_round_trip() {
        let ms = Duration::from_millis;
        let near = |n: u32, to: u32| n.abs_diff(to) <= 1;
        assert_eq!(need_of(1e6, ms(250), MOST), 2_000_000);
        assert_eq!(send_need_of(1e6, ms(250), MOST), 500_000);
        // (The round trip without load: twice the floor and 2 ms; none
        // known: 20 ms.)
        assert_eq!(
            need_rtt(Some(Duration::from_micros(300)), None),
            Duration::from_micros(2600)
        );
        assert_eq!(need_rtt(Some(ms(30)), None), ms(62));
        assert_eq!(need_rtt(None, None), ms(20));
        // One connection at 2.5 Gbit/s on a path of 0.3 ms; one at
        // 100 Mbit/s on a line of 30 ms.
        let vm = need_rtt(Some(Duration::from_micros(300)), None);
        assert!(near(need_of(312.5e6, vm, MOST), 6_500_000));
        assert!(near(send_need_of(312.5e6, vm, MOST), 1_625_000));
        assert!(near(
            need_of(12.5e6, need_rtt(Some(ms(30)), None), MOST),
            6_200_000
        ));
        // (Nothing yet: the least; more than the legs' own: that.)
        assert_eq!(need_of(0.0, ms(40), MOST), RECEIVE_MIN);
        assert_eq!(need_of(-1.0, ms(40), MOST), RECEIVE_MIN);
        assert_eq!(send_need_of(0.0, ms(40), MOST), SEND_MIN);
        assert_eq!(need_of(1e9, ms(1000), MOST), MOST);
        assert_eq!(need_of(1e9, ms(1000), 1 << 20), 1 << 20);
        // What it gets whatever is left: half of that, four times what the
        // other box sends with by the same rate.
        assert!(near(always_of(312.5e6, vm, MOST), 3_250_000));
        assert_eq!(always_of(0.0, vm, MOST), RECEIVE_MIN);
        for (rate, rtt) in [(0.0, vm), (5e6, vm), (312.5e6, vm), (3e6, ms(202))] {
            let send = stale_send_of(rate, rtt, MOST);
            assert!(send >= SEND_MIN && 4 * send <= always_of(rate, rtt, u32::MAX));
        }
        assert_eq!(stale_send_of(1e9, ms(1000), 8 << 20), 8 << 20);
        // One that needs no more than the least counts nothing: 25 Mbit/s
        // in a LAN, 1 Mbit/s on a line of 30 ms, none that stands still.
        let line = light_rtt(Some(ms(30)), need_rtt(Some(ms(30)), None));
        assert!(light(3.0e6, vm) && !light(3.3e6, vm));
        assert!(light(130e3, line) && !light(134e3, line));
        assert!(light(0.0, line) && light(-1.0, line));
        // The connection in the LAN: twice the leg's send buffer.
        assert_eq!(lan_receive(1 << 20), 2 << 20);
        assert_eq!(lan_receive(SEND_MIN), LAN_MIN);
        assert_eq!(lan_receive(32 << 20), LAN_MAX);
    }

    #[test]
    fn the_round_trip_of_a_need_follows_the_load() {
        let ms = Duration::from_millis;
        let floor = Some(ms(33));
        // Twice the mean and 2 ms, never less than by the floor, three
        // times that at most.
        assert_eq!(need_rtt(floor, Some(ms(33))), ms(68));
        assert_eq!(need_rtt(floor, Some(ms(20))), ms(68));
        assert_eq!(need_rtt(floor, Some(ms(60))), ms(122));
        assert_eq!(need_rtt(floor, Some(ms(110))), ms(204));
        assert_eq!(need_rtt(floor, Some(ms(5000))), ms(204));
        assert_eq!(need_rtt(None, Some(ms(5))), ms(20));
        assert_eq!(need_rtt(None, Some(ms(900))), ms(60));
        // A way counts by half of it: beside a load of 110 ms from 80 KB/s
        // on, not from 40.
        let line = light_rtt(floor, need_rtt(floor, Some(ms(110))));
        assert_eq!(line, ms(102));
        assert_eq!(light_rtt(floor, need_rtt(floor, Some(ms(60)))), ms(68));
        assert!(light(78e3, line) && !light(82e3, line));
    }

    /// Four legs that know nothing of the other box's buffers share a line
    /// whose round trip is far beyond the floor under load: each sends with
    /// what the rule gives it by its own rate, and gets by that what it
    /// gets. All keep their share of the line, and one that begins small
    /// comes up to the others. (By the floor alone each fell to a few
    /// Mbit/s, until 30 MB had gone by.)
    #[test]
    fn a_leg_that_sends_by_its_own_rate_keeps_it_on_a_line_under_load() {
        /// What the line carries (bytes a second), and what a buffer as set
        /// has on the way of it (the kernel doubles it, and counts more than
        /// the data).
        const LINE: f64 = 12.0e6;
        const CARRIED: f64 = 1.5;
        let ms = Duration::from_millis;
        let floor = Some(ms(33));
        let run = |loaded: Duration, mean: Option<Duration>, start: [f64; 4]| {
            let need = need_rtt(floor, mean);
            let mut rates = start;
            // (A look every 100 ms; a rate goes down by a quarter of the
            // way.)
            for _ in 0..80 {
                let could = rates.map(|r| {
                    f64::from(stale_send_of(r, need, MOST)) * CARRIED / loaded.as_secs_f64()
                });
                let all: f64 = could.iter().sum();
                for (rate, could) in rates.iter_mut().zip(could) {
                    let now = could * (LINE / all).min(1.0);
                    *rate = now.max(*rate * 0.75 + now * 0.25);
                }
            }
            rates
        };
        for loaded in [80, 110, 150, 170].map(ms) {
            for start in [[LINE / 4.0; 4], [2e6, 2e6, 2e6, 0.4e6]] {
                let rates = run(loaded, Some(loaded), start);
                let all: f64 = rates.iter().sum();
                assert!(all > 0.95 * LINE, "{loaded:?}: {rates:?}");
            }
        }
        // By the floor alone (what 1.5.0~n2 did) they fell.
        let rates = run(ms(150), None, [LINE / 4.0; 4]);
        assert!(rates.iter().all(|r| *r < LINE / 40.0), "{rates:?}");
        // More than the kernel has on the way is no reason to grow: the
        // buffer of a leg that gets its share stays within three times it.
        let need = need_rtt(floor, Some(ms(110)));
        let send = f64::from(stale_send_of(LINE / 4.0, need, MOST));
        let way = LINE / 4.0 * 0.110;
        assert!(send > way && send * CARRIED < 3.0 * way, "{send} {way}");
    }

    #[test]
    fn the_splits_share_the_budget_by_their_needs() {
        // Where they fit: all of it; else the budget's part, the least at
        // least.
        assert_eq!(part_of(8 << 20, 10 << 20), 1.0);
        assert_eq!(part_of(20 << 20, 10 << 20), 0.5);
        assert_eq!(part_of(1 << 40, u64::MAX), 1.0);
        assert_eq!(scaled(4 << 20, 0.5, RECEIVE_MIN, MOST), 2 << 20);
        assert_eq!(scaled(64 << 10, 0.01, RECEIVE_MIN, MOST), RECEIVE_MIN);
        assert_eq!(scaled(MOST, 2.0, RECEIVE_MIN, MOST), MOST);
        assert_eq!(cost(RECEIVE_MIN, SEND_MIN), COST_MIN);
        assert_eq!(COST_MIN, 128 << 10);
        // A leg that moves something gets an equal share at least, half of
        // the budget at most: the marks of a VM of 1 GiB as its
        // kernel set them (40 MiB), and of a Raspberry Pi 5 of 1 GiB with
        // pages of 16 KiB (46 MiB); boxes by their RAM.
        let vm = budget_of(TcpMemory::of(0, (10323, 13766), 4096).low);
        assert_eq!(u64::from(floor_of(1, vm, MOST)), vm / 2);
        assert_eq!(u64::from(floor_of(4, vm, MOST)), vm / 4);
        assert_eq!(u64::from(floor_of(8, vm, MOST)), vm / 8);
        assert_eq!(u64::from(floor_of(60, vm, MOST)), vm / 60);
        assert_eq!(floor_of(10_000, vm, MOST), RECEIVE_MIN);
        assert_eq!(floor_of(0, u64::MAX, MOST), MOST);
        // A new split starts with its share of what is left below three
        // quarters of the budget, as many more counted as there are.
        assert_eq!(start_of(0, 0, vm, MOST), 4 << 20);
        assert_eq!(start_of(1, 4 << 20, vm, MOST), 2 << 20);
        assert_eq!(start_of(7, 0, vm, MOST), 1 << 20);
        assert_eq!(start_of(1, 2 * vm, vm, MOST), RECEIVE_MIN);
        assert_eq!(start_of(200, 0, vm, MOST), RECEIVE_MIN);
        assert_eq!(start_of(59, 0, vm, 32 << 10), 32 << 10);
        let pi5 = budget_of(TcpMemory::of(0, (2952, 3936), 16384).low);
        assert_eq!(start_of(0, 0, pi5, MOST), 8 << 20);
        let start = |mib: u64| start_of(0, 0, budget_of(of_ram_mib(mib).low), MOST) >> 10;
        assert_eq!(
            [512, 1024, 2048, 4096, 8192, 65536].map(start),
            [4096, 8192, 16384, 32768, 32768, 32768]
        );
        assert_eq!(start_of(0, 0, u64::MAX, MOST), MOST);
        // How many splits fit with the least each: 161 at 1 GiB.
        assert!(fits(160, vm) && !fits(161, vm));
        assert!(fits(0, COST_MIN) && !fits(0, COST_MIN - 1));
        // 60 connections on a line of 80 Mbit/s with 30 ms: each needs
        // about 80 KB to receive and 20 to send, all fit in half the budget
        // of 1 GiB.
        let rtt = need_rtt(Some(Duration::from_millis(30)), None);
        let rate = 80e6 / 8.0 / 60.0;
        let (receive, send) = (need_of(rate, rtt, MOST), send_need_of(rate, rtt, MOST));
        assert!(receive.abs_diff(82_666) <= 1, "{receive}");
        assert!(send.abs_diff(20_666) <= 1, "{send}");
        assert!(60 * cost(receive, send) < vm / 2 && fits(60, vm));
    }

    #[test]
    fn a_share_is_given_back() {
        // (Only what this test adds: others may run beside it.)
        let mut fixed = Share::fixed(3 << 20, 1 << 20);
        assert_eq!(fixed.kept(), Some(3 << 20));
        assert_eq!(fixed.needs(RECEIVE_MIN, SEND_MIN), 1.0);
        let mut share = Share::start(RECEIVE_MIN, SEND_MIN);
        assert_eq!(share.kept(), None);
        share.has_now(1 << 20, SEND_MIN);
        let part = share.needs(1 << 20, SEND_MIN);
        assert!(part > 0.0 && part <= 1.0);
        assert!((RECEIVE_MIN..=MOST).contains(&start_now(MOST)));
        assert!((RECEIVE_MIN..=MOST).contains(&wake_now(RECEIVE_MIN, MOST)));
        // (What it needs by its rate comes whatever is left.)
        assert!(grown(1 << 20, 1 << 20) == 1 << 20);
        assert!(floor_now(MOST) >= RECEIVE_MIN);
        drop(share);
        drop(fixed);
    }

    /// A leg wakes with what the box at the other end had for it, and one
    /// that is full and delivers nothing gets room for as much again.
    #[test]
    fn the_buffer_in_the_lan_follows_a_send_buffer_that_lasts() {
        let begin = Instant::now();
        let at = |ms: u64| begin + Duration::from_millis(ms);
        let mut lasting = Lasting::new(begin);
        // A cap of 600 KiB, looked at each second: by it from the first look
        // on, whatever a push of a second (three times that) is meanwhile.
        const CAP: u32 = 600 << 10;
        for second in 0..60 {
            let push = second % 7 == 6;
            let send = if push { 3 * CAP } else { CAP };
            let lan = lasting.lan_receive(send, at(1000 * second));
            assert_eq!(lan, 2 * CAP, "second {second}");
        }
        // A window that stays larger: within 4 s.
        let first = (0..10).find(|s| lasting.lan_receive(3 * CAP, at(60_000 + 1000 * s)) > 2 * CAP);
        assert!(first.is_some_and(|s| (2..=4).contains(&s)), "{first:?}");
        // A small one that grows has its first part at once (a leg that
        // slept, a start).
        let mut lasting = Lasting::new(begin);
        assert_eq!(lasting.lan_receive(SEND_MIN, at(0)), LAN_MIN);
        assert_eq!(lasting.lan_receive(CAP, at(100)), LAN_QUICK);
    }

    #[test]
    fn a_leg_wakes_by_what_was_told_and_a_full_one_gets_room() {
        // (Told: a quarter of 32 MiB, 4 MiB and 1 MiB, and the least.)
        assert_eq!(
            [8 << 20, 1 << 20, 256 << 10, SEND_MIN].map(wake_send_of),
            [WAKE_SEND, WAKE_SEND, SEND_MIN, SEND_MIN]
        );
        // The least a leg receives with, as the kernel has it: 128 KiB.
        let room = |held_kib: u32| room_for(held_kib << 10, RECEIVE_MIN, MOST);
        assert_eq!(room(127), None);
        assert_eq!(room(128), Some(128 << 10));
        assert_eq!(room(249), Some(249 << 10));
        // (The legs' own at most, and no more where it has that.)
        assert_eq!(room_for(200 << 20, 1 << 20, MOST), Some(MOST));
        assert_eq!(room_for(200 << 20, MOST, MOST), None);
    }

    /// An idle split counts nothing, however many there are, and counts
    /// again when it moves something. (What the statics hold is of all
    /// tests: a budget no other test comes near.)
    #[test]
    fn idle_splits_count_nothing() {
        const EACH: u32 = 1 << 30;
        let near = |granted: u64, splits: u64| granted / u64::from(EACH) == splits;
        let mut idle: Vec<Share> = (0..1000).map(|_| Share::start(EACH, 0)).collect();
        assert!(near(shared().0, 1000), "{}", shared().0);
        assert!(ACTIVE.load(Ordering::Relaxed) >= 1000);
        for s in &mut idle {
            s.active(false);
            s.active(false);
            // (What it has and needs may change meanwhile.)
            s.has_now(EACH, 0);
            let _ = s.needs(EACH, 0);
        }
        assert!(near(shared().0, 0), "{}", shared().0);
        assert!(ACTIVE.load(Ordering::Relaxed) < 500);
        idle[0].active(true);
        assert!(near(shared().0, 1), "{}", shared().0);
        drop(idle);
        assert!(near(shared().0, 0), "{}", shared().0);
    }

    #[test]
    fn it_is_short_from_the_second_mark_until_below_the_first() {
        let short = |used, was| of_ram(2, used).short(was);
        assert!(!short(127, false) && short(129, false));
        assert!(short(127, true) && short(97, true) && !short(95, true));
        // (New connections: also from the first on where all of the budget
        // is given out, and until an eighth below it.)
        let closes = |used, was, spent| of_ram(2, used).closes(was, spent);
        assert!(!closes(127, false, false) && closes(129, false, false));
        assert!(!closes(95, false, true) && closes(97, false, true));
        assert!(closes(85, true, false) && !closes(83, true, true));
    }

    /// As many splits as the budget has room for begin at once and none of
    /// their devices takes anything: what they hold (the kernel's twice of
    /// each buffer, and what the connections in the LAN hold beside it)
    /// stays below the second mark, from which on the kernel refuses all.
    #[test]
    fn a_burst_of_splits_whose_devices_stop_stays_below_the_second_mark() {
        let boxes = [
            // (Of 512 MiB, 1 and 4 GiB, as their kernels set them; a
            // Raspberry Pi 5 of 2 and of 1 GiB with pages of 16 KiB.)
            ((5031, 6709), 4096),
            ((10323, 13766), 4096),
            ((45384, 60515), 4096),
            ((5994, 7993), 16384),
            ((2952, 3936), 16384),
        ];
        for (marks, page) in boxes {
            let m = TcpMemory::of(0, marks, page);
            let budget = budget_of(m.low);
            let (mut granted, mut held, mut splits) = (0, 0, 0);
            while fits(splits, budget) {
                let receive = start_of(splits, granted, budget, MOST);
                granted += cost(receive, SEND_MIN);
                held += 2 * u64::from(receive) + u64::from(lan_unsent(receive));
                splits += 1;
            }
            assert!(splits >= 70 && held < m.pressure, "{splits}: {held} {m:?}");
        }
    }

    /// Legs that fill their buffers (each up to twice what is set, the
    /// kernel's doubling, and as much once more in the queues of its four
    /// subflows) leave memory for the others.
    #[test]
    fn legs_that_fill_leave_memory_for_the_others() {
        for (gib, legs) in [(1, 8u64), (2, 4), (2, 16), (4, 32), (16, 64)] {
            let mut held = vec![0u64; usize::try_from(legs).unwrap()];
            let now = |held: &[u64]| of_ram(gib, held.iter().sum::<u64>() / 1024);
            loop {
                let share = 2 * u64::from(now(&held).waiting_leg(MOST)) / 1024;
                // Each takes 64 KiB more where its buffer has room.
                let mut grew = false;
                for h in held.iter_mut().filter(|h| **h + 64 <= share) {
                    *h += 64;
                    grew = true;
                }
                if !grew {
                    break;
                }
            }
            let least = 2 * u64::from(WAITING_MIN) / 1024;
            let all: Vec<u64> = held.iter().map(|h| h + 4 * least).collect();
            let m = now(&all);
            assert!(m.used < m.low, "{legs} legs on {gib} GiB: {m:?}");
        }
    }
}
