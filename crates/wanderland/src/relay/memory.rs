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
//! not by fixed numbers. (Before 1.4.1 a leg received with 32 MiB, 64 in
//! the kernel: more than the first mark of a box of 1 GB, 40 MiB; one
//! connection at 3 Gbit/s whose splice lagged took 45 MiB within a
//! second, the connections in the LAN of eight that were slower than
//! their devices 47, and the leg that was cut to 128 KiB for it under 33
//! MiB in order stood for seconds.)
//!
//! - **A leg receives with what it needs** ([`need_of`]): [`NEED_PER_BYTE`]
//!   times what it delivered in a round trip lately ([`need_rtt`]: twice
//!   the floor of its lanes and [`RTT_ALLOWANCE`]; until one is known
//!   [`RTT_DEFAULT`]), as its worker measures it every 100 ms, and at least
//!   with an equal share of the budget among the legs that move something
//!   ([`floor_now`]: a quarter of the budget at most). The other box has a
//!   quarter of that window on the way at most (see below), so where the
//!   path or the cap is the limit the window is several times what that has
//!   on the way. It sends with what it needs where the budget is short
//!   ([`send_need_of`]), else as before, and the connection in the LAN
//!   receives with twice that ([`lan_receive`]).
//! - **A leg that moves nothing keeps its buffer** (nothing for
//!   [`ACTIVE_FOR`]): it holds nothing, and counts only its least cost. Up to
//!   Linux 6.18 a window grown larger than the buffer when the kernel last
//!   measured the segments (the first data, and after a run of small ones)
//!   never comes, so an idle one that was cut would be slow for good once
//!   it is busy again. For the same reason a leg keeps its full buffer until
//!   its first data came, and only then takes the size it told.
//! - **The splits share a budget** ([`Share`]): half of the first mark, as
//!   set (the kernel doubles it: all buffers full hold the mark, below
//!   which the kernel limits none). A split costs its leg's receive buffer
//!   and [`SEND_COST`] times its send buffer ([`cost`]). Where the needs of
//!   all of them are more, each gets that part of its need, [`COST_MIN`] at
//!   least ([`part_of`]). A new split starts with an equal share among
//!   those that move something ([`start_of`]: a quarter of the budget at
//!   most, [`START_MIN`] at least, the legs' own buffer at most,
//!   [`LEG_RCVBUF`](wanderlan_core::relay::LEG_RCVBUF) or what the environment sets), its worker sizes
//!   it by its need from then on, and the others give up what they hold beyond
//!   their part: a buffer grows at once, and shrinks by half at most a
//!   [`HELD`], and only while it holds less than a quarter of itself (what
//!   the other box may still have on the way then fits: nothing is
//!   dropped). A peer of 1.4.0 or older says nothing and sends with its own
//!   buffer: there the leg keeps its buffers, and its share counts them.
//! - **The other box sends with a quarter of the window it is offered**:
//!   the split's header or its OK tells what the leg receives with at the
//!   start ([`send_buffer_to`](wanderlan_core::relay::send_buffer_to)), then the window its subflows see
//!   (the largest of the last half second to second,
//!   [`super::sock::peer_window`]) bounds the send buffer, and the cap where
//!   it is less. (Up to 7.4 MPTCP may send past the window its peer
//!   announced, see [`LEG_SNDBUF`](wanderlan_core::relay::LEG_SNDBUF).)
//! - **New connections go the plain way** ([`plain_now`]) only where one
//!   more split would not find [`COST_MIN`] in the budget beside the
//!   others ([`room`]: about 80 splits at once on a box of 512 MB, 160 at
//!   1 GB, 360 at 2 GB, 730 at 4 GB), or the kernel is under pressure
//!   already (the box's TCP holds more than the second mark, until less
//!   than the first: [`TcpMemory::short`]): the interception lets them pass
//!   (where the budget ran out at once, else at its next tick), and the
//!   tunnel carries them as any other traffic. Those the relay carries go
//!   on. The status and the log say so ([`observe`], [`state`]).
//! - **A leg is cut down only where its device takes nothing**: the
//!   connection in the LAN took nothing for [`HELD`] while the leg had bytes
//!   for it. Then it gets at most what is left below half of the first mark
//!   ([`TcpMemory::waiting_leg`]), at once, but never less than it holds.
//!   A leg that moves keeps its buffer, also where its splice is slower
//!   than the path. MPTCP takes nothing from its subflows while it holds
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
/// The round trip of a leg's need: twice the floor of its lanes and this;
/// [`RTT_DEFAULT`] where no floor is known yet. (MPTCP takes a quarter of
/// the window it is offered at most, see [`super::splice`]: so the window
/// grows where it is the limit while the round trip under load is less
/// than about three times this.)
pub const RTT_ALLOWANCE: Duration = Duration::from_millis(2);
pub const RTT_DEFAULT: Duration = Duration::from_millis(20);
/// The receive buffer of a split's connection in the LAN, at least and at
/// most (as set; twice the leg's send buffer between).
pub const LAN_MIN: u32 = 128 << 10;
pub const LAN_MAX: u32 = 4 << 20;
/// A leg that moves something gets this part of the budget at most as its
/// least ([`floor_now`]), and a new split starts with the same share, with
/// [`START_MIN`] at least.
const START_PART: u64 = 4;
pub const START_MIN: u32 = 256 << 10;
/// A leg counts as moving something for this long after its last byte
/// ([`Share::active`]).
pub const ACTIVE_FOR: Duration = Duration::from_secs(5);
/// How often a closing of the gate is said at most ([`observe`]).
const TELL_EVERY: Duration = Duration::from_secs(60);

/// The budget of the splits' buffers (as set) where the first mark is
/// `low`: half of it (the kernel doubles them: all of them full hold the
/// mark, below which it limits none).
pub fn budget_of(low: u64) -> u64 {
    low / 2
}

/// The round trip of what a leg needs on a path whose lanes have the
/// floor `floor` (none known: [`RTT_DEFAULT`]).
pub fn need_rtt(floor: Option<Duration>) -> Duration {
    floor.map_or(RTT_DEFAULT, |f| 2 * f + RTT_ALLOWANCE)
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

/// What a leg needs to send with (as set) that took `rate` bytes a second
/// from the LAN: [`SEND_PER_BYTE`] times what it takes in a round trip,
/// [`SEND_MIN`] to `most`.
pub fn send_need_of(rate: f64, rtt: Duration, most: u32) -> u32 {
    sized(rate, rtt, SEND_PER_BYTE, SEND_MIN, most)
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

/// The least receive buffer (as set) of a leg that moves something where
/// `active` legs do and the budget is `budget`: an equal share, a quarter of
/// the budget at most, [`RECEIVE_MIN`] to `most`.
pub fn floor_of(active: u64, budget: u64, most: u32) -> u32 {
    let share = (budget / START_PART).min(budget / active.max(1));
    u32::try_from(share)
        .unwrap_or(u32::MAX)
        .clamp(RECEIVE_MIN, most.max(RECEIVE_MIN))
}

/// The receive buffer a new split's leg starts with (and tells) where
/// `active` legs move something and the budget is `budget`: its share with
/// them ([`floor_of`]), as a power of two, [`START_MIN`] to `most`.
pub fn start_of(active: u64, budget: u64, most: u32) -> u32 {
    let least = START_MIN.min(most);
    power_below(floor_of(active.saturating_add(1), budget, most)).clamp(least, most.max(least))
}

/// A power of two at most `n` (`n` itself where it is one), what a header
/// or its OK can say of a buffer ([`Takes::receive`](wanderlan_core::relay::Takes::receive)).
pub fn power_below(n: u32) -> u32 {
    n.checked_ilog2().map_or(0, |e| 1 << e)
}

/// The budget of the splits' receive buffers (as set; none known yet: no
/// bound), what is given out of it, what the splits need together, how
/// many there are, and how many of them move something
/// ([`Share::active`]).
static BUDGET: AtomicU64 = AtomicU64::new(u64::MAX);
static GRANTED: AtomicU64 = AtomicU64::new(0);
static NEEDS: AtomicU64 = AtomicU64::new(0);
static SPLITS: AtomicU64 = AtomicU64::new(0);
static ACTIVE: AtomicU64 = AtomicU64::new(0);

/// A split's part of the budget: what it costs now (its leg's receive
/// buffer and [`SEND_COST`] times its send buffer, as set), and what it
/// needs; given back when it ends.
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

    fn new(receive: u32, send: u32, fixed: Option<u32>) -> Self {
        let has = cost(receive, send);
        GRANTED.fetch_add(has, Ordering::Relaxed);
        NEEDS.fetch_add(has, Ordering::Relaxed);
        SPLITS.fetch_add(1, Ordering::Relaxed);
        Self {
            has,
            need: has,
            fixed,
            active: false,
        }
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
        if need != self.need {
            NEEDS.fetch_add(need, Ordering::Relaxed);
            NEEDS.fetch_sub(self.need, Ordering::Relaxed);
            self.need = need;
        }
        part_of(
            NEEDS.load(Ordering::Relaxed),
            BUDGET.load(Ordering::Relaxed),
        )
    }

    /// Whether its leg moved something lately ([`ACTIVE_FOR`]): it counts
    /// among those that share the budget ([`floor_now`]).
    pub fn active(&mut self, active: bool) {
        if active != self.active {
            self.active = active;
            if active {
                ACTIVE.fetch_add(1, Ordering::Relaxed);
            } else {
                ACTIVE.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }

    /// Its leg receives with `receive` now and sends with `send`.
    pub fn has_now(&mut self, receive: u32, send: u32) {
        let has = cost(receive, send);
        GRANTED.fetch_add(has, Ordering::Relaxed);
        GRANTED.fetch_sub(self.has, Ordering::Relaxed);
        self.has = has;
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        GRANTED.fetch_sub(self.has, Ordering::Relaxed);
        NEEDS.fetch_sub(self.need, Ordering::Relaxed);
        SPLITS.fetch_sub(1, Ordering::Relaxed);
        if self.active {
            ACTIVE.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

/// What a split whose leg receives with `receive` and sends with `send`
/// costs of the budget.
pub fn cost(receive: u32, send: u32) -> u64 {
    u64::from(receive) + SEND_COST * u64::from(send)
}

/// The receive buffer a new split's leg starts with now ([`start_of`]).
pub fn start_now(most: u32) -> u32 {
    start_of(
        ACTIVE.load(Ordering::Relaxed),
        BUDGET.load(Ordering::Relaxed),
        most,
    )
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
/// the budget, as every split that runs.
pub fn room() -> bool {
    fits(
        SPLITS.load(Ordering::Relaxed),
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
}

/// The gate of new connections by the box's TCP memory (the kernel is
/// under pressure: [`TcpMemory::short`]), as the last look found it;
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
        PRESSED.store(m.short(was), Ordering::Relaxed);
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
            "its TCP holds {} MiB, beyond the second mark of net.ipv4.tcp_mem, {} MiB: until it holds less than the first, {} MiB",
            m.used >> 20,
            m.pressure >> 20,
            m.low >> 20
        ),
        _ => format!(
            "{} splits run, and with {} KiB each one more would not fit in the {} MiB of their budget: until splits end",
            SPLITS.load(Ordering::Relaxed),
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
        // (The round trip: twice the floor and 2 ms; none known: 20 ms.)
        assert_eq!(
            need_rtt(Some(Duration::from_micros(300))),
            Duration::from_micros(2600)
        );
        assert_eq!(need_rtt(Some(ms(30))), ms(62));
        assert_eq!(need_rtt(None), ms(20));
        // One connection at 2.5 Gbit/s on a path of 0.3 ms; one at
        // 100 Mbit/s on a line of 30 ms.
        let vm = need_rtt(Some(Duration::from_micros(300)));
        assert!(near(need_of(312.5e6, vm, MOST), 6_500_000));
        assert!(near(send_need_of(312.5e6, vm, MOST), 1_625_000));
        assert!(near(
            need_of(12.5e6, need_rtt(Some(ms(30))), MOST),
            6_200_000
        ));
        // (Nothing yet: the least; more than the legs' own: that.)
        assert_eq!(need_of(0.0, ms(40), MOST), RECEIVE_MIN);
        assert_eq!(need_of(-1.0, ms(40), MOST), RECEIVE_MIN);
        assert_eq!(send_need_of(0.0, ms(40), MOST), SEND_MIN);
        assert_eq!(need_of(1e9, ms(1000), MOST), MOST);
        assert_eq!(need_of(1e9, ms(1000), 1 << 20), 1 << 20);
        // The connection in the LAN: twice the leg's send buffer.
        assert_eq!(lan_receive(1 << 20), 2 << 20);
        assert_eq!(lan_receive(SEND_MIN), LAN_MIN);
        assert_eq!(lan_receive(32 << 20), LAN_MAX);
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
        // A leg that moves something gets an equal share at least, a
        // quarter of the budget at most: the marks of a VM of 1 GiB as its
        // kernel set them (40 MiB), and of a Raspberry Pi 5 of 1 GiB with
        // pages of 16 KiB (46 MiB); boxes by their RAM.
        let vm = budget_of(TcpMemory::of(0, (10323, 13766), 4096).low);
        assert_eq!(u64::from(floor_of(1, vm, MOST)), vm / 4);
        assert_eq!(u64::from(floor_of(4, vm, MOST)), vm / 4);
        assert_eq!(u64::from(floor_of(8, vm, MOST)), vm / 8);
        assert_eq!(u64::from(floor_of(60, vm, MOST)), vm / 60);
        assert_eq!(floor_of(10_000, vm, MOST), RECEIVE_MIN);
        assert_eq!(floor_of(0, u64::MAX, MOST), MOST);
        // A new split starts with the same (it counted too), a power of two.
        assert_eq!(start_of(0, vm, MOST), 4 << 20);
        assert_eq!(start_of(7, vm, MOST), 2 << 20);
        assert_eq!(start_of(59, vm, MOST), START_MIN);
        assert_eq!(start_of(200, vm, MOST), START_MIN);
        assert_eq!(start_of(59, vm, 128 << 10), 128 << 10);
        let pi5 = budget_of(TcpMemory::of(0, (2952, 3936), 16384).low);
        assert_eq!(start_of(0, pi5, MOST), 4 << 20);
        let start = |mib: u64| start_of(0, budget_of(of_ram_mib(mib).low), MOST) >> 10;
        assert_eq!(
            [512, 1024, 2048, 4096, 8192, 65536].map(start),
            [2048, 4096, 8192, 16384, 32768, 32768]
        );
        assert_eq!(start_of(0, u64::MAX, MOST), MOST);
        // How many splits fit with the least each: 161 at 1 GiB.
        assert!(fits(160, vm) && !fits(161, vm));
        assert!(fits(0, COST_MIN) && !fits(0, COST_MIN - 1));
        // 60 connections on a line of 80 Mbit/s with 30 ms: each needs
        // about 80 KB to receive and 20 to send, all fit in half the budget
        // of 1 GiB.
        let rtt = need_rtt(Some(Duration::from_millis(30)));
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
        assert!((START_MIN..=MOST).contains(&start_now(MOST)));
        // One that moves something counts among those that share.
        share.active(true);
        assert!(floor_now(MOST) >= RECEIVE_MIN);
        share.active(true);
        share.active(false);
        drop(share);
        drop(fixed);
    }

    #[test]
    fn it_is_short_from_the_second_mark_until_below_the_first() {
        let short = |used, was| of_ram(2, used).short(was);
        assert!(!short(127, false) && short(129, false));
        assert!(short(127, true) && short(97, true) && !short(95, true));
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
