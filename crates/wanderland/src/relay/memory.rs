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
//! So the receive buffer of a leg that waits for its device (what it holds
//! in order is not taken) is at most what is left below half of the first
//! mark ([`TcpMemory::waiting_leg`]): where there is plenty it has its full
//! buffer, and the more such legs hold, the less each of them gets.
//!
//! Every other leg has its full buffer, however little is left. It must:
//! an MPTCP connection that holds more than its buffer out of order takes
//! nothing more from its subflows, also not the piece it waits for, and
//! stands for good. (One with data in order to read has no such need: it
//! gets its buffer back once its device took them.)
//!
//! Where the second mark is passed all the same, the workers reset the
//! splits that stand still until less than the first is held
//! ([`super::splice`]).

/// The receive buffer of a leg that waits for its device at least
/// (`SO_RCVBUF` as set; each of its subflows holds as much once more).
const WAITING_MIN: u32 = 128 << 10;
/// A leg waits for its device from this many bytes on that it holds in
/// order.
pub const WAITING: usize = 1 << 20;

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
        let meminfo = format!("MemTotal:       {} kB\nMemFree: 1 kB\n", gib << 20);
        let marks = default_marks(&meminfo, 4096).unwrap();
        TcpMemory::of(used * MIB / 4096, marks, 4096)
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
