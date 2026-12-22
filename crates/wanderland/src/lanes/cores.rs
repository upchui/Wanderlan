//! The cores of the box while its tunnels carry traffic, for the rule of
//! `lanes = auto` on them ([`super::auto`]): more lanes than cores bring
//! nothing where a core is full with network work, and are not tried where
//! one is nearly full. Judged over the last [`SPAN`] seconds, as a core that
//! is full for one says nothing.

use std::collections::VecDeque;

use crate::perf::CpuTimes;

/// So many seconds are looked at, and from so many on they say something.
const SPAN: usize = 10;
const LEAST: usize = 5;
/// A core is full in a second from this share of its time on (%), half of
/// it network work at least (the kernel's: interrupts, softirqs, WireGuard's
/// workers), and for the rule where it was so in this many of the seconds.
const FULL: u32 = 85;
const FULL_FOR: usize = 8;
/// A core has room where it was busy less than this over the seconds (%).
const ROOM: u32 = 70;

/// What the cores did in the last seconds.
#[derive(Debug, Default)]
pub struct Cores {
    last: Option<CpuTimes>,
    /// Per second, the oldest first: of each core its share of busy time and
    /// of the kernel's (%).
    seconds: VecDeque<Vec<(u32, u32, u32)>>,
}

impl Cores {
    /// Takes the times `now`, a second after the last ones.
    pub fn see(&mut self, now: CpuTimes) {
        if let Some(last) = self.last.replace(now) {
            let now = self.last.as_ref().unwrap_or(&last);
            if self.seconds.len() >= SPAN {
                self.seconds.pop_front();
            }
            self.seconds.push_back(now.shares_since(&last));
        }
    }

    /// Nothing runs: what they did before says nothing of what comes.
    pub fn rest(&mut self) {
        self.last = None;
        self.seconds.clear();
    }

    /// The cores seen in the last second.
    fn each(&self) -> impl Iterator<Item = u32> + '_ {
        self.seconds.back().into_iter().flatten().map(|c| c.0)
    }

    /// The seconds of `core`: busy, of it the kernel's.
    fn of(&self, core: u32) -> impl Iterator<Item = (u32, u32)> + '_ {
        let all = self.seconds.iter();
        all.filter_map(move |s| s.iter().find(|c| c.0 == core).map(|c| (c.1, c.2)))
    }

    /// A core is full with network work.
    pub fn full(&self) -> bool {
        self.each().any(|core| {
            let full = self
                .of(core)
                .filter(|(busy, kernel)| *busy >= FULL && kernel * 2 >= *busy);
            full.count() >= FULL_FOR
        })
    }

    /// Every core has room (no: one has not, or that is not known yet).
    pub fn room(&self) -> bool {
        self.seconds.len() >= LEAST
            && self.each().next().is_some()
            && self.each().all(|core| {
                let (n, busy) = self
                    .of(core)
                    .fold((0, 0), |(n, sum), (busy, _)| (n + 1, sum + busy));
                usize::try_from(n).is_ok_and(|n| n >= LEAST) && busy < ROOM * n
            })
    }

    /// The busiest core over the seconds (%), for the status.
    pub fn most(&self) -> Option<u32> {
        let mean = |core| {
            let (n, busy) = self
                .of(core)
                .fold((0, 0), |(n, sum), (busy, _)| (n + 1, sum + busy));
            busy / u32::max(n, 1)
        };
        self.each().map(mean).max()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The text of `/proc/stat` after `secs` seconds in which each core was
    /// busy by the shares (%): programs, the kernel.
    fn stat(secs: u64, cores: &[(u64, u64)]) -> CpuTimes {
        let lines = cores.iter().enumerate().map(|(i, (user, kernel))| {
            let idle = 100 - user - kernel;
            format!(
                "cpu{i} {} 0 {} {} 0 0 {} 0 0 0\n",
                user * secs,
                kernel / 2 * secs,
                idle * secs,
                (kernel - kernel / 2) * secs
            )
        });
        CpuTimes::parse(&lines.collect::<String>())
    }

    /// The cores after so many seconds of each load.
    fn after(loads: &[(u64, &[(u64, u64)])]) -> Cores {
        let mut cores = Cores::default();
        for (secs, shares) in loads {
            cores.last = None;
            for s in 0..=*secs {
                cores.see(stat(s, shares));
            }
        }
        cores
    }

    #[test]
    fn a_core_is_full_after_a_while_and_by_network_work_only() {
        let idle: &[(u64, u64)] = &[(5, 5), (5, 5)];
        let network: &[(u64, u64)] = &[(5, 5), (2, 96)];
        let programs: &[(u64, u64)] = &[(5, 5), (80, 18)];
        assert!(!after(&[(7, network)]).full(), "not long enough");
        assert!(after(&[(8, network)]).full());
        assert!(after(&[(10, network), (2, idle)]).full(), "eight of ten");
        assert!(!after(&[(10, network), (3, idle)]).full());
        assert!(!after(&[(10, programs)]).full());
        assert_eq!(after(&[(10, programs)]).most(), Some(98));
    }

    #[test]
    fn the_cores_have_room_once_none_is_nearly_full() {
        let some: &[(u64, u64)] = &[(30, 30), (5, 5)];
        let much: &[(u64, u64)] = &[(30, 45), (5, 5)];
        assert!(!after(&[]).room(), "nothing known");
        assert!(!after(&[(10, &[])]).room(), "no readable CPU counters");
        assert!(!after(&[(8, &[(10, 60)])]).room(), "70 percent");
        assert!(!after(&[(5, &[(0, 0)]), (1, some)]).room(), "new CPU");
        assert!(!after(&[(4, some)]).room(), "too little known");
        assert!(after(&[(5, some)]).room());
        assert!(!after(&[(10, much)]).room());
        let mut cores = after(&[(10, some)]);
        cores.rest();
        assert!(!cores.room() && !cores.full() && cores.most().is_none());
    }
}
