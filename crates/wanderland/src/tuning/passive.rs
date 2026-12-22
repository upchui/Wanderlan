//! Passive RPS. Accumulate evidence under load, then change the flow-to-CPU
//! mapping in a lull. The two samples on either side of a speed test, NIC
//! replacement or counter reset cannot be compared.

use super::{Nic, Rps, State, ifindex_in, mask, queues, usable_cpus, with};
use crate::perf::{CpuTimes, ReceiveLoad};
use crate::stats::{INTERVAL, Rx};
use std::collections::BTreeSet;
use std::time::{Duration, Instant};
use tracing::{debug, info};

/// A pending decision must still be recent when a gap arrives.
const MEMORY: Duration = Duration::from_secs(30);
/// Leave the new mapping alone, even if the transfer immediately reverses.
const HOLD: Duration = Duration::from_secs(30);
/// Keep the benefit for a subsequent burst, including a short think time.
const IDLE: Duration = Duration::from_secs(60);

#[derive(Debug)]
pub(super) struct Baseline {
    at: Instant,
    cpus: CpuTimes,
    usable: BTreeSet<usize>,
    tests: u64,
}

impl Baseline {
    fn load(&self, before: &Self) -> Option<ReceiveLoad> {
        let span = self.at.checked_duration_since(before.at)?;
        if !(INTERVAL / 2..=INTERVAL * 3 / 2).contains(&span)
            || self.tests != before.tests
            || self.usable != before.usable
        {
            return None;
        }
        self.cpus.receive_since(&before.cpus, &self.usable)
    }
}

/// One interval at the receive queue. Count large GRO bundles by bytes
/// too. A reset is never a quiet interval.
#[derive(Debug, Clone, Copy)]
struct Traffic {
    heavy: bool,
    quiet: bool,
}

impl Traffic {
    fn since(rx: Rx, old: Rx, span: Duration, two: bool) -> Option<Self> {
        let bytes = u128::from(rx.bytes.checked_sub(old.bytes)?) * 1000;
        let packets = u128::from(rx.packets.checked_sub(old.packets)?) * 1000;
        let ms = span.as_millis();
        let (pps, bps) = if two {
            (20_000, 250_000_000)
        } else {
            (10_000, 100_000_000)
        };
        Some(Self {
            heavy: packets >= pps * ms || bytes * 8 >= bps * ms,
            quiet: packets <= 16 * ms && bytes <= 16_384 * ms,
        })
    }
}

/// Per NIC. No change until the write succeeds.
#[derive(Debug, Clone, Default)]
pub(super) struct Policy {
    on: bool,
    last: Option<(Instant, Rx)>,
    consecutive: u8,
    pending_until: Option<Instant>,
    hold_until: Option<Instant>,
    idle: Duration,
}

impl Policy {
    pub(super) fn rps(&self) -> Rps {
        if self.on { Rps::On } else { Rps::Off }
    }

    // Do not sample CPUs on an idle box. Start with a baseline on the
    // first sizeable burst. Once armed or on, keep looking for a lull.
    fn needs_load(&self, now: Instant, rx: Rx) -> bool {
        self.on
            || self.pending_until.is_some()
            || self.consecutive > 0
            || self.last.is_some_and(|(then, old)| {
                let elapsed = now.duration_since(then);
                elapsed >= INTERVAL / 2
                    && Traffic::since(rx, old, elapsed, false).is_some_and(|t| t.heavy)
            })
    }

    fn reset_evidence(&mut self) {
        self.consecutive = 0;
        self.pending_until = None;
        self.idle = Duration::ZERO;
    }

    fn switched(&mut self, now: Instant) {
        self.on = !self.on;
        self.hold_until = Some(now + HOLD);
        self.reset_evidence();
    }

    fn sample(&mut self, now: Instant, rx: Rx, before: Option<(Instant, ReceiveLoad)>) -> bool {
        let previous = self.last.replace((now, rx));
        if let (Some((at, load)), Some((then, old))) = (before, previous)
            && then == at
            && let Some(traffic) = Traffic::since(rx, old, now.duration_since(at), load.two_cores)
        {
            return self.update(now, now.duration_since(at), traffic, load);
        }
        self.reset_evidence();
        false
    }

    fn update(
        &mut self,
        now: Instant,
        span: Duration,
        traffic: Traffic,
        load: ReceiveLoad,
    ) -> bool {
        // A balanced CPU distribution is the intended result. Switch back
        // only after prolonged quiet or sustained loss of spare capacity.
        let evidence = traffic.heavy
            && if self.on {
                load.constrained
            } else {
                load.pressure
            };
        self.consecutive = if evidence {
            self.consecutive.saturating_add(1)
        } else {
            0
        };
        self.idle = if traffic.quiet {
            self.idle.saturating_add(span)
        } else {
            Duration::ZERO
        };
        let needed = if self.on || load.two_cores { 5 } else { 3 };
        if self.consecutive >= needed {
            self.pending_until = Some(now + MEMORY);
        }
        if self.pending_until.is_some_and(|until| now > until) || (!self.on && load.constrained) {
            self.pending_until = None;
        }
        traffic.quiet
            && self.hold_until.is_none_or(|until| now >= until)
            && (self.pending_until.is_some() || (self.on && self.idle >= IDLE))
    }
}

/// Called by the one statistics sampler before it accounts for relay
/// traffic. Read CPU times once for all networks, only when needed.
pub fn observe(now: Instant, devices: &[(String, Rx, u64)]) {
    with(|state| {
        let tests = crate::speedtest::tests();
        let changes = state.candidates(now, devices, tests, || (CpuTimes::now(), usable_cpus()));
        let mut changed = false;
        for (name, packets) in changes {
            if state.may_switch(name, now)
                && crate::speedtest::tests() == tests
                && let Some(current) = &state.baseline
                && let Some(nic) = state.nics.get_mut(name)
            {
                let dir = std::path::Path::new(super::NET).join(name);
                changed |= nic.switch(&dir, now, &current.usable, packets);
            }
        }
        if changed {
            super::save(state);
        }
    });
}

impl State {
    /// Sample CPU time lazily, once across all eligible queues. A test
    /// that began and ended between samples invalidates the interval too.
    fn candidates<'a>(
        &mut self,
        now: Instant,
        devices: &'a [(String, Rx, u64)],
        (busy, tests): (bool, u64),
        read: impl FnOnce() -> (CpuTimes, BTreeSet<usize>),
    ) -> Vec<(&'a str, u64)> {
        let mut changes = Vec::new();
        if self.nics.is_empty() {
            self.baseline = None;
            return changes;
        }
        let needed = !busy
            && devices.iter().any(|(name, rx, _)| {
                self.nics
                    .get(name)
                    .is_some_and(|nic| nic.follows_load() && nic.passive.needs_load(now, *rx))
            });
        let current = needed.then(|| {
            let (cpus, usable) = read();
            Baseline {
                at: now,
                cpus,
                usable,
                tests,
            }
        });
        let before = self
            .baseline
            .as_ref()
            .and_then(|b| Some((b.at, current.as_ref()?.load(b)?)));
        for (name, rx, _) in devices {
            if let Some(nic) = self.nics.get_mut(name)
                && nic.follows_load()
                && nic.passive.sample(now, *rx, before)
            {
                changes.push((name.as_str(), rx.packets));
            }
        }
        self.baseline = current;
        changes
    }

    /// Do not steer a packet twice. If both layers are candidates, prefer
    /// the transport for direct tunnels, the inner flows for NAT and WG.
    fn may_switch(&self, name: &str, now: Instant) -> bool {
        if self.nics[name].passive.on {
            return true;
        }
        let wins = |nic: &Nic, preferred: bool| {
            nic.rps() != Rps::Off
                || (preferred
                    && nic.follows_load()
                    && nic.passive.pending_until.is_some_and(|until| now <= until))
        };
        for (tunnel, transport) in self.under.values().flatten() {
            let Some(inner) = self.nics.get(tunnel) else {
                continue;
            };
            if tunnel == name {
                if inner.irq_from.iter().any(|card| {
                    self.nics
                        .get(card)
                        .is_some_and(|n| wins(n, !transport.single_flow))
                }) {
                    return false;
                }
            } else if inner.irq_from.iter().any(|card| card == name)
                && wins(inner, transport.single_flow)
            {
                return false;
            }
        }
        true
    }
}

impl Nic {
    /// Check identity, ownership and the end of the gap again just before
    /// writing. No sysfs polling per NIC in the steady state.
    fn switch(
        &mut self,
        dir: &std::path::Path,
        now: Instant,
        cores: &BTreeSet<usize>,
        packets: u64,
    ) -> bool {
        let name = dir.display();
        if ifindex_in(dir) != Some(self.ifindex)
            || !queues(dir, "rx-").is_ok_and(|q| q.len() == 1)
            || std::fs::read_to_string(dir.join("statistics/rx_packets"))
                .ok()
                .and_then(|v| v.trim().parse::<u64>().ok())
                != Some(packets)
        {
            return false;
        }
        let value = if self.passive.on {
            self.original.clone()
        } else {
            mask(cores)
        };
        match self.set_mask(value) {
            Ok(true) => {
                self.passive.switched(now);
                info!(
                    "RPS of {name} {} (auto, local receive and CPU load)",
                    self.passive.rps().words()
                );
                true
            }
            Ok(false) => false,
            Err(why) => {
                debug!("Cannot change RPS of {name}: {why}");
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Measured, Rates, Transport, rank};
    use super::*;
    use wanderlan_core::config::RpsMode;

    const HOT: ReceiveLoad = ReceiveLoad {
        pressure: true,
        constrained: false,
        two_cores: false,
    };
    const BUSY: Traffic = Traffic {
        heavy: true,
        quiet: false,
    };
    const GAP: Traffic = Traffic {
        heavy: false,
        quiet: true,
    };

    #[test]
    fn only_a_network_bound_core_with_spare_capacity_counts() {
        let start =
            CpuTimes::parse("cpu0 0 0 0 0 0 0 0 0\ncpu1 0 0 0 0 0 0 0 0\ncpu3 0 0 0 0 0 0 0 0");
        let sample = |idle, softirq, spare, steal| {
            CpuTimes::parse(&format!(
                "cpu0 {} 0 0 {idle} 0 0 {softirq} {steal}\ncpu1 {} 0 0 {spare} 0 0 0 0\ncpu3 100 0 0 0 0 0 0 0",
                100 - idle - softirq - steal,
                100 - spare
            ))
        };
        let three = BTreeSet::from([0, 1, 3]);
        let two = BTreeSet::from([0, 1]);
        let normal = sample(15, 50, 40, 0);
        assert!(normal.receive_since(&start, &three).unwrap().pressure);
        assert!(!normal.receive_since(&start, &two).unwrap().pressure);
        assert!(
            sample(5, 90, 80, 0)
                .receive_since(&start, &two)
                .unwrap()
                .pressure
        );
        for snapshot in [
            sample(5, 89, 80, 0),
            sample(5, 90, 79, 0),
            sample(6, 90, 80, 0),
        ] {
            assert!(!snapshot.receive_since(&start, &two).unwrap().pressure);
        }
        let steal = sample(5, 90, 80, 5).receive_since(&start, &two).unwrap();
        assert!(!steal.pressure && steal.constrained);
        assert!(
            !sample(5, 0, 95, 0)
                .receive_since(&start, &three)
                .unwrap()
                .pressure
        );
        assert!(
            sample(5, 90, 5, 0)
                .receive_since(&start, &three)
                .unwrap()
                .constrained
        );
        assert!(normal.receive_since(&start, &BTreeSet::from([0])).is_none());
        assert!(
            normal
                .receive_since(&start, &BTreeSet::from([0, 2]))
                .is_none()
        );
        assert!(start.receive_since(&normal, &two).is_none());
        assert!(normal.receive_since(&normal, &three).is_none());
    }

    #[test]
    fn speed_tests_counter_resets_and_stalls_break_a_streak() {
        let now = Instant::now();
        let base = Baseline {
            at: now,
            tests: 0,
            usable: BTreeSet::from([0, 1]),
            cpus: CpuTimes::parse("cpu0 0 0 0 0 0 0 0 0\ncpu1 0 0 0 0 0 0 0 0"),
        };
        let mut next = Baseline {
            at: now + INTERVAL,
            tests: 0,
            usable: base.usable.clone(),
            cpus: CpuTimes::parse("cpu0 0 0 0 0 0 0 100 0\ncpu1 0 0 0 100 0 0 0 0"),
        };
        assert!(next.load(&base).unwrap().pressure);
        next.tests += 1;
        assert!(next.load(&base).is_none());
        next.tests = 0;
        next.at += INTERVAL;
        assert!(next.load(&base).is_none());
        next.at = now + INTERVAL;
        next.usable.insert(3);
        assert!(next.load(&base).is_none());
        let mut p = Policy::default();
        for i in 0..=3 {
            let at = now + INTERVAL * i;
            let rx = Rx {
                bytes: 100,
                packets: u64::from(i) * 20_000,
            };
            assert!(!p.sample(at, rx, Some((at - INTERVAL, HOT))));
        }
        assert!(p.pending_until.is_some());
        assert!(!p.sample(
            now + INTERVAL * 4,
            Rx {
                bytes: 100,
                packets: 0
            },
            Some((now + INTERVAL * 3, HOT))
        ));
        assert!(p.pending_until.is_none());
        assert_eq!(p.consecutive, 0);
    }

    #[test]
    fn packets_or_gro_bytes_must_reach_the_local_threshold() {
        let zero = Rx {
            bytes: 0,
            packets: 0,
        };
        let traffic = |bytes, packets, two| {
            Traffic::since(Rx { bytes, packets }, zero, INTERVAL, two).unwrap()
        };
        assert!(traffic(0, 20_000, false).heavy);
        assert!(!traffic(0, 20_000, true).heavy);
        assert!(traffic(0, 40_000, true).heavy);
        assert!(traffic(25_000_000, 500, false).heavy);
        assert!(!traffic(25_000_000, 500, true).heavy);
        assert!(traffic(62_500_000, 500, true).heavy);
        assert!(traffic(32_768, 32, false).quiet);
        assert!(!traffic(32_769, 32, false).quiet);
        assert!(!traffic(300, 33, false).quiet);
        let mut p = Policy::default();
        let now = Instant::now();
        p.sample(now, zero, None);
        assert!(!p.needs_load(now + INTERVAL, zero));
        assert!(p.needs_load(
            now + INTERVAL,
            Rx {
                bytes: 0,
                packets: 20_000
            }
        ));
    }

    #[test]
    fn sustained_pressure_only_arms_a_change_and_a_gap_commits_it() {
        for (two_cores, needed) in [(true, 5), (false, 3)] {
            let mut p = Policy::default();
            let load = ReceiveLoad { two_cores, ..HOT };
            let mut at = Instant::now();
            let mut tick = |p: &mut Policy, t, l| {
                at += INTERVAL;
                if p.update(at, INTERVAL, t, l) {
                    p.switched(at);
                }
                p.rps()
            };
            for _ in 1..needed {
                assert_eq!(tick(&mut p, BUSY, load), Rps::Off);
            }
            assert_eq!(tick(&mut p, GAP, load), Rps::Off);
            for _ in 0..needed {
                assert_eq!(tick(&mut p, BUSY, load), Rps::Off);
            }
            assert!(p.pending_until.is_some());
            for _ in 0..100 {
                assert_eq!(tick(&mut p, BUSY, load), Rps::Off);
            }
            let balanced = ReceiveLoad::default();
            assert_eq!(tick(&mut p, GAP, balanced), Rps::On);
            for _ in 0..50 {
                assert_eq!(tick(&mut p, BUSY, balanced), Rps::On);
            }
            for _ in 1..30 {
                assert_eq!(tick(&mut p, GAP, balanced), Rps::On);
            }
            assert_eq!(tick(&mut p, GAP, balanced), Rps::Off);
        }
    }

    #[test]
    fn loss_of_reserve_cancels_or_reverses_at_a_gap_after_hold() {
        let mut p = Policy::default();
        let mut at = Instant::now();
        let blocked = ReceiveLoad {
            constrained: true,
            ..ReceiveLoad::default()
        };
        for _ in 0..3 {
            at += INTERVAL;
            p.update(at, INTERVAL, BUSY, HOT);
        }
        assert!(!p.update(at + INTERVAL, INTERVAL, GAP, blocked));
        assert!(p.pending_until.is_none());
        for _ in 0..3 {
            at += INTERVAL;
            p.update(at, INTERVAL, BUSY, HOT);
        }
        assert!(!p.update(at + MEMORY + INTERVAL, INTERVAL, GAP, HOT));
        let changed = at + MEMORY + INTERVAL;
        p.switched(changed);
        for i in 1..=5 {
            assert!(!p.update(changed + INTERVAL * i, INTERVAL, BUSY, blocked));
        }
        assert!(!p.update(changed + HOLD - INTERVAL, INTERVAL, GAP, blocked));
        assert!(p.update(changed + HOLD, INTERVAL, GAP, blocked));
    }

    fn nic() -> Nic {
        Nic {
            path: Default::default(),
            ifindex: 7,
            original: "0".into(),
            mode: RpsMode::Auto,
            passive: Policy::default(),
            lease: None,
            rest: None,
            tunnels: Default::default(),
            irq_from: vec!["eth0".into()],
            written: Some("0".into()),
        }
    }

    /// Exercise the whole path from raw counters to a fake RX queue. The
    /// two fixed choices see the very same traffic as the automatic one.
    #[test]
    fn replay_on_two_and_four_cores_through_the_actual_mask_write() {
        use std::fs;

        struct QueueDir(std::path::PathBuf);
        impl Drop for QueueDir {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        for (count, needed, full) in [(2, 5, "3"), (4, 3, "f")] {
            let name = format!("wl-rps-replay-{}-{count}", std::process::id());
            let dir = std::env::temp_dir().join(name);
            fs::create_dir(&dir).unwrap();
            let _cleanup = QueueDir(dir.clone());
            fs::create_dir_all(dir.join("queues/rx-0")).unwrap();
            fs::create_dir(dir.join("statistics")).unwrap();
            fs::write(dir.join("ifindex"), "7").unwrap();
            let path = dir.join("queues/rx-0/rps_cpus");
            fs::write(&path, "0").unwrap();
            let mut state = State::default();
            for mode in RpsMode::ALL {
                let mut n = nic();
                n.path = path.clone();
                n.mode = mode;
                state.nics.insert(mode.as_str().into(), n);
            }

            let cores: BTreeSet<_> = (0..count).collect();
            let mut ticks = vec![[0u64; 3]; count];
            let mut now = Instant::now();
            let mut rx = Rx {
                bytes: 0,
                packets: 0,
            };
            let mut tick = |packets: u64, hot: bool, raced: bool| {
                now += INTERVAL;
                rx.packets += packets;
                rx.bytes += packets * 512;
                let devices = RpsMode::ALL.map(|mode| (mode.as_str().to_owned(), rx, 0));
                let mut stat = String::new();
                for (id, [user, idle, soft]) in ticks.iter_mut().enumerate() {
                    // Exactly at the busy, softirq and spare-core limits.
                    let (free, irq): (u64, u64) = match (hot, id, count) {
                        (false, _, _) if packets > 32 => (50, 20),
                        (false, _, _) => (100, 0),
                        (true, 0, 2) => (5, 90),
                        (true, 0, _) => (15, 50),
                        (true, _, 2) => (80, 0),
                        (true, _, _) => (40, 0),
                    };
                    *user += 100 - free - irq;
                    *idle += free;
                    *soft += irq;
                    stat.push_str(&format!("cpu{id} {user} 0 0 {idle} 0 0 {soft} 0\n"));
                }
                let changes = state.candidates(now, &devices, (false, 0), || {
                    (CpuTimes::parse(&stat), cores.clone())
                });
                assert_eq!(state.nics["off"].rps(), Rps::Off);
                assert_eq!(state.nics["on"].rps(), Rps::On);
                let candidate = !changes.is_empty();
                for (name, seen) in changes {
                    assert_eq!(name, "auto");
                    assert!(state.may_switch(name, now));
                    let current = seen + u64::from(raced);
                    fs::write(dir.join("statistics/rx_packets"), current.to_string()).unwrap();
                    let n = state.nics.get_mut(name).unwrap();
                    assert_eq!(n.switch(&dir, now, &cores, seen), !raced);
                }
                let on = state.nics["auto"].rps() == Rps::On;
                let expected = if on { full } else { "0" };
                assert_eq!(fs::read_to_string(&path).unwrap(), expected);
                (candidate, on)
            };

            // From idle, the first busy sample only starts the CPU baseline.
            let heavy = if count == 2 { 40_000 } else { 20_000 };
            let off = (false, false);
            let on = (false, true);
            assert_eq!(tick(0, false, false), off);
            for _ in 0..needed {
                assert_eq!(tick(heavy, true, false), off);
            }
            assert_eq!(tick(0, false, false), off);
            assert_eq!(tick(0, false, false), off);
            if count == 2 {
                // The four-core RX rate is too low even with a hot core.
                for _ in 0..10 {
                    assert_eq!(tick(20_000, true, false), off);
                }
                assert_eq!(tick(0, false, false), off);
            }
            assert_eq!(tick(0, false, false), off);
            for _ in 0..=needed {
                assert_eq!(tick(heavy, true, false), off);
            }
            // The very first eligible gap, with another packet arriving.
            assert_eq!(tick(0, false, true), (true, false));
            // A long unbroken transfer cannot commit the pending change.
            for _ in 0..40 {
                assert_eq!(tick(heavy, true, false), off);
            }
            assert_eq!(tick(33, false, false), off);
            // A packet after the sample vetoes the write. A trickle of
            // 16 packets/s can still be a live flow even with no such race.
            assert_eq!(tick(32, false, true), (true, false));
            assert_eq!(tick(32, false, false), (true, true));
            for _ in 0..10 {
                assert_eq!(tick(heavy, false, false), on);
            }
            for _ in 0..29 {
                assert_eq!(tick(0, false, false), on);
            }
            assert_eq!(tick(0, false, true), (true, true));
            assert_eq!(tick(1, false, false), (true, false));
        }
    }

    #[test]
    fn one_sampler_excludes_speed_tests_and_does_not_spread_idle_or_transmit_only_queues() {
        let mut state = State::default();
        for name in ["rx", "tx", "other"] {
            state.nics.insert(name.into(), nic());
        }
        let start = Instant::now();
        let mut packets = 0;
        let mut sample = |i, receiving, busy, tests| {
            if receiving {
                packets += 40_000;
            }
            let counters = |packets| Rx {
                packets,
                bytes: 1000 * packets,
            };
            let devices = [
                ("rx".to_owned(), counters(packets), 0),
                ("tx".to_owned(), counters(0), packets * 1000),
                ("other".to_owned(), counters(0), 0),
            ];
            let result = state.candidates(start + INTERVAL * i, &devices, (busy, tests), || {
                assert!(!busy && i >= 2, "no CPU reads on idle or during tests");
                let t = i * 100;
                (
                    CpuTimes::parse(&format!("cpu0 0 0 0 0 0 0 {t} 0\ncpu1 0 0 0 {t} 0 0 0 0")),
                    BTreeSet::from([0, 1]),
                )
            });
            assert!(
                result
                    .iter()
                    .all(|(name, count)| *name == "rx" && *count == packets)
            );
            !result.is_empty()
        };
        assert!(!sample(0, false, false, 0));
        assert!(!sample(1, false, false, 0));
        for i in 2..=7 {
            assert!(!sample(i, true, false, 0));
        }
        // A complete speed test between sample 7 and this gap.
        assert!(!sample(8, false, false, 1));
        assert!(!sample(9, true, true, 2));
        for i in 10..=15 {
            assert!(!sample(i, true, false, 2));
        }
        assert!(sample(16, false, false, 2));
    }

    #[test]
    fn fixed_settings_and_manual_measurements_win_and_auto_uses_one_layer() {
        assert!(rank(RpsMode::On) > rank(RpsMode::Off));
        assert!(rank(RpsMode::Off) > rank(RpsMode::Auto));
        let now = Instant::now();
        let mut outer = nic();
        outer.passive.pending_until = Some(now + MEMORY);
        let inner = outer.clone();
        let mut s = State::default();
        s.nics.insert("eth0".into(), outer);
        s.nics.insert("vx".into(), inner);
        for single_flow in [false, true] {
            let under = Transport {
                name: "eth0".into(),
                single_flow,
            };
            s.under.insert("one".into(), [("vx".into(), under)].into());
            assert_eq!(s.may_switch("vx", now), single_flow);
            assert_eq!(s.may_switch("eth0", now), !single_flow);
        }
        let outer = s.nics.get_mut("eth0").unwrap();
        outer.mode = RpsMode::On;
        assert!(!outer.follows_load());
        assert!(!s.may_switch("vx", now));
        let outer = s.nics.get_mut("eth0").unwrap();
        outer.mode = RpsMode::Auto;
        outer.passive.switched(now);
        assert_eq!(outer.rps(), Rps::On);
        outer
            .lease_to("eth0", "p", Rps::Off, now, INTERVAL)
            .unwrap();
        assert_eq!(outer.rps(), Rps::Off);
        assert!(!outer.follows_load());
        outer.forgo("p");
        assert_eq!(outer.rps(), Rps::On);
        outer.tunnels.insert(
            "p".into(),
            Measured {
                rates: Rates::default(),
                at: now,
                up: true,
            },
        );
        assert!(!outer.follows_load());
        assert_eq!(outer.rps(), Rps::Off);
    }

    #[test]
    fn the_final_check_protects_new_interfaces_queues_foreign_masks_and_active_rx() {
        use std::fs;
        let dir = std::env::temp_dir().join(format!("wl-rps-auto-{}", std::process::id()));
        let mut n = nic();
        n.path = dir.join("queues/rx-0/rps_cpus");
        fs::create_dir_all(dir.join("queues/rx-0")).unwrap();
        fs::create_dir_all(dir.join("statistics")).unwrap();
        fs::write(&n.path, "00000000,00000000\n").unwrap();
        fs::write(dir.join("ifindex"), "8").unwrap();
        fs::write(dir.join("statistics/rx_packets"), "100").unwrap();
        let change = |nic: &mut Nic, packets| {
            nic.switch(&dir, Instant::now(), &BTreeSet::from([0, 2]), packets)
        };
        change(&mut n, 100);
        assert_eq!(n.rps(), Rps::Off);
        fs::write(dir.join("ifindex"), "7").unwrap();
        fs::create_dir_all(dir.join("queues/rx-1")).unwrap();
        change(&mut n, 100);
        assert_eq!(n.rps(), Rps::Off);
        fs::remove_dir(dir.join("queues/rx-1")).unwrap();
        change(&mut n, 99);
        assert_eq!(n.rps(), Rps::Off);
        fs::write(&n.path, "2").unwrap();
        change(&mut n, 100);
        assert_eq!(fs::read_to_string(&n.path).unwrap(), "2");
        fs::write(&n.path, "0").unwrap();
        change(&mut n, 100);
        assert_eq!(n.rps(), Rps::On);
        assert_eq!(fs::read_to_string(&n.path).unwrap(), "5");
        fs::write(&n.path, "00000005\n").unwrap();
        change(&mut n, 100);
        assert_eq!(fs::read_to_string(&n.path).unwrap(), "0");
        fs::remove_dir_all(dir).unwrap();
    }
}
