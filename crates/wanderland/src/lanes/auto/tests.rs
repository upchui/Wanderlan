//! The law against lines made up here: a rate that may vary by itself, a
//! limit per flow, senders that find a new rate as BBR does. Ten steps a
//! second, one call of the law each second.

use std::time::Duration;

use wanderlan_core::config::LaneSettings;

use super::*;

const MBIT: f64 = 125_000.0;
/// A step of the line and its round trip (s).
const DT: f64 = 0.1;
const RTT: f64 = 0.06;
/// How far the count of a second is off by itself.
const NOISE: f64 = 0.03;
/// A varying line stays at a rate about this long (s).
const STAYS: f64 = 5.0;

/// Numbers by chance, the same in every run (splitmix64).
struct Chance(u64);

impl Chance {
    fn next(&mut self) -> f64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        ((z ^ (z >> 31)) >> 11) as f64 / (1u64 << 53) as f64
    }

    /// Normal, around 0.
    fn normal(&mut self, by: f64) -> f64 {
        let far = (-2.0 * (1.0 - self.next()).ln()).sqrt();
        by * far * (std::f64::consts::TAU * self.next()).cos()
    }
}

/// A line and the transfers on it.
struct Line {
    chance: Chance,
    /// Mbit/s, and how far it goes from there by itself (as a logarithm).
    total: f64,
    varies: f64,
    /// The most of one flow.
    per_flow: f64,
    /// With fewer than four lanes it carries that much less (0.1: four
    /// carry 10 % more).
    more: f64,
    /// What the transfers have to send (Mbit/s), and whether they run.
    wants: f64,
    runs: bool,
    /// The fewest subflows of them.
    spread: u8,
    /// The state of it.
    off: f64,
    rate: f64,
}

impl Line {
    /// 100 Mbit/s, steady, with one transfer that fills it.
    fn new(seed: u64) -> Self {
        Self {
            chance: Chance(seed),
            total: 100.0,
            varies: 0.0,
            per_flow: f64::INFINITY,
            more: 0.0,
            wants: f64::INFINITY,
            runs: true,
            spread: 16,
            off: 0.0,
            rate: 1.0,
        }
    }

    /// A second on `lanes` lanes.
    fn second(&mut self, lanes: u8) -> Second {
        let (mut sent, mut waited) = (0.0, 0.0);
        for _ in 0..10 {
            if self.varies > 0.0 {
                let keeps = (-DT / STAYS).exp();
                let new = self.chance.normal(self.varies);
                self.off = keeps * self.off + (1.0 - keeps * keeps).sqrt() * new;
            }
            let mut carries = self.total * self.off.exp();
            if lanes < 4 {
                carries /= 1.0 + self.more;
            }
            carries = carries.min(self.per_flow * f64::from(lanes.min(self.spread)));
            // BBR: a quarter more every eight round trips, less at once.
            let grown = self.rate.max(1.0) * 1.25_f64.powf(DT / (8.0 * RTT));
            self.rate = carries.min(grown);
            let got = self.rate.min(self.wants);
            if got < self.wants {
                waited += DT;
            }
            sent += got * DT * self.chance.normal(NOISE).exp();
        }
        Second {
            span: 1.0,
            bytes: if self.runs { (sent * MBIT) as u64 } else { 0 },
            backlog: if self.runs { waited } else { 0.0 },
            relayed: 1.0,
            receiver: false,
            memory_bound: false,
            ping_us: Some(30_000),
            shaped: false,
            spread: self.spread,
            there: 16,
            full: false,
            room: true,
            free: true,
        }
    }
}

/// The settings as they are without any, for boxes that can 8 lanes, the
/// smaller with 4 cores.
fn limits() -> Limits {
    Limits::new(&LaneAuto::default(), 8, 4)
}

/// The same with `change` made to the settings.
fn set(change: impl FnOnce(&mut LaneSettings)) -> Limits {
    let mut own = LaneSettings::default();
    change(&mut own);
    Limits::new(&LaneAuto::of(&own, None), 8, 4)
}

/// A tunnel: its law and its line, and what is different about its seconds.
struct Tunnel {
    law: Law,
    line: Line,
    now: f64,
    with: fn(&mut Second),
    changes: Vec<Change>,
    /// The seconds in which another number than the one that holds was in
    /// force.
    tried: u32,
}

impl Tunnel {
    fn new(limits: Limits, line: Line) -> Self {
        let seed = line.chance.0;
        Self {
            law: Law::new(limits, None, 0.0, seed),
            line,
            now: 0.0,
            with: |_| {},
            changes: Vec::new(),
            tried: 0,
        }
    }

    fn run(&mut self, secs: u32) {
        for _ in 0..secs {
            let lanes = self.law.lanes();
            self.tried += u32::from(lanes != self.law.active());
            let mut second = self.line.second(lanes);
            (self.with)(&mut second);
            self.now += 1.0;
            self.changes.extend(self.law.tick(self.now, &second));
        }
    }

    /// Until a block of a trial runs with another number than the one that
    /// holds, 10 minutes at most.
    fn run_to_a_trial(&mut self) {
        for _ in 0..600 {
            if self.law.lanes() != self.law.active() {
                return;
            }
            self.run(1);
        }
        panic!("no trial in 10 minutes: {:?}", self.law.test(self.now));
    }

    /// The numbers it went to.
    fn went(&self) -> Vec<u8> {
        self.changes.iter().map(|c| c.to).collect()
    }
}

#[test]
fn the_steps_double_within_what_is_set() {
    let l = limits();
    assert_eq!((l.min, l.max, l.first()), (2, 8, 4));
    assert_eq!([2, 4, 8].map(|n| l.above(n)), [Some(4), Some(8), None]);
    assert_eq!([2, 4, 8].map(|n| l.below(n)), [None, Some(2), Some(4)]);
    // Numbers between two steps are ends, and starts.
    let l = set(|s| (s.min, s.max, s.start) = (Some(3), Some(6), Some(LaneStart::Lanes(5))));
    assert_eq!((l.min, l.max, l.first()), (3, 6, 5));
    assert_eq!(
        [3, 4, 5, 6].map(|n| l.above(n)),
        [Some(4), Some(6), Some(6), None]
    );
    assert_eq!(
        [3, 4, 5, 6].map(|n| l.below(n)),
        [None, Some(3), Some(4), Some(4)]
    );
    // The usable cores within what both can, before testing the last step.
    let first = |can, cores| Limits::new(&LaneAuto::default(), can, cores).first();
    assert_eq!(
        [1, 2, 3, 6, 8, 32].map(|cores| first(8, cores)),
        [2, 2, 3, 6, 8, 8]
    );
    assert_eq!([1, 4, 16].map(|can| first(can, 32)), [1, 4, 8]);
    // A peer that can less than the least that is set.
    let own = LaneSettings {
        min: Some(6),
        ..LaneSettings::default()
    };
    let l = Limits::new(&LaneAuto::of(&own, None), 4, 8);
    assert_eq!((l.min, l.max, l.first()), (4, 4, 4));
}

fn last_step() -> Limits {
    let own = LaneSettings {
        min: Some(8),
        ..LaneSettings::default()
    };
    Limits::new(&LaneAuto::of(&own, None), 16, 32)
}

#[test]
fn sixteen_needs_two_gains_and_a_stable_ping_even_after_a_restart() {
    for (ping, expected) in [(Some(35_000), 16), (Some(35_001), 8), (None, 8)] {
        let mut law = Law::new(last_step(), Some(16), 0.0, 7);
        let mut line = Line::new(1);
        assert_eq!(law.active(), 8);
        for t in 1..=140 {
            let n = law.lanes();
            let mut s = line.second(n);
            s.backlog = 1.0;
            s.bytes = if n == 16 { 15_000_000 } else { 10_000_000 };
            if n == 16 {
                s.ping_us = ping;
            }
            let _ = law.tick(f64::from(t), &s);
            if t <= 100 {
                assert_eq!(law.active(), 8, "one trial cannot change the count");
            }
        }
        assert_eq!(law.active(), expected);
        if expected == 8 {
            assert_eq!(law.test(140.0), Test::Ping);
        }
    }
}

#[test]
fn losing_headroom_or_buffer_space_stops_a_pair_immediately() {
    for memory in [true, false] {
        let mut t = Tunnel::new(last_step(), Line::new(2));
        t.run_to_a_trial();
        assert_eq!(t.law.lanes(), 16);
        let mut s = t.line.second(16);
        s.memory_bound = memory;
        s.room = memory;
        assert!(!s.full);
        t.now += 1.0;
        assert!(t.law.tick(t.now, &s).is_none());
        assert_eq!(t.law.lanes(), 8);
        assert!(!t.law.running());
        if memory {
            assert_eq!(t.law.test(t.now), Test::Memory);
        }
        t.run_to_a_trial();
        assert!(t.went().is_empty());
        // A lower peer limit also invalidates a trial in progress.
        let lower = Limits::new(&LaneAuto::default(), 3, 32);
        assert_eq!(t.law.set_limits(t.now, lower).unwrap().to, 3);
        assert_eq!(t.law.lanes(), 3);
        assert!(!t.law.trying());
    }
}

#[test]
fn the_bounds_go_by_the_gain_that_is_set() {
    let of = |low, gain, value: f64, n| {
        Bounds::of(low, gain)
            .judge(&vec![value.ln_1p(); n])
            .0
            .map(|v| (v, n))
    };
    use Verdict::{Gain, Nothing, Open};
    // 4 against 8: clear after 4 pairs.
    assert_eq!(of(4, 0.1, 0.12, 3), None);
    assert_eq!(of(4, 0.1, 0.12, 4), Some((Gain, 4)));
    assert_eq!(of(4, 0.1, 0.03, 4), Some((Nothing, 4)));
    // Between the two it is open, and stays so.
    assert_eq!(of(4, 0.1, 0.07, 11), None);
    assert_eq!(of(4, 0.1, 0.07, 12), Some((Open, 12)));
    // Another gain, other bounds.
    assert_eq!(of(4, 0.05, 0.07, 4), Some((Gain, 4)));
    assert_eq!(of(4, 0.3, 0.15, 12), Some((Open, 12)));
    assert_eq!(of(4, 0.3, 0.10, 4), Some((Nothing, 4)));
    // 2 against 4: 8 pairs, and 3 % are not nothing.
    assert_eq!(of(2, 0.1, 0.07, 7), None);
    assert_eq!(of(2, 0.1, 0.07, 8), Some((Gain, 8)));
    assert_eq!(of(2, 0.1, 0.01, 8), Some((Nothing, 8)));
    assert_eq!(of(2, 0.1, 0.03, 24), Some((Open, 24)));
    // Pairs that lie far apart say nothing, whatever their median.
    let apart: Vec<f64> = (0..12)
        .map(|i| if i % 2 == 0 { 0.6 } else { -0.3 })
        .collect();
    assert_eq!(Bounds::of(4, 0.1).judge(&apart).0, Some(Open));
    assert_eq!(median(&[]), 0.0);
    assert_eq!(median(&[3.0, 1.0, 2.0]), 2.0);
    assert_eq!(median(&[4.0, 1.0, 2.0, 3.0]), 2.5);
}

#[test]
fn a_steady_line_without_a_limit_per_flow_goes_down_to_two_and_stays() {
    let mut t = Tunnel::new(limits(), Line::new(1));
    assert_eq!((t.law.active(), t.law.last().why), (4, Why::Start));
    t.run(300);
    assert_eq!(t.went(), [2]);
    assert_eq!(t.law.last().why, Why::NoGain);
    // The way back is there, and nothing above it.
    assert_eq!(t.law.wants(), 4);
    t.run(3 * 3600);
    assert_eq!(t.went(), [2]);
    // It looks again less and less often.
    assert!(t.tried < 600, "{} s in trials", t.tried);
    // From 8 it takes a step more.
    let eight = Limits::new(&LaneAuto::default(), 8, 8);
    let mut t = Tunnel::new(eight, Line::new(2));
    t.run(600);
    assert_eq!(t.went(), [4, 2]);
}

#[test]
fn a_limit_per_flow_takes_as_many_lanes_as_help() {
    let throttled = |seed| Line {
        per_flow: 12.0,
        ..Line::new(seed)
    };
    let mut t = Tunnel::new(limits(), throttled(3));
    t.run(420);
    assert_eq!(t.went(), [8]);
    let last = *t.law.last();
    assert_eq!((last.from, last.why), (4, Why::Gain));
    let (gain, pairs) = last.measured.unwrap();
    assert!((0.8..1.2).contains(&gain), "{gain}");
    assert_eq!(pairs, PAIRS.0);
    t.run(3 * 3600);
    assert_eq!(t.went(), [8]);
    // From 2 lanes, at two cores: up to the cores and, as they have room,
    // above them.
    let mut t = Tunnel::new(Limits::new(&LaneAuto::default(), 8, 2), throttled(4));
    assert_eq!(t.law.active(), 2);
    t.run(900);
    assert_eq!(t.went(), [4, 8]);
}

#[test]
fn a_line_that_varies_takes_nothing_for_a_gain_and_finds_a_real_one() {
    let mut changes = 0;
    for seed in 10..16 {
        let cell = |per_flow| Line {
            varies: 0.3,
            per_flow,
            ..Line::new(seed)
        };
        let mut t = Tunnel::new(limits(), cell(f64::INFINITY));
        t.run(2 * 3600);
        assert!(t.law.active() <= 4, "{seed}: {:?}", t.changes);
        changes += t.changes.len();
        let mut t = Tunnel::new(limits(), cell(12.0));
        t.run(2 * 3600);
        assert_eq!(t.went(), [8], "{seed}");
    }
    assert!(changes <= 12, "{changes} changes in 12 hours");
}

#[test]
fn a_few_percent_keep_the_four_lanes() {
    for (seed, varies) in [(20, 0.0), (21, 0.0), (22, 0.15), (23, 0.15), (24, 0.3)] {
        let line = Line {
            more: 0.08,
            varies,
            ..Line::new(seed)
        };
        let mut t = Tunnel::new(limits(), line);
        t.run(2 * 3600);
        assert_eq!(t.law.active(), 4, "{seed}: {:?}", t.changes);
    }
}

#[test]
fn without_a_transfer_that_fills_the_line_nothing_is_tried() {
    // Nothing runs.
    let mut t = Tunnel::new(limits(), Line::new(30));
    t.line.runs = false;
    t.run(3600);
    assert_eq!((t.tried, t.law.test(t.now)), (0, Test::NoLoad));
    // A source far below the line.
    let mut t = Tunnel::new(limits(), Line::new(31));
    t.line.wants = 20.0;
    t.run(3600);
    assert_eq!((t.tried, t.law.trying()), (0, false));
    // Much of it beside the relay, a receiver that takes no more, a send
    // limit, lanes the connections do not use: the same.
    let withs: [fn(&mut Second); 5] = [
        |s| s.relayed = 0.5,
        |s| s.receiver = true,
        |s| s.shaped = true,
        |s| s.spread = 1,
        |s| s.there = 1,
    ];
    for with in withs {
        let mut t = Tunnel::new(limits(), Line::new(32));
        t.with = with;
        t.run(3600);
        assert_eq!((t.tried, t.law.active()), (0, 4));
    }
}

#[test]
fn a_source_slower_than_the_line_still_shows_a_limit_per_flow() {
    // 60 Mbit/s, of which 4 lanes carry 48: with 8 nothing waits any more.
    let line = Line {
        wants: 60.0,
        per_flow: 12.0,
        ..Line::new(40)
    };
    let mut t = Tunnel::new(limits(), line);
    t.run(900);
    assert_eq!(t.went(), [8]);
    let (gain, _) = t.law.last().measured.unwrap();
    assert!((0.15..0.35).contains(&gain), "{gain}");
}

#[test]
fn a_trial_waits_for_the_next_transfer() {
    let mut t = Tunnel::new(limits(), Line::new(50));
    t.run_to_a_trial();
    t.run(45);
    let Test::Running { low, high, pairs } = t.law.test(t.now) else {
        panic!("{:?}", t.law.test(t.now));
    };
    assert_eq!((low, high), (2, 4));
    assert!(pairs >= 3);
    // The transfer ends: the number that holds, at the second bad second.
    t.line.runs = false;
    t.run(3);
    assert_eq!((t.law.lanes(), t.law.active()), (4, 4));
    assert_eq!((t.law.test(t.now), t.law.trying()), (Test::NoLoad, true));
    // The next one goes on with the pairs there are.
    t.run(600);
    t.line.runs = true;
    t.run(5);
    assert_eq!(t.law.test(t.now), Test::Running { low, high, pairs });
    // After half an hour they count no more.
    t.line.runs = false;
    t.run(2000);
    t.line.runs = true;
    t.run(15);
    assert_eq!(
        t.law.test(t.now),
        Test::Running {
            low,
            high,
            pairs: 1
        }
    );
}

#[test]
fn another_part_of_the_daemon_goes_first() {
    let mut t = Tunnel::new(limits(), Line::new(60));
    t.with = |s| s.free = false;
    t.run(600);
    assert_eq!((t.tried, t.law.test(t.now)), (0, Test::Other));
    t.with = |_| {};
    t.run_to_a_trial();
    // It takes the line back in the middle of a block.
    t.with = |s| s.free = false;
    t.run(1);
    assert_eq!((t.law.lanes(), t.law.running()), (4, false));
    // What was compared before stays, and it goes on from there.
    assert!(t.law.trying());
    t.run(600);
    assert_eq!((t.law.running(), t.law.trying()), (false, true));
    t.with = |_| {};
    t.run(10);
    assert!(t.law.running());
}

#[test]
fn a_change_says_what_was_measured() {
    let change = |from, to, why, measured| {
        let at = 0.0;
        let c = Change {
            at,
            from,
            to,
            why,
            measured,
        };
        c.text()
    };
    assert_eq!(
        change(4, 8, Why::Gain, Some((0.234, 6))),
        "8 instead of 4 (they carry 23 % more, by 6 comparisons)"
    );
    assert_eq!(
        change(4, 2, Why::NoGain, Some((0.011, 9))),
        "2 instead of 4 (4 carry 1 % more, by 9 comparisons)"
    );
    assert_eq!(
        change(8, 4, Why::CpuFull, Some((0.02, 4))),
        "4 instead of 8 (a core is full, and 8 carry 2 % more, by 4 comparisons)"
    );
    assert_eq!(
        change(8, 3, Why::Set, None),
        "3 instead of 8 (the settings, or what both ends can)"
    );
}

#[test]
fn a_number_found_holds_for_its_line_and_a_week() {
    let mut file = FoundFile::default();
    file.put("a", 8, "192.0.2.1 198.51.100.1".into(), 1000);
    assert_eq!(
        file.get("a", "192.0.2.1 198.51.100.1", 1000 + 604_799),
        Some(8)
    );
    assert_eq!(
        file.get("a", "192.0.2.1 198.51.100.1", 1000 + 604_800),
        None
    );
    assert_eq!(
        file.get("a", "192.0.2.2 198.51.100.1", 1000),
        None,
        "another line"
    );
    assert_eq!(file.get("b", "192.0.2.1 198.51.100.1", 1000), None);
    let text = serde_json::to_string(&file).unwrap();
    assert_eq!(serde_json::from_str::<FoundFile>(&text).unwrap(), file);
    file.put("b", 2, String::new(), 1000 + 604_800);
    assert_eq!(file.peers.len(), 1, "the old one went");
}

#[test]
fn a_full_core_stops_at_the_cores() {
    let throttled = || Line {
        per_flow: 12.0,
        ..Line::new(70)
    };
    // No step above the cores without room on them, and no lanes for it.
    let mut t = Tunnel::new(limits(), throttled());
    t.with = |s| s.room = false;
    t.run(3600);
    assert_eq!((t.law.active(), t.law.wants()), (4, 4));
    // With room: the lanes are there ahead, then the step.
    t.with = |_| {};
    t.run(1);
    assert_eq!((t.law.active(), t.law.wants()), (4, 8));
    t.run(600);
    assert_eq!(t.law.active(), 8);
    // Full at once, with a gain: they stay.
    t.with = |s| (s.full, s.room) = (true, false);
    t.run(3600);
    assert_eq!(t.went(), [8]);
    // The same without one: back to the cores, and why.
    let mut t = Tunnel::new(limits(), throttled());
    t.run(600);
    assert_eq!(t.law.active(), 8);
    t.line.per_flow = f64::INFINITY;
    t.line.total = 90.0;
    t.with = |s| (s.full, s.room) = (true, false);
    t.run(150);
    assert_eq!(t.went(), [8, 4]);
    assert_eq!(t.law.last().why, Why::CpuFull);
    // Switched off, the cores do not count.
    let mut t = Tunnel::new(set(|s| s.cpu = Some(false)), throttled());
    t.with = |s| (s.full, s.room) = (true, false);
    t.run(600);
    assert_eq!(t.law.active(), 8);
}

#[test]
fn a_core_that_becomes_full_ends_a_trial_of_more_lanes() {
    let line = Line {
        per_flow: 12.0,
        ..Line::new(80)
    };
    let mut t = Tunnel::new(limits(), line);
    for _ in 0..600 {
        if t.law.lanes() == 8 {
            break;
        }
        t.run(1);
    }
    assert_eq!((t.law.lanes(), t.law.active()), (8, 4));
    t.with = |s| (s.full, s.room) = (true, false);
    t.run(1);
    assert_eq!((t.law.lanes(), t.law.trying()), (4, false));
    t.run(60);
    assert_eq!((t.law.lanes(), t.law.test(t.now)), (4, Test::Cores));
}

#[test]
fn it_tests_again_as_often_as_is_set() {
    // Trials that run in the 6 hours after the first result.
    let trials = |limits: Limits| {
        let mut t = Tunnel::new(limits, Line::new(90));
        t.run(600);
        assert_eq!(t.went(), [2]);
        let (mut runs, mut before) = (0, false);
        for _ in 0..6 * 3600 {
            t.run(1);
            runs += u32::from(t.law.trying() && !before);
            before = t.law.trying();
        }
        assert_eq!(t.went(), [2]);
        (runs, t.law.test(t.now))
    };
    // 5, 10, 20, 40 minutes, then each hour.
    let (auto, _) = trials(limits());
    assert!((5..=10).contains(&auto), "{auto}");
    let every = LaneRetest::Every(Duration::from_secs(600));
    let (every, _) = trials(set(|s| s.retest = Some(every)));
    assert!((28..=36).contains(&every), "{every}");
    let never = set(|s| s.retest = Some(LaneRetest::Never));
    assert_eq!(trials(never), (0, Test::Off));
    // ... until the line is another one.
    let mut t = Tunnel::new(never, Line::new(91));
    t.run(600);
    assert_eq!((t.went(), t.law.wants()), (vec![2], 4));
    t.line.per_flow = 12.0;
    t.run(3600);
    assert_eq!(t.went(), [2]);
    t.law.new_line(t.now);
    t.run(900);
    assert_eq!(t.went(), [2, 4, 8]);
}

#[test]
fn a_line_that_becomes_another_one_is_tested_at_once() {
    let mut t = Tunnel::new(limits(), Line::new(100));
    t.run(3 * 3600);
    assert_eq!(t.law.active(), 2);
    let Test::Waiting(left) = t.law.test(t.now) else {
        panic!("{:?}", t.law.test(t.now));
    };
    // A limit per flow begins: not only with the next test.
    t.line.per_flow = 12.0;
    t.run(600);
    assert!(left > 600.0, "{left}");
    assert_eq!(t.law.active(), 8);
}

#[test]
fn other_limits_count_at_once() {
    let mut t = Tunnel::new(limits(), Line::new(110));
    // The other box has more cores than it seemed, and nothing is measured.
    let eight = Limits::new(&LaneAuto::default(), 8, 8);
    let change = t.law.set_limits(t.now, eight).unwrap();
    assert_eq!((change.to, change.why), (8, Why::Start));
    assert_eq!(t.law.set_limits(t.now, eight), None);
    // Once it found a number, that holds within the new ones.
    t.run(900);
    assert_eq!(t.law.active(), 2);
    assert_eq!(t.law.set_limits(t.now, limits()), None);
    assert_eq!(t.law.active(), 2);
    let change = t.law.set_limits(t.now, set(|s| s.min = Some(4))).unwrap();
    assert_eq!((change.from, change.to, change.why), (2, 4, Why::Set));
    // The least: the step up has its lanes ahead.
    assert_eq!(t.law.wants(), 8);
    // One number only: nothing to test.
    let only = set(|s| (s.min, s.max) = (Some(4), Some(4)));
    assert_eq!(t.law.set_limits(t.now, only), None);
    assert_eq!((t.law.test(t.now), t.law.wants()), (Test::Off, 4));
}

#[test]
fn it_starts_with_what_it_found_unless_a_start_is_set() {
    let law = Law::new(limits(), Some(8), 0.0, 1);
    assert_eq!((law.active(), law.last().why), (4, Why::Kept));
    // Not more than both can now.
    let four = Limits::new(&LaneAuto::default(), 4, 4);
    assert_eq!(Law::new(four, Some(8), 0.0, 1).active(), 4);
    let start = set(|s| s.start = Some(LaneStart::Lanes(6)));
    let law = Law::new(start, Some(8), 0.0, 1);
    assert_eq!((law.active(), law.last().why), (6, Why::Start));
}
