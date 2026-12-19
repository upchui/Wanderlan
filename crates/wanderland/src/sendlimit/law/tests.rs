//! The law against paths made up here: a queue that fills and drops, with
//! packets lost by chance, for one or more tunnels.

use super::*;

const MBIT: f64 = 125_000.0;
/// A step of the simulation (s), and those between two questions.
const DT: f64 = 0.005;
const ASK: u32 = 20;

/// How much a tunnel wants to send.
#[derive(Clone, Copy)]
enum Wants {
    /// At this rate, whatever is lost (UDP).
    Steady(f64),
    /// As TCP: more until it loses, then less.
    Tcp,
    /// As one TCP connection that takes no loss at all, and grows slowly.
    Weak,
    /// The same, and it gives way to a queue too.
    Shy,
}

/// The loss in a round trip from which TCP sends less here (the relay's
/// legs take some, as BBR does).
const TCP_TAKES: f64 = 0.04;

struct Sender {
    wants: Wants,
    rate: f64,
    sent: f64,
    got: f64,
    /// What was lost in the last round trip.
    lost: f64,
    round: f64,
    /// What it sends now (bytes/s).
    now: f64,
}

/// A path: its rate (bytes/s), its buffer (bytes), the share it loses
/// whatever the rate.
struct Path {
    rate: f64,
    buffer: f64,
    random: f64,
    /// How long a box is held up at times between its counters and the
    /// question (s): it says so, or not.
    held: (f64, f64),
    /// The tunnel whose packets are dropped first where there is no room
    /// (the bursts), and one with a line of its own behind that.
    first: Option<u8>,
    own: Option<(u8, f64)>,
    /// Nothing gets through until then, and the peers' daemons say nothing
    /// until then (s).
    dead: f64,
    silent: f64,
    queue: f64,
    now: f64,
    seed: u64,
    law: Law<u8>,
    senders: BTreeMap<u8, Sender>,
    answers: VecDeque<(f64, u8, Sample)>,
    n: u32,
    said: Vec<(f64, u8, Said)>,
    /// What every tunnel got through, what was lost, and the longest queue
    /// (s), since [`Path::reset`].
    through: f64,
    dropped: f64,
    longest: f64,
    began: f64,
}

impl Path {
    fn new(rate: f64, buffer: f64, random: f64) -> Self {
        Self {
            rate: rate * MBIT,
            buffer,
            random,
            held: (0.0, 0.0),
            first: None,
            own: None,
            dead: 0.0,
            silent: 0.0,
            queue: 0.0,
            now: 0.0,
            seed: 7,
            law: Law::default(),
            senders: BTreeMap::new(),
            answers: VecDeque::new(),
            n: 0,
            said: Vec::new(),
            through: 0.0,
            dropped: 0.0,
            longest: 0.0,
            began: 0.0,
        }
    }

    fn with(mut self, key: u8, wants: Wants, learned: Option<f64>) -> Self {
        self.begin(key, wants);
        let learned = learned.map(|rate| Learned {
            rate: rate * MBIT,
            loss: 0.0,
            t: 0.0,
        });
        self.law.tunnels.insert(key, Tunnel::new(learned, 0.0));
        self
    }

    fn begin(&mut self, key: u8, wants: Wants) {
        self.senders.insert(
            key,
            Sender {
                wants,
                rate: 2.0 * MBIT,
                sent: 0.0,
                got: 0.0,
                lost: 0.0,
                round: 0.0,
                now: 0.0,
            },
        );
    }

    /// 0 to 1, evenly.
    fn chance(&mut self) -> f64 {
        self.seed = self
            .seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        #[allow(clippy::cast_precision_loss)]
        let v = (self.seed >> 33) as f64 / (1_u64 << 31) as f64;
        v
    }

    fn reset(&mut self) {
        self.through = 0.0;
        self.dropped = 0.0;
        self.longest = 0.0;
        self.began = self.now;
    }

    fn step(&mut self) {
        let keys: Vec<u8> = self.senders.keys().copied().collect();
        self.queue = (self.queue - self.rate * DT).max(0.0);
        let mut offered = Vec::new();
        for k in &keys {
            let limit = self.law.tunnels[k].limit(self.now).unwrap_or(f64::INFINITY);
            let s = self.senders.get_mut(k).unwrap();
            if self.now - s.round >= 0.05 {
                s.round = self.now;
                s.rate = match s.wants {
                    Wants::Steady(rate) => rate * MBIT,
                    Wants::Tcp if s.lost > s.rate * 0.05 * TCP_TAKES => {
                        (s.rate * 0.8).max(5.0 * MBIT)
                    }
                    Wants::Tcp => (s.rate * 1.15).min(limit * 1.2).min(1250.0 * MBIT),
                    Wants::Weak | Wants::Shy if s.lost > s.rate * 0.05 * 0.001 => {
                        (s.rate * 0.7).max(0.5 * MBIT)
                    }
                    Wants::Shy if self.queue > self.buffer * 0.4 => (s.rate * 0.97).max(0.5 * MBIT),
                    Wants::Weak | Wants::Shy => (s.rate + 0.7 * MBIT).min(limit * 1.2),
                };
                s.lost = 0.0;
            }
            offered.push(s.rate.min(limit) * DT);
        }
        let total: f64 = offered.iter().sum();
        let room = (self.buffer - self.queue + self.rate * DT).max(0.0);
        let over = if total > room {
            1.0 - room / total
        } else {
            0.0
        };
        let is_dead = self.now < self.dead;
        // What has no room, of that tunnel first.
        let first = self.first.and_then(|k| keys.iter().position(|x| *x == k));
        let no_room = total * over;
        let of_first = first.map_or(0.0, |i| no_room.min(offered[i]));
        let of_rest = (no_room - of_first) / (total - first.map_or(0.0, |i| offered[i])).max(1e-9);
        for (i, (k, offered)) in keys.iter().zip(offered).enumerate() {
            let mut over = match first {
                Some(first) if first == i => of_first / offered.max(1e-9),
                Some(_) => of_rest,
                None => over,
            };
            if let Some((own, rate)) = self.own
                && own == *k
            {
                over = over.max(1.0 - rate * MBIT * DT / offered.max(1e-9));
            }
            if is_dead {
                over = 1.0;
            }
            let packets = offered / PACKET;
            // (The packets lost by chance, about as they come.)
            let mean = packets * self.random;
            let by_chance = if self.random > 0.0 {
                (mean + (self.chance() - 0.5) * (12.0 * mean).sqrt()).max(0.0) / packets.max(1e-9)
            } else {
                0.0
            };
            let lost = offered * (over + (1.0 - over) * by_chance).min(1.0);
            let s = self.senders.get_mut(k).unwrap();
            s.sent += offered;
            s.got += offered - lost;
            s.lost += lost;
            s.now = offered / DT;
            self.through += offered - lost;
            self.dropped += lost;
        }
        self.queue = (self.queue + total.min(room)).min(self.buffer + self.rate * DT);
        self.longest = self.longest.max(self.queue / self.rate);
        if self.n.is_multiple_of(ASK) {
            for k in &keys {
                // (Lost as any other packet; read a moment early or late.)
                let dead = self.chance() < over || is_dead || self.now < self.silent;
                let t = self.law.tunnels.get_mut(k).unwrap();
                if self.senders[k].now >= 30_000.0 || t.unanswered(self.now) {
                    t.asked(self.senders[k].got, self.now);
                }
                let off = (self.chance() - 0.5) * 0.002;
                let early = (self.chance() - 0.5) * 0.002;
                let (told, untold) = if self.chance() < 0.3 {
                    (self.chance() * self.held.0, self.chance() * self.held.1)
                } else {
                    (0.0, 0.0)
                };
                let s = &self.senders[k];
                if dead || s.now < 30_000.0 {
                    continue;
                }
                let at = self.now + self.queue / self.rate + 0.01;
                let sample = Sample {
                    sent: self.now,
                    tx: (s.sent - s.now * (told + untold)).max(0.0) / 1.02,
                    path: (s.sent - s.now * (told + untold)).max(0.0),
                    read: self.now - told,
                    rx: (s.got + early * self.rate.min(s.now)).max(0.0) / 1.02,
                    came: at + off + 500.0,
                    at: at + off + 500.0,
                };
                self.answers.push_back((at + 0.01, *k, sample));
            }
        }
        while self.answers.front().is_some_and(|(at, ..)| *at <= self.now) {
            let (_, k, sample) = self.answers.pop_front().unwrap();
            let now = self.now;
            self.law.tunnels.get_mut(&k).unwrap().sample(sample, now);
        }
        if self.n % ASK == ASK / 2 {
            let now = self.now;
            for (k, s) in self.law.tick(now) {
                self.said.push((now, k, s));
            }
        }
        self.n += 1;
        self.now += DT;
    }

    fn run(&mut self, secs: f64) {
        let until = self.now + secs;
        while self.now < until {
            self.step();
        }
    }

    /// What got through (Mbit/s), and the share lost, since the reset.
    fn rate(&self) -> f64 {
        self.through / (self.now - self.began) / MBIT
    }

    fn loss(&self) -> f64 {
        self.dropped / (self.through + self.dropped)
    }

    /// The limit of `key` (Mbit/s).
    fn limit(&self, key: u8) -> Option<f64> {
        self.law.tunnels[&key].learned().map(|l| l / MBIT)
    }
}

/// Found within seconds, at most 2 % below what the path carries, and held
/// there with next to no loss: UDP and TCP, a small and a deep buffer.
#[test]
fn the_limit_is_just_below_what_the_path_carries() {
    for (wants, buffer) in [
        (Wants::Steady(120.0), 100e3),
        (Wants::Steady(300.0), 100e3),
        (Wants::Tcp, 100e3),
        (Wants::Tcp, 30e3),
        (Wants::Steady(150.0), 3e6),
        (Wants::Tcp, 3e6),
    ] {
        let mut p = Path::new(100.0, buffer, 0.0).with(1, wants, None);
        p.run(8.0);
        let found = p.limit(1);
        p.reset();
        p.run(120.0);
        println!(
            "buffer {buffer}: found {found:?}, then {:?}: {:.2} Mbit/s, {:.4} % lost, {:?}",
            p.limit(1),
            p.rate(),
            p.loss() * 100.0,
            p.said
        );
        assert!(
            found.is_some_and(|l| (96.0..100.5).contains(&l)),
            "{found:?}"
        );
        assert!(p.rate() > 98.0, "{}", p.rate());
        assert!(p.loss() < 0.001, "{}", p.loss());
    }
}

/// A path that loses 1 % whatever the rate is not limited, nor is one with
/// more.
#[test]
fn loss_by_chance_is_no_limit() {
    for random in [0.003, 0.01, 0.03, 0.1] {
        for wants in [Wants::Steady(50.0), Wants::Tcp] {
            let mut p = Path::new(300.0, 1e6, random).with(1, wants, None);
            p.run(60.0);
            println!(
                "{random}: {:?}, base {}, {:?}",
                p.limit(1),
                p.law.tunnels[&1].loss(),
                p.said
            );
            let sends = p.senders[&1].rate / MBIT;
            assert!(
                p.limit(1).is_none_or(|l| l > (sends * 1.05).min(285.0)),
                "{:?} where it sends {sends}",
                p.limit(1)
            );
        }
    }
}

/// Where the path loses 1 % anyway and carries 100 Mbit/s, the limit is
/// found all the same.
#[test]
fn the_limit_is_found_where_packets_are_lost_by_chance_too() {
    let mut p = Path::new(100.0, 100e3, 0.01).with(1, Wants::Steady(130.0), None);
    p.run(30.0);
    p.reset();
    p.run(120.0);
    println!(
        "{:?} {:.2} {:.4} {:?}",
        p.limit(1),
        p.rate(),
        p.loss(),
        p.said
    );
    assert!(p.limit(1).is_some_and(|l| (94.0..101.0).contains(&l)));
    assert!(p.loss() < 0.015);
}

/// 50, 300, 50 Mbit/s: up within the time of a try and some seconds, down
/// within a few.
#[test]
fn it_follows_the_line() {
    for wants in [Wants::Steady(400.0), Wants::Tcp] {
        let mut p = Path::new(50.0, 100e3, 0.0).with(1, wants, None);
        p.run(60.0);
        assert!(p.limit(1).is_some_and(|l| (48.0..50.5).contains(&l)));
        p.rate = 300.0 * MBIT;
        p.run(90.0);
        println!("up: {:?} {:?}", p.limit(1), p.said);
        assert!(p.limit(1).is_some_and(|l| (288.0..303.0).contains(&l)));
        p.said.clear();
        p.rate = 50.0 * MBIT;
        p.run(5.0);
        println!("down: {:?} {:?}", p.limit(1), p.said);
        assert!(p.limit(1).is_some_and(|l| (46.0..50.5).contains(&l)));
        p.reset();
        p.run(20.0);
        assert!(p.loss() < 0.005, "{}", p.loss());
    }
}

/// What is known from before holds at once, and is corrected where it is
/// no longer so.
#[test]
fn it_begins_with_what_it_learned() {
    let mut p = Path::new(100.0, 100e3, 0.0).with(1, Wants::Steady(150.0), Some(98.0));
    p.run(30.0);
    assert!(p.loss() < 0.002, "{}", p.loss());
    let mut p = Path::new(100.0, 100e3, 0.0).with(1, Wants::Steady(150.0), Some(40.0));
    p.run(30.0);
    println!("{:?} {:?}", p.limit(1), p.said);
    assert!(p.limit(1).is_some_and(|l| l > 96.0));
}

/// Two tunnels on one upload: together below what it carries, about the
/// same to each, and all of it to one when the other goes quiet.
#[test]
fn two_tunnels_share_one_upload() {
    for wants in [Wants::Steady(150.0), Wants::Tcp] {
        let mut p =
            Path::new(100.0, 100e3, 0.0)
                .with(1, wants, None)
                .with(2, Wants::Steady(0.0), None);
        p.run(20.0);
        p.begin(2, wants);
        // (Its counters go on from where they were: from nothing.)
        p.run(60.0);
        let (a, b) = (p.limit(1).unwrap(), p.limit(2).unwrap());
        println!("{a} + {b} = {}: {:?}", a + b, p.said);
        assert!((94.0..101.0).contains(&(a + b)), "{a} + {b}");
        assert!(a / b < 1.5 && b / a < 1.5, "{a}, {b}");
        p.reset();
        p.run(60.0);
        assert!(p.loss() < 0.003, "{}", p.loss());
        assert!(p.rate() > 96.0, "{}", p.rate());
        p.said.clear();
        p.senders.get_mut(&2).unwrap().wants = Wants::Steady(0.0);
        p.run(10.0);
        println!("alone: {:?} {:?}", p.limit(1), p.said);
        assert!(p.limit(1).is_some_and(|l| l > 95.0), "{:?}", p.limit(1));
    }
}

/// Where only the bursts of a new tunnel find no room, the one that was
/// there first gives it some all the same.
#[test]
fn a_new_tunnel_that_loses_alone_gets_its_share() {
    for wants in [Wants::Steady(150.0), Wants::Tcp] {
        let mut p = Path::new(100.0, 100e3, 0.0)
            .with(1, Wants::Steady(150.0), Some(98.0))
            .with(2, Wants::Steady(0.0), None);
        p.first = Some(2);
        p.run(10.0);
        p.begin(2, wants);
        p.run(20.0);
        let (a, b) = (p.limit(1).unwrap(), p.limit(2).unwrap());
        println!("{a} + {b} = {}: {:?}", a + b, p.said);
        assert!((92.0..102.0).contains(&(a + b)), "{a} + {b}");
        assert!(a / b < 1.6 && b / a < 1.6, "{a}, {b}");
    }
}

/// What a new tunnel gets and what is left to the one that lends it are
/// together no more than the path carries, however much of its start went
/// into the buffer: else the loss stays, and they count as apart.
#[test]
fn what_is_lent_is_not_more_than_the_path_has() {
    for buffer in [50e3, 100e3, 200e3, 400e3] {
        for start in [5.0, 12.0, 30.0, 150.0] {
            let mut p = Path::new(99.0, buffer, 0.0)
                .with(1, Wants::Steady(150.0), Some(98.0))
                .with(2, Wants::Steady(0.0), None);
            p.first = Some(2);
            p.run(10.0);
            p.begin(2, Wants::Steady(start));
            let mut lent = None;
            while p.now < 14.0 && lent.is_none() {
                p.run(0.1);
                let l = |k: u8| p.law.tunnels[&k].learned_now().unwrap_or(0.0) / MBIT;
                lent = (l(2) > 0.0).then(|| (l(1), l(2)));
            }
            let (a, b) = lent.expect("a limit");
            println!("{buffer} {start}: {a} + {b} = {}", a + b);
            assert!(a + b < 99.0 && a < 98.0, "{buffer} {start}: {a} + {b}");
            p.begin(2, Wants::Steady(150.0));
            p.run(8.0);
            let (a, b) = (p.limit(1).unwrap(), p.limit(2).unwrap());
            println!("   after 8 s: {a} and {b}: {:?}", p.said);
            assert!(a / b < 1.6 && b / a < 1.6, "{buffer} {start}: {a}, {b}");
        }
    }
}

/// A tunnel that just started, and loses together with the one that was
/// there, or alone: its share within seconds, not twice of what it got
/// through in its first moment. (What it wants is not known yet.)
#[test]
fn a_tunnel_that_just_started_gets_its_share_at_once() {
    for first in [None, Some(2)] {
        for known in [None, Some(49.0)] {
            for wants in [Wants::Steady(150.0), Wants::Tcp] {
                for pause in [10.0, 10.3, 10.7, 13.0] {
                    let mut p = Path::new(99.0, 100e3, 0.0)
                        .with(1, Wants::Steady(150.0), Some(98.0))
                        .with(2, Wants::Steady(0.0), known);
                    p.first = first;
                    p.run(pause);
                    p.begin(2, wants);
                    p.run(4.0);
                    let (a, b) = (p.limit(1).unwrap(), p.limit(2).unwrap());
                    println!("{first:?} {known:?} {pause}: {a} and {b}: {:?}", p.said);
                    assert!(a / b < 1.7 && b / a < 1.7, "{a}, {b}");
                }
            }
        }
    }
}

/// Two tunnels with a transfer each keep about the same for as long as both
/// run: a try of one does not take what the other gives way with.
#[test]
fn two_tunnels_keep_their_shares() {
    for first in [None, Some(1), Some(2)] {
        for (one, two) in [
            (Wants::Weak, Wants::Weak),
            (Wants::Tcp, Wants::Weak),
            (Wants::Steady(150.0), Wants::Weak),
            (Wants::Tcp, Wants::Tcp),
            (Wants::Tcp, Wants::Shy),
            (Wants::Steady(150.0), Wants::Shy),
        ] {
            for pause in [10.0, 10.4, 12.1, 15.3, 17.0] {
                let mut p = Path::new(99.0, 100e3, 0.0).with(1, one, Some(98.0)).with(
                    2,
                    Wants::Steady(0.0),
                    None,
                );
                p.first = first;
                p.run(pause);
                p.begin(2, two);
                p.run(6.0);
                let (a, b) = (p.senders[&1].got, p.senders[&2].got);
                p.run(40.0);
                let a = (p.senders[&1].got - a) / 40.0 / MBIT;
                let b = (p.senders[&2].got - b) / 40.0 / MBIT;
                println!("{first:?} {pause}: {a:.1} and {b:.1}: {:?}", p.said);
                assert!(a + b > 84.0, "{a} + {b}");
                assert!(a / b < 1.5 && b / a < 1.5, "{a}, {b}");
            }
        }
    }
}

/// What the other gives way with to a try is not more of the path.
#[test]
fn a_try_does_not_take_what_the_other_gives_way_with() {
    let mut worst = 0.0_f64;
    for one in [Wants::Steady(150.0), Wants::Tcp] {
        for rate in [94.0, 97.0, 100.0, 103.0] {
            for buffer in [60e3, 100e3, 200e3] {
                let mut p = Path::new(rate, buffer, 0.0).with(1, one, Some(44.9)).with(
                    2,
                    Wants::Shy,
                    Some(44.9),
                );
                p.law.tunnels.get_mut(&1).unwrap().new = true;
                p.first = Some(2);
                for _ in 0..400 {
                    p.run(0.1);
                    worst = worst.max(p.limit(1).unwrap() / rate);
                }
                println!("{rate} {buffer}: {worst:.2} {:?}", p.said);
            }
        }
    }
    assert!(worst < 0.66, "{worst}");
}

/// What one tunnel wants no more the other has some seconds later, and a
/// small steady stream (a call) does not cost the other its rate.
#[test]
fn what_one_leaves_the_other_takes() {
    for wants in [Wants::Steady(3.0), Wants::Steady(0.0), Wants::Steady(30.0)] {
        for one in [Wants::Steady(150.0), Wants::Tcp] {
            let Wants::Steady(rate) = wants else { return };
            let mut p = Path::new(99.0, 100e3, 0.0).with(1, one, Some(98.0)).with(
                2,
                Wants::Steady(0.0),
                None,
            );
            p.run(10.0);
            p.begin(2, Wants::Weak);
            p.run(20.0);
            p.senders.get_mut(&2).unwrap().wants = wants;
            p.run(10.0);
            let a = p.senders[&1].got;
            p.run(60.0);
            let a = (p.senders[&1].got - a) / 60.0 / MBIT;
            println!("beside {rate}: {a:.1}: {:?}", p.said);
            assert!(a > 92.0 - rate, "{a}");
        }
    }
}

/// At a limit so low that a few packets are all of it, the rate seen is
/// coarse: that packets wait says that the tunnel is at it.
#[test]
fn packets_that_wait_say_that_a_tunnel_is_at_its_limit() {
    let mut p = Path::new(100.0, 100e3, 0.0).with(1, Wants::Steady(1.6), Some(2.0));
    p.run(3.0);
    let now = p.now;
    let t = p.law.tunnels.get_mut(&1).unwrap();
    t.waits(0.0);
    assert!(!t.at_limit(now));
    t.waits(0.1);
    assert!(t.at_limit(now));
}

/// One that loses on a slow line of its own takes nothing of the others for
/// longer than it takes to see that.
#[test]
fn a_slow_line_of_one_tunnel_is_not_for_the_others_to_mend() {
    for wants in [Wants::Steady(60.0), Wants::Tcp] {
        let mut p = Path::new(200.0, 200e3, 0.0)
            .with(1, Wants::Steady(150.0), Some(140.0))
            .with(2, Wants::Steady(0.0), None);
        p.own = Some((2, 20.0));
        p.run(10.0);
        p.begin(2, wants);
        p.run(15.0);
        println!("{:?} {:?} {:?}", p.limit(1), p.limit(2), p.said);
        p.reset();
        let before = p.senders[&1].got;
        p.run(60.0);
        let first = (p.senders[&1].got - before) / 60.0 / MBIT;
        println!("{first} {:?} {:?}", p.limit(1), p.limit(2));
        assert!(first > 138.0, "{first}");
        assert!(p.limit(2).is_some_and(|l| (17.0..21.0).contains(&l)));
    }
}

/// A path dead for some seconds leaves the limit as it was.
#[test]
fn a_dead_path_says_nothing() {
    let mut p = Path::new(100.0, 100e3, 0.0).with(1, Wants::Steady(150.0), None);
    p.run(20.0);
    let before = p.limit(1).unwrap();
    p.random = 1.0;
    for _ in 0..600 {
        p.step();
        p.answers.clear();
    }
    p.random = 0.0;
    p.run(3.0);
    let after = p.limit(1).unwrap();
    println!("{before} {after} {:?}", p.said);
    assert!((after / before - 1.0).abs() < 0.04);
}

/// A box that is held up between its counters and the question is not a
/// path that drops: the limit holds all the same, and a line that gets
/// slower is still seen within a few seconds.
#[test]
fn a_box_that_is_held_up_is_not_a_path_that_drops() {
    for (told, untold) in [(0.05, 0.0), (0.0, 0.02), (0.05, 0.02)] {
        let mut p = Path::new(100.0, 100e3, 0.0).with(1, Wants::Steady(300.0), Some(98.0));
        p.held = (told, untold);
        p.run(120.0);
        println!(
            "{told} {untold}: {:?} {:.2} Mbit/s, {:.4} lost, {:?}",
            p.limit(1),
            p.rate(),
            p.loss(),
            p.said
        );
        assert!(p.limit(1).is_some_and(|l| (94.0..101.5).contains(&l)));
        assert!(p.rate() > 95.0 && p.loss() < 0.005);
        p.rate = 50.0 * MBIT;
        p.run(5.0);
        assert!(
            p.limit(1).is_some_and(|l| (45.0..51.5).contains(&l)),
            "{:?}",
            p.limit(1)
        );
    }
}

/// An outage under load: the first seconds after it are gentle, the limit is
/// a little less than before, and what it carries is found again. It is all
/// the same whether the limit was known or the first transfer had only just
/// begun to lose.
#[test]
fn it_starts_gently_after_an_outage() {
    for before in [20.0, 0.45] {
        let mut p = Path::new(100.0, 100e3, 0.0).with(1, Wants::Steady(120.0), None);
        p.run(before);
        p.dead = p.now + 3.0;
        p.run(3.0);
        let now = p.now;
        println!("{before}: back at {:?}", p.law.tunnels[&1].limit(now));
        p.reset();
        for _ in 0..15 {
            p.run(0.1);
            let l = p.law.tunnels[&1].limit(p.now).unwrap() / MBIT;
            assert!((60.0..72.0).contains(&l), "{l} after {}", p.now - now);
        }
        assert!(p.loss() < 1e-6 && p.rate() < 72.0, "{}", p.rate());
        p.run(4.0);
        println!("then {:?} {:?}", p.limit(1), p.said);
        assert!(p.limit(1).is_some_and(|l| (88.0..100.0).contains(&l)));
        p.run(30.0);
        println!("at last {:?}", p.limit(1));
        assert!(p.limit(1).is_some_and(|l| (97.0..101.0).contains(&l)));
    }
}

/// A peer whose daemon starts again says nothing for some seconds while the
/// traffic goes on: no outage. Nor does one limit a tunnel that lost
/// nothing before it and does not know one.
#[test]
fn a_silent_daemon_is_no_outage_and_an_outage_alone_no_limit() {
    let mut p = Path::new(100.0, 100e3, 0.0).with(1, Wants::Steady(120.0), None);
    p.run(20.0);
    let before = p.limit(1).unwrap();
    p.silent = p.now + 5.0;
    p.run(10.0);
    let after = p.limit(1).unwrap();
    assert!((after / before - 1.0).abs() < 0.02, "{before} {after}");

    let mut p = Path::new(100.0, 100e3, 0.0).with(1, Wants::Steady(20.0), None);
    p.run(20.0);
    p.dead = p.now + 3.0;
    p.run(3.0);
    assert!(
        p.law.tunnels[&1]
            .limit(p.now)
            .is_some_and(|l| l < 15.0 * MBIT)
    );
    p.run(6.0);
    println!("{:?}", p.said);
    assert_eq!(p.law.tunnels[&1].limit(p.now), None);
}

/// A flood that begins between two questions: the first limit is what the
/// path carries, not what came in the part of the span it ran.
#[test]
fn the_first_limit_is_not_read_from_the_start_of_a_transfer() {
    for late in 1..10 {
        let mut p = Path::new(100.0, 100e3, 0.0).with(1, Wants::Steady(1.0), None);
        p.run(1.0 + f64::from(late) * 0.01);
        p.begin(1, Wants::Steady(170.0));
        p.senders.get_mut(&1).unwrap().round = -1.0;
        p.run(1.0);
        println!("{late}: {:?}", p.limit(1));
        assert!(p.limit(1).is_some_and(|l| (90.0..101.0).contains(&l)));
    }
}
