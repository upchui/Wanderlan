//! Subflows that BBR holds at a fixed rate.
//!
//! Where a line loses a fifth of what a subflow sends for a few round trips
//! (a start on a disturbed line does), the kernel's BBR takes that for a
//! policer: it sends at the rate that came through then, whatever the line
//! carries since, for 48 round trips (`bbr_lt_bw_max_rtts`), and grows
//! slowly from there. The other lanes send what they have and wait: the
//! connection as a whole goes on once the bytes that lane was given are
//! through, seconds later.
//!
//! The rate BBR paces a subflow with (`tcpi_pacing_rate`) changes with
//! nearly every round trip: in eight of them it tries one with more and one
//! with less, and the best rate of the last ten is measured anew. One that
//! stays the same to the byte while the subflow has data on its way and gets
//! it acknowledged is such a fixed one. (A subflow that has less to send than
//! it may stays in the round with more as long as that lasts, at one rate,
//! too: so data has to wait for the lane.) Then the congestion control of the
//! leg begins anew ([`super::sock::begin_cc`]; the kernel lets it do so only
//! with all its subflows).
//!
//! That only where the subflow lost as much ([`LOST`]) and loses nothing any
//! more ([`CALM`]), in the first seconds of a connection ([`FIRST`]), and a few
//! times at most ([`STARTS`]). A disturbed start leaves a subflow so then, at
//! some 100 kbit/s ([`LOW`]). No other is touched: one that begins anew takes
//! the shortest round trip of the last five minutes for that of now, and has
//! too small a window for 10 s where others keep a queue on the line meanwhile.
//! And on a line that is too full, as with hundreds of uploads or a policer,
//! all lose on: BBR is right to hold a subflow there. Where one alone has a
//! limit of its own, the few new starts are all it costs.
//!
//! A healthy subflow has one rate in six of the eight phases of BBR's cycle,
//! and each takes as long as the shortest round trip of the last 10 s: less
//! than nine smoothed ones in all ([`ROUNDS`]). A disturbed lane has long
//! ones, so the wait is bounded ([`ENOUGH`]), but only as long as BBR goes by
//! the round trip it began with ([`KEEPS`]), that of the free line. Later it
//! may be one with the queue of others, and the phases as long.
//!
//! A look takes a system call that goes through all the subflows. With
//! hundreds of connections at once they would add up to a tenth of what the
//! relay takes, and each connection has little of the line then: from
//! [`MANY`] on the legs share the looks of so many ([`Looked`]).

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

/// How long the legs of a new connection are looked at.
const FIRST: Duration = Duration::from_secs(10);
/// How long BBR goes by the round trip it began with (`bbr_min_rtt_win_sec`).
const KEEPS: Duration = Duration::from_secs(10);
/// How often the congestion control of a leg begins anew at most.
const STARTS: u32 = 3;
/// How often a leg that sends is looked at.
pub const LOOK: Duration = Duration::from_millis(200);
/// Where the relay looks at more legs than so many, it does more rarely, by
/// as much: it never takes more looks a second than for these (160).
const MANY: u32 = 32;
/// A rate is a fixed one from so many round trips on, and from so long on.
/// Within [`KEEPS`] it is one from so long on already, unless even the
/// shortest round trips it had take longer.
const ROUNDS: u32 = 9;
const LEAST: Duration = Duration::from_millis(500);
const ENOUGH: Duration = Duration::from_millis(1200);
/// In so many looks at least something was acknowledged meanwhile, and in so
/// many what waited for the lane takes it so long at that rate, now too.
const MOVED: u32 = 2;
const WAITS: Duration = Duration::from_millis(100);
/// The most a held subflow sends with (bytes a second): 1 Mbit/s. (On a line
/// that carried 1.5 Mbit/s for the first 1.5 s, all the subflows held for
/// longer than that were at 0.1 to 0.8 Mbit/s, and began to be so within 8.4 s.)
const LOW: u64 = 125_000;
/// It was sent again at least one byte for so many that came through since the
/// leg stands. (BBR takes a line for a policer from a fifth on, in two parts
/// of the time one after the other; the held ones of those starts had a quarter
/// to all of it.)
const LOST: u64 = 8;
/// So many bytes came through since something was sent again last: a dozen
/// segments. (In those starts nothing was lost any more from 0.3 s after the
/// rate got fixed on. Of a lane that loses a fifth, one in fifteen gets so far.)
const CALM: u64 = 16_000;
/// After a new start the next one waits so long at least, and the one after
/// that twice as long.
const PAUSE: Duration = Duration::from_millis(500);

/// A subflow at a look.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pace {
    /// Its port at this box and at the other.
    pub ports: (u16, u16),
    /// The rate it is paced with (bytes a second).
    pub rate: u64,
    /// The bytes acknowledged so far, and whether it has some on their way
    /// or to send.
    pub acked: u64,
    pub sends: bool,
    /// The bytes it has and could not send yet.
    pub unsent: u64,
    /// The bytes it sent again so far (about: its segments may be shorter).
    pub again: u64,
    /// Its smoothed round trip, and the shortest it had.
    pub rtt: Duration,
    pub floor: Duration,
}

impl Pace {
    /// Whether data waits for the lane.
    fn waits(&self) -> bool {
        self.unsent as f64 >= self.rate as f64 * WAITS.as_secs_f64()
    }

    /// Whether it lost so much that BBR may take the line for a policer.
    fn lost(&self) -> bool {
        self.again > 0 && self.again.saturating_mul(LOST) >= self.acked
    }

    /// How long its rate stays the same at least until it is a fixed one
    /// (`began`: BBR goes by the round trip it began with).
    fn fixed_after(&self, began: bool) -> Duration {
        let short = ENOUGH.max(self.floor * ROUNDS);
        let long = self.rtt * ROUNDS;
        (if began { long.min(short) } else { long }).max(LEAST)
    }
}

/// A subflow whose rate is the same since `since`.
#[derive(Debug, Clone, Copy)]
struct Same {
    ports: (u16, u16),
    rate: u64,
    since: Instant,
    acked: u64,
    /// The looks that found something acknowledged since, and those that
    /// found data waiting; whether the last one did.
    moved: u32,
    waited: u32,
    waits: bool,
    /// It lost much before that, or meanwhile.
    lost: bool,
    /// What it sent again so far, and what was acknowledged when that last
    /// grew.
    again: u64,
    calm: u64,
}

/// How many legs the workers of the relay look at now: those in their first
/// seconds that send.
#[derive(Debug, Clone, Default)]
pub struct Looked(Arc<AtomicU32>);

impl Looked {
    /// How often each of them is looked at.
    fn every(&self) -> Duration {
        LOOK * self.0.load(Ordering::Relaxed).max(MANY) / MANY
    }
}

/// A leg, and whether it counts among them.
#[derive(Debug)]
struct Among {
    all: Looked,
    counts: bool,
}

impl Among {
    fn set(&mut self, counts: bool) {
        match (self.counts, counts) {
            (false, true) => self.all.0.fetch_add(1, Ordering::Relaxed),
            (true, false) => self.all.0.fetch_sub(1, Ordering::Relaxed),
            _ => return,
        };
        self.counts = counts;
    }
}

impl Drop for Among {
    fn drop(&mut self) {
        self.set(false);
    }
}

/// What a leg's looks found.
#[derive(Debug)]
pub struct Held {
    among: Among,
    /// Until when it is looked at, and until when BBR goes by the round trip
    /// it began with.
    until: Instant,
    keeps: Instant,
    same: Vec<Same>,
    looked: Option<Instant>,
    /// The last new start, and how many there were.
    last: Option<Instant>,
    starts: u32,
    /// At the last look a subflow had something on its way.
    sends: bool,
}

impl Held {
    /// For the leg of a connection that is new at `now`; its congestion
    /// control began at `measured`. `all`: those that are looked at.
    pub fn new(now: Instant, measured: Instant, all: &Looked) -> Self {
        Self {
            among: Among {
                all: all.clone(),
                counts: false,
            },
            until: now + FIRST,
            keeps: measured + KEEPS,
            same: Vec::new(),
            looked: None,
            last: None,
            starts: 0,
            sends: false,
        }
    }

    /// Whether it is to be looked at now. `sent`: something since the last
    /// look. (A leg that did not, and had nothing on its way then, has no
    /// subflow that waits for one.)
    pub fn due(&mut self, now: Instant, sent: bool) -> bool {
        if now >= self.until || self.starts >= STARTS {
            self.sends = false;
            self.among.set(false);
            return false;
        }
        let every = self.among.all.every();
        if (self.looked).is_some_and(|at| now.saturating_duration_since(at) < every) {
            return false;
        }
        let due = sent || self.sends;
        self.among.set(due);
        due
    }

    /// Whether the leg sent at the last look, and is looked at yet.
    pub fn sends(&self) -> bool {
        self.sends
    }

    /// Takes a look: the rate a subflow is held at, where the congestion
    /// control of the leg is to begin anew for it.
    pub fn see(&mut self, now: Instant, paces: &[Pace]) -> Option<u64> {
        self.looked = Some(now);
        self.sends = paces.iter().any(|p| p.sends);
        let before = std::mem::take(&mut self.same);
        for p in paces.iter().filter(|p| p.sends && p.rate > 0) {
            let same = before
                .iter()
                .find(|s| s.ports == p.ports && s.rate == p.rate);
            self.same.push(match same {
                Some(s) => Same {
                    acked: p.acked,
                    moved: s.moved + u32::from(p.acked > s.acked),
                    waited: s.waited + u32::from(p.waits()),
                    waits: p.waits(),
                    lost: s.lost || p.lost(),
                    again: p.again,
                    calm: if p.again > s.again { p.acked } else { s.calm },
                    ..*s
                },
                None => Same {
                    ports: p.ports,
                    rate: p.rate,
                    since: now,
                    acked: p.acked,
                    moved: 0,
                    waited: u32::from(p.waits()),
                    waits: p.waits(),
                    lost: p.lost(),
                    again: p.again,
                    calm: p.acked,
                },
            });
        }
        let began = now < self.keeps;
        let held = self
            .same
            .iter()
            .filter(|s| {
                let pace = paces.iter().find(|p| p.ports == s.ports);
                let least = pace.map_or(ENOUGH, |p| p.fixed_after(began));
                let long = now.saturating_duration_since(s.since) >= least;
                long && s.rate <= LOW
                    && s.lost
                    && s.acked >= s.calm + CALM
                    && s.waits
                    && s.moved.min(s.waited) >= MOVED
            })
            .map(|s| s.rate)
            .min()?;
        let pause = PAUSE * self.starts;
        if self
            .last
            .is_some_and(|at| now.saturating_duration_since(at) < pause)
        {
            return None;
        }
        self.last = Some(now);
        self.keeps = now + KEEPS;
        self.starts += 1;
        self.same.clear();
        Some(held)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RTT: Duration = Duration::from_millis(40);

    fn pace(port: u16, rate: u64, acked: u64) -> Pace {
        Pace {
            ports: (port, 51804),
            rate,
            acked,
            sends: true,
            unsent: 100_000,
            again: 1_000_000,
            rtt: RTT,
            floor: RTT,
        }
    }

    /// The seconds after which a leg begins anew, looked at for `secs`: `at`
    /// gives its subflows by the look.
    fn starts(secs: u64, at: impl FnMut(u32) -> Vec<Pace>) -> Vec<f64> {
        starts_of(0, secs, at)
    }

    /// The same for a leg that stands for `age` seconds.
    fn starts_of(age: u64, secs: u64, mut at: impl FnMut(u32) -> Vec<Pace>) -> Vec<f64> {
        let made = Instant::now();
        let begin = made + Duration::from_secs(age);
        let mut held = Held::new(begin, made, &Looked::default());
        let mut out = Vec::new();
        for i in 0..u32::try_from(secs * 5).unwrap() {
            let now = begin + LOOK * i;
            if !held.due(now, true) {
                assert!(!held.sends());
                continue;
            }
            if held.see(now, &at(i)).is_some() {
                out.push((now - begin).as_secs_f64());
            }
            assert!(!held.due(now + LOOK / 2, true));
        }
        out
    }

    /// A subflow whose rate stays the same while its bytes go on is held:
    /// its leg begins anew within a second, once.
    #[test]
    fn a_subflow_held_at_a_rate_makes_the_leg_begin_anew() {
        let mut fixed = true;
        let got = starts(4, |i| {
            let n = u64::from(i);
            let one = if fixed { 40_000 } else { 40_000 + n };
            fixed &= n < 4;
            vec![
                pace(1, 3_000_000 + n * 7, n * 600_000),
                pace(2, one, n * 8_000),
            ]
        });
        assert_eq!(got.len(), 1, "{got:?}");
        assert!(got[0] <= 1.0, "{got:?}");
    }

    /// A subflow that waits for its timer, that has nothing to send, or
    /// whose rate changes is not.
    #[test]
    fn other_subflows_are_left_alone() {
        let still = |_| vec![pace(1, 40_000, 5_000)];
        let idle = |i| {
            vec![Pace {
                sends: false,
                ..pace(1, 40_000, u64::from(i))
            }]
        };
        let normal = |i: u32| {
            let rate = [100_000, 125_000, 75_000][(i % 5).min(2) as usize];
            vec![pace(1, rate, u64::from(i) * 20_000)]
        };
        // (As recorded, at a sixth of the rate: for seconds in the round with
        // a quarter more, with a segment or two to send now and then.)
        let short = |i: u32| {
            vec![Pace {
                unsent: [0, 1_928, 3_442][i as usize % 3],
                ..pace(1, 123_000, u64::from(i) * 23_000)
            }]
        };
        // (Behind a queue of others: it lost little, and has a rate as low
        // for as long as the round trips are.)
        let healthy = |i: u32| {
            let acked = 100_000 + u64::from(i) * 16_000;
            vec![Pace {
                again: acked / 10,
                ..pace(1, 80_000, acked)
            }]
        };
        // (On a line that is too full: all lose on.)
        let losing = |i: u32| {
            vec![Pace {
                again: 100_000 + u64::from(i / 4) * 1_350,
                ..pace(1, 80_000, 100_000 + u64::from(i) * 4_000)
            }]
        };
        assert_eq!(starts(10, losing), [0.0; 0]);
        assert_eq!(starts(10, healthy), [0.0; 0]);
        assert_eq!(starts(10, short), [0.0; 0]);
        assert_eq!(starts(10, still), [0.0; 0]);
        assert_eq!(starts(10, idle), [0.0; 0]);
        assert_eq!(starts(10, normal), [0.0; 0]);
    }

    /// On a long path a rate is a fixed one only after more round trips than
    /// BBR keeps one. Where only the disturbance makes them long, a lane is
    /// not held for longer than 1.4 s.
    #[test]
    fn a_long_round_trip_takes_longer() {
        let first = |rtt, floor| {
            let lane = |i: u32| {
                vec![Pace {
                    rtt: Duration::from_millis(rtt),
                    floor: Duration::from_millis(floor),
                    ..pace(1, 40_000, u64::from(i) * 8_000)
                }]
            };
            starts(4, lane)[0]
        };
        for (rtt, floor, at) in [
            (100, 100, 0.9..=1.1),
            (100, 40, 0.9..=1.1),
            (160, 40, 1.2..=1.4),
            (400, 40, 1.2..=1.4),
            (160, 160, 1.4..=1.6),
            (400, 160, 1.4..=1.6),
        ] {
            let got = first(rtt, floor);
            assert!(at.contains(&got), "{rtt} ms, at least {floor}: {got}");
        }
    }

    /// BBR goes by the round trip a leg began with for 10 s, also where the
    /// leg waited for its connection meanwhile. After that it may have taken
    /// one with the queue of others: a rate is a fixed one after nine round
    /// trips then, however long they are.
    #[test]
    fn a_leg_that_waited_is_held_to_nine_round_trips_sooner() {
        let lane = |i: u32| {
            vec![Pace {
                rtt: Duration::from_millis(250),
                rate: if i < 10 {
                    60_000 + u64::from(i)
                } else {
                    40_000
                },
                ..pace(1, 0, u64::from(i) * 8_000)
            }]
        };
        let first = |age| starts_of(age, 6, lane)[0];
        assert!((3.2..=3.4).contains(&first(0)), "{}", first(0));
        assert!((3.2..=3.4).contains(&first(6)), "{}", first(6));
        assert!((4.2..=4.4).contains(&first(8)), "{}", first(8));
    }

    /// Where the line really has such a limit it is held again each time: a
    /// few new starts, and none later. A usual limit makes none.
    #[test]
    fn a_limited_lane_begins_anew_three_times() {
        let limited = |rate: u64| {
            move |i: u32| {
                let n = u64::from(i);
                let one = Pace {
                    unsent: 1_000_000,
                    ..pace(1, rate, n * rate / 5)
                };
                vec![one, pace(2, 12_000_000 + n, n * 2_400_000)]
            }
        };
        let got = starts(120, limited(40_000));
        assert_eq!(got.len(), 3, "{got:?}");
        assert!(got[2] <= 4.0, "{got:?}");
        assert_eq!(starts(120, limited(LOW + 1)), [0.0; 0]);
    }

    /// A subflow held in the first 10 s is helped, one later is left to the
    /// kernel: others may keep a queue on the line, and the rate of a healthy
    /// one stays the same for longer than here.
    #[test]
    fn only_the_first_seconds_count() {
        let from = |secs: u32| {
            move |i: u32| {
                let n = u64::from(i);
                let rate = if i < secs * 5 { 60_000 + n } else { 40_000 };
                vec![pace(1, rate, n * 8_000)]
            }
        };
        assert_eq!(starts(60, from(8)).len(), 2);
        assert_eq!(starts(60, from(10)), [0.0; 0]);
    }

    /// Up to [`MANY`] legs each is looked at every 200 ms. More take no more
    /// looks than so many together, each its share, and one that is held is
    /// found yet. Those that rest, that are past their first seconds or that
    /// ended do not count.
    #[test]
    fn many_legs_share_the_looks_of_a_few() {
        const PASS: Duration = Duration::from_millis(100);
        let begin = Instant::now();
        let all = Looked::default();
        let legs = |n: u32| -> Vec<Held> {
            let leg = |_| Held::new(begin, begin, &all);
            (0..n).map(leg).collect()
        };
        // How often each was looked at in its first 10 s, the last one held.
        let looks = |legs: &mut [Held]| {
            let (mut looks, mut anew) = (vec![0u32; legs.len()], None);
            let last = legs.len() - 1;
            for i in 0..100 {
                let (now, n) = (begin + PASS * i, u64::from(i));
                for (at, leg) in legs.iter_mut().enumerate() {
                    if leg.due(now, true) {
                        looks[at] += 1;
                        let rate = if at == last { 40_000 } else { 40_000 + n };
                        let found = leg.see(now, &[pace(1, rate, n * 4_000)]);
                        assert!(found.is_none() || at == last);
                        anew = anew.or(found.map(|_| PASS * i));
                    }
                }
            }
            (looks, anew.expect("the held one is found"))
        };
        let mut few = legs(MANY);
        let (each, anew) = looks(&mut few);
        assert!(each[..31].iter().all(|n| *n == 50), "{each:?}");
        assert!(anew <= Duration::from_secs(1), "{anew:?}");
        drop(few);
        for n in [MANY + 8, 100, 300] {
            let mut many = legs(n);
            let (each, anew) = looks(&mut many);
            // (Beside the first one of each.)
            let most = 50 * MANY;
            assert!(each.iter().sum::<u32>() <= n + most, "{n}: {each:?}");
            // (The held one is done after three new starts.)
            let others = &each[..each.len() - 1];
            let (least, more) = (others.iter().min(), others.iter().max());
            assert!(*least.unwrap() >= 5, "{n}: {each:?}");
            assert_eq!(least, more, "{n}: {each:?}");
            assert!(anew <= Duration::from_secs(6), "{n}: {anew:?}");
            assert!(all.every() > LOOK);
            // Past their first seconds.
            for leg in &mut many {
                assert!(!leg.due(begin + FIRST, true));
            }
            assert_eq!(all.every(), LOOK);
        }
        // At rest after a look, and ended.
        let mut many = legs(300);
        let quiet = Pace {
            sends: false,
            ..pace(1, 40_000, 5_000)
        };
        for leg in &mut many {
            assert!(leg.due(begin, true));
            leg.see(begin, &[quiet]);
        }
        assert!(all.every() > LOOK * 9);
        for leg in &mut many[..150] {
            assert!(!leg.due(begin + LOOK * 10, false));
        }
        assert!(all.every() < LOOK * 5);
        drop(many);
        assert_eq!(all.every(), LOOK);
    }
}
