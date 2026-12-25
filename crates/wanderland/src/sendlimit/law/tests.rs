//! The law against paths made up here: a queue that fills and drops, with
//! packets lost by chance, delayed and out of order, for one or more
//! tunnels.

use super::*;

const MBIT: f64 = 125_000.0;
/// A step of the simulation (s: 27 in a round), and those between two
/// questions.
const DT: f64 = ROUND / 27.0;
const ASK: u32 = 20;
/// A full packet on the path.
const PACKET: f64 = 1500.0;
/// The lanes the packets of a tunnel take.
const LANES: usize = 4;

/// How much a tunnel wants to send.
#[derive(Debug, Clone, Copy)]
enum Wants {
    /// At this rate, whatever is lost (UDP).
    Steady(f64),
    /// As TCP: more until it loses, then less.
    Tcp,
    /// The same from its first packet on, with more than the usual loss in
    /// mind: for that long (s) it sends twice as much with every round trip
    /// that loses nothing, and all of a round trip at once, as far as no
    /// limit spreads it. So it overflows a small buffer long before the path
    /// is full.
    Starts(f64),
    /// The same with nothing in reserve: where the limit is raised it takes
    /// some round trips to grow into it.
    Grows,
    /// As the connections of a relay on a line whose delay moves: around this
    /// rate, for some moments half and for others half more of it, whatever is
    /// lost.
    Swings(f64),
    /// So many connections of the relay, as its BBR sends them: what the path
    /// gives them is measured and tried for more of, loss does not slow them,
    /// but a queue does, as no more than twice of what the least round trip
    /// takes is on the way.
    Relay(usize),
    /// As one TCP connection that takes no loss at all, and grows slowly.
    Weak,
    /// The same, and it gives way to a queue too.
    Shy,
}

/// The loss in a round trip from which TCP sends less here (the relay's
/// legs take some, as BBR does).
const TCP_TAKES: f64 = 0.04;

/// One connection of [`Wants::Relay`].
#[derive(Clone, Default)]
struct Flow {
    /// What is on the way and waits for its time here (bytes).
    inflight: f64,
    waiting: f64,
    /// What was delivered, at each round trip (s, bytes), and the rates that
    /// says.
    delivered: f64,
    marks: VecDeque<(f64, f64)>,
    rates: VecDeque<(f64, f64)>,
    /// The round trips seen (s, s).
    trips: VecDeque<(f64, f64)>,
    /// When the phase began and which one it is; while it starts, the rate at
    /// the last round trip and how often that was no more.
    phase: (f64, usize),
    full: (f64, u32),
    started: bool,
}

impl Flow {
    fn rate(&self) -> f64 {
        let most = self.rates.iter().map(|r| r.1).fold(0.0, f64::max);
        most.max(10.0 * PACKET / 0.05)
    }

    fn least(&self) -> f64 {
        let least = self.trips.iter().map(|r| r.1).fold(f64::INFINITY, f64::min);
        if least.is_finite() { least } else { 0.05 }
    }

    /// What it hands on now.
    fn sends(&mut self, now: f64) -> f64 {
        let trip = self.least();
        if now - self.phase.0 >= trip {
            let phase = if self.started {
                (self.phase.1 + 1) % 8
            } else {
                0
            };
            self.phase = (now, phase);
            let (at, had) = self.marks.back().copied().unwrap_or((now - trip, 0.0));
            self.rates
                .push_back((now, (self.delivered - had) / (now - at).max(1e-3)));
            self.marks.push_back((now, self.delivered));
            while self.rates.len() > 10 {
                self.rates.pop_front();
                self.marks.pop_front();
            }
            while self.trips.front().is_some_and(|f| now - f.0 > 10.0) {
                self.trips.pop_front();
            }
            if !self.started {
                let rate = self.rate();
                self.full = if rate > self.full.0 * 1.25 {
                    (rate, 0)
                } else {
                    (self.full.0, self.full.1 + 1)
                };
                self.started = self.full.1 >= 3;
            }
        }
        let (pace, window) = match (self.started, self.phase.1) {
            (false, _) => (2.89, 2.89),
            (true, 0) => (1.25, 2.0),
            (true, 1) => (0.75, 2.0),
            (true, _) => (1.0, 2.0),
        };
        let room = window * self.rate() * trip + 4.0 * PACKET - self.inflight;
        let now = (pace * self.rate() * DT).min(room.max(0.0));
        self.inflight += now;
        self.waiting += now;
        now
    }
}

/// What a connection of [`Wants::Relay`] hears: of whom, which one, what left,
/// what of it arrived, how long that took.
type Ack = (u8, usize, f64, f64, f64);

struct Sender {
    wants: Wants,
    flows: Vec<Flow>,
    rate: f64,
    sent: f64,
    got: f64,
    /// What was lost in the last round trip.
    lost: f64,
    round: f64,
    /// What it sends now (bytes/s).
    now: f64,
    /// Until when it begins, and what is left to send of this round trip.
    fresh: f64,
    left_over: f64,
    part: f64,
    /// How long its packets wait for their time here (s).
    wait: f64,
    /// What left and arrived of the rounds of each number.
    left: [Left; limit::ROUNDS],
    arrived: [f64; limit::ROUNDS],
}

/// How a path delays beyond its queue: it varies from 0 to `sway` (s) for
/// all of it and up to `lanes` more for each lane, and where `passes` a
/// question takes less than the packets around it.
#[derive(Clone, Copy, Default)]
struct Delays {
    sway: f64,
    lanes: f64,
    passes: bool,
}

/// A delay that moves from one value to the next.
#[derive(Clone, Copy, Default)]
struct Moves {
    from: (f64, f64),
    to: (f64, f64),
}

impl Moves {
    fn at(&self, now: f64) -> f64 {
        let on = ((now - self.from.0) / (self.to.0 - self.from.0).max(1e-9)).clamp(0.0, 1.0);
        self.from.1 + (self.to.1 - self.from.1) * on
    }
}

/// A path: its rate (bytes/s), its buffer (bytes), the share it loses
/// whatever the rate.
struct Path {
    rate: f64,
    buffer: f64,
    random: f64,
    /// Whole packets are lost by chance, not about as many: that says something where
    /// few are sent. And what is left of the packet that leaves now, and whether it
    /// is one of those.
    whole: bool,
    packet: (f64, bool),
    /// How long a box is held up at times between its counters and the
    /// question (s): it says so, or not.
    held: (f64, f64),
    /// The tunnel whose packets are dropped first where there is no room
    /// (the bursts), and one with a line of its own behind that.
    first: Option<u8>,
    own: Option<(u8, f64)>,
    /// The tunnel whose peer says that up to twice this share of what arrived
    /// was lost, at random and whatever it sends.
    lies: Option<(u8, f64)>,
    /// Nothing gets through until then, and the peers' daemons say nothing
    /// until then (s).
    dead: f64,
    silent: f64,
    /// How it delays, what that is now for all and for each lane, and a lane
    /// that holds its packets until then (s).
    delays: Delays,
    delay: [Moves; LANES + 1],
    stuck: f64,
    /// It loses this share for a tenth of a second, this often (s).
    bursts: (f64, f64),
    /// The packets are that much longer on the way than a question, always (s).
    longer: f64,
    /// What every tunnel gets from its peer besides the answers (bytes/s), and
    /// what it got of that.
    gets: f64,
    came: f64,
    /// How large its packets are (bytes).
    size: f64,
    /// A round trip of the senders (s), and a limit that is not learned.
    trip: f64,
    fixed: Option<f64>,
    queue: f64,
    now: f64,
    seed: u64,
    law: Law<u8>,
    senders: BTreeMap<u8, Sender>,
    /// The packets on the way, by when they arrive (ns, and a number): of
    /// whom, of which number, how many.
    coming: BTreeMap<(u64, u64), (u8, usize, f64)>,
    /// What the connections of [`Wants::Relay`] hear, by when.
    acks: BTreeMap<(u64, u64), Ack>,
    asked: Vec<(f64, u8, Sample)>,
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
            whole: false,
            packet: (0.0, false),
            held: (0.0, 0.0),
            first: None,
            own: None,
            lies: None,
            dead: 0.0,
            silent: 0.0,
            delays: Delays::default(),
            delay: [Moves::default(); LANES + 1],
            stuck: 0.0,
            bursts: (0.0, 1.0),
            longer: 0.0,
            gets: 0.0,
            came: 0.0,
            size: PACKET,
            trip: 0.05,
            fixed: None,
            queue: 0.0,
            now: 0.0,
            seed: 7,
            law: Law::default(),
            senders: BTreeMap::new(),
            coming: BTreeMap::new(),
            acks: BTreeMap::new(),
            asked: Vec::new(),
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
            firm: 0.0,
            loss: 0.0,
            t: 0.0,
        });
        self.law.tunnels.insert(key, Tunnel::new(learned, 0.0));
        self
    }

    /// (Its counters go on.)
    fn begin(&mut self, key: u8, wants: Wants) {
        let rate = 2.0 * MBIT;
        let s = self.senders.entry(key).or_insert(Sender {
            wants,
            flows: Vec::new(),
            rate,
            sent: 0.0,
            got: 0.0,
            lost: 0.0,
            round: 0.0,
            now: 0.0,
            fresh: 0.0,
            left_over: 0.0,
            part: 1.0,
            wait: 0.0,
            left: [Left::default(); limit::ROUNDS],
            arrived: [0.0; limit::ROUNDS],
        });
        (s.wants, s.rate, s.lost) = (wants, rate, 0.0);
        s.flows.clear();
        s.wait = 0.0;
        self.acks.retain(|_, a| a.0 != key);
        if let Some(t) = self.law.tunnels.get_mut(&key) {
            t.waits(0.0);
        }
        if let Wants::Starts(secs) = wants {
            s.fresh = self.now + secs;
        }
        if let Wants::Relay(n) = wants {
            s.flows = vec![Flow::default(); n];
        }
    }

    fn delayed(mut self, delays: Delays) -> Self {
        self.delays = delays;
        self
    }

    /// The round that runs, and the place of its number.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    fn round(&self) -> (u64, usize) {
        let n = (self.now / ROUND) as u64;
        (n, usize::try_from(n % NUMBERS).unwrap())
    }

    /// The delays go on to their next values.
    fn sways(&mut self) {
        for i in 0..=LANES {
            if self.now < self.delay[i].to.0 {
                continue;
            }
            let most = if i == LANES {
                self.delays.sway
            } else {
                self.delays.lanes
            };
            // (Mostly little, at times much of it.)
            let next = self.chance().powi(2) * most;
            let takes = 0.05 + self.chance() * 0.25;
            self.delay[i] = Moves {
                from: (self.now, self.delay[i].to.1),
                to: (self.now + takes, next),
            };
        }
    }

    /// What arrived until `t`.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    fn arrive(&mut self, t: f64) {
        while let Some(first) = self.coming.first_entry() {
            if first.key().0 > (t * 1e9) as u64 {
                break;
            }
            let (k, at, mut packets) = first.remove();
            if let Some((liar, share)) = self.lies
                && liar == k
            {
                packets *= 1.0 - share * 2.0 * self.chance();
            }
            self.senders.get_mut(&k).unwrap().arrived[at] += packets;
        }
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

    /// What is lost by chance of so many packets, each of them all or not at all (one
    /// may take some steps to leave).
    fn lost_whole(&mut self, packets: f64) -> f64 {
        let (mut left, mut lost) = (packets, 0.0);
        while left > 1e-12 {
            if self.packet.0 <= 1e-12 {
                self.packet = (1.0, self.chance() < self.random);
            }
            let now = left.min(self.packet.0);
            if self.packet.1 {
                lost += now;
            }
            left -= now;
            self.packet.0 -= now;
        }
        lost
    }

    fn reset(&mut self) {
        self.through = 0.0;
        self.dropped = 0.0;
        self.longest = 0.0;
        self.began = self.now;
    }

    fn step(&mut self) {
        let keys: Vec<u8> = self.senders.keys().copied().collect();
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        while let Some(first) = self
            .acks
            .first_entry()
            .filter(|f| f.key().0 <= (self.now * 1e9) as u64)
        {
            let (k, i, sent, got, trip) = first.remove();
            let f = &mut self.senders.get_mut(&k).unwrap().flows[i];
            f.inflight -= sent;
            f.delivered += got;
            f.trips.push_back((self.now, trip));
        }
        self.queue = (self.queue - self.rate * DT).max(0.0);
        let mut offered = Vec::new();
        for k in &keys {
            let limit = self
                .fixed
                .or(self.law.tunnels[k].limit(self.now))
                .unwrap_or(f64::INFINITY);
            let s = self.senders.get_mut(k).unwrap();
            if self.now - s.round >= self.trip {
                s.round = self.now;
                // (A pause of it, or a burst, takes some round trips.)
                let part = if let Wants::Swings(_) = s.wants {
                    self.seed = self
                        .seed
                        .wrapping_mul(6_364_136_223_846_793_005)
                        .wrapping_add(1_442_695_040_888_963_407);
                    let v = ((self.seed >> 33) % 1000) as f64 / 1000.0;
                    if v < 0.3 { 0.5 + v / 0.3 } else { s.part }
                } else {
                    1.0
                };
                s.part = part;
                let usual = if let Wants::Starts(_) = s.wants {
                    self.random * 1.5
                } else {
                    0.0
                };
                let much = s.lost > s.rate * self.trip * (TCP_TAKES + usual);
                s.rate = match s.wants {
                    Wants::Steady(rate) => rate * MBIT,
                    Wants::Relay(_) => s.rate,
                    Wants::Swings(rate) => (rate * part * MBIT).min(limit * 1.02),
                    Wants::Tcp | Wants::Starts(_) | Wants::Grows if much => {
                        (s.rate * 0.8).max(5.0 * MBIT)
                    }
                    Wants::Grows => (s.rate * 1.06).min(limit * 1.02).min(1250.0 * MBIT),
                    Wants::Starts(_) if self.now < s.fresh => {
                        (s.rate * 2.0).min(limit * 1.2).min(1250.0 * MBIT)
                    }
                    Wants::Tcp | Wants::Starts(_) => {
                        (s.rate * 1.15).min(limit * 1.2).min(1250.0 * MBIT)
                    }
                    Wants::Weak | Wants::Shy if s.lost > s.rate * self.trip * 0.001 => {
                        (s.rate * 0.7).max(0.5 * MBIT)
                    }
                    Wants::Shy if self.queue > self.buffer * 0.4 => (s.rate * 0.97).max(0.5 * MBIT),
                    Wants::Weak | Wants::Shy => (s.rate + 0.7 * MBIT).min(limit * 1.2),
                };
                s.lost = 0.0;
                s.left_over = s.rate * self.trip;
            }
            if let Wants::Relay(_) = s.wants {
                for f in &mut s.flows {
                    f.sends(self.now);
                }
                let waits: f64 = s.flows.iter().map(|f| f.waiting).sum();
                let now = waits.min(limit * DT);
                // (What waits here waits about this long.)
                let wait = if limit.is_finite() {
                    (waits - now) / limit
                } else {
                    0.0
                };
                self.law.tunnels.get_mut(k).unwrap().waits(wait);
                s.wait = wait;
                offered.push(now);
                continue;
            }
            offered.push(if self.now < s.fresh {
                let now = s.left_over.min(limit.min(1250.0 * MBIT) * DT);
                s.left_over -= now;
                now
            } else {
                s.rate.min(limit) * DT
            });
        }
        let total: f64 = offered.iter().sum();
        let room = (self.buffer - self.queue + self.rate * DT).max(0.0);
        let over = if total > room {
            1.0 - room / total
        } else {
            0.0
        };
        let is_dead = self.now < self.dead;
        if !is_dead {
            self.came += self.gets * DT;
        }
        let in_burst = self.now % self.bursts.1 < 0.1;
        self.sways();
        let (_, number) = self.round();
        let sway = self.delay[LANES].at(self.now);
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
            let packets = offered / self.size;
            // (The packets lost by chance, about as they come.)
            let mean = packets * self.random;
            let by_chance = if self.whole && self.random > 0.0 {
                self.lost_whole(packets) / packets.max(1e-9)
            } else if self.random > 0.0 {
                (mean + (self.chance() - 0.5) * (12.0 * mean).sqrt()).max(0.0) / packets.max(1e-9)
            } else {
                0.0
            };
            let by_chance = if in_burst {
                by_chance.max(self.bursts.0)
            } else {
                by_chance
            };
            let lost = offered * (over + (1.0 - over) * by_chance).min(1.0);
            for lane in 0..LANES {
                let takes = self.queue / self.rate + 0.01 + sway + self.longer;
                let takes = takes + self.delay[lane].at(self.now);
                let at = if lane == 1 {
                    (self.now + takes).max(self.stuck)
                } else {
                    self.now + takes
                };
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let at = (
                    (at * 1e9) as u64,
                    u64::from(self.n) * 64 + u64::from(*k) * 8 + lane as u64,
                );
                #[allow(clippy::cast_precision_loss)]
                let packets = (offered - lost) / self.size / LANES as f64;
                self.coming.insert(at, (*k, number, packets));
            }
            let takes = self.queue / self.rate + 0.02 + sway + self.delay[0].at(self.now);
            let s = self.senders.get_mut(k).unwrap();
            let waits: f64 = s.flows.iter().map(|f| f.waiting).sum();
            for (i, f) in s.flows.iter_mut().enumerate() {
                let sent = offered * f.waiting / waits.max(1e-9);
                f.waiting = (f.waiting - sent).max(0.0);
                // (What is lost is sent again, and no longer on the way.)
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let at = ((self.now + takes) * 1e9) as u64;
                let share = lost / offered.max(1e-9);
                self.acks.insert(
                    (at, u64::from(self.n) * 256 + u64::from(*k) * 64 + i as u64),
                    (*k, i, sent, sent * (1.0 - share), takes + s.wait),
                );
            }
            s.left[number].packets += packets;
            s.left[number].bytes += offered;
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
                let asks = self.senders[k].now >= 30_000.0 || t.unanswered(self.now);
                if asks {
                    t.asked(self.senders[k].got + self.came, self.now);
                }
                let off = (self.chance() - 0.5) * 0.002;
                let (told, untold) = if self.chance() < 0.3 {
                    (self.chance() * self.held.0, self.chance() * self.held.1)
                } else {
                    (0.0, 0.0)
                };
                let s = &self.senders[k];
                if dead || !asks {
                    continue;
                }
                let takes = if self.delays.passes {
                    0.01 + sway * 0.2
                } else {
                    0.01 + sway + self.queue / self.rate
                };
                let at = self.now + takes;
                let sample = Sample {
                    sent: self.now,
                    path: (s.sent - s.now * (told + untold)).max(0.0),
                    read: self.now - told,
                    gone: (s.sent - s.now * (told + untold)).max(0.0),
                    came: at + off + 500.0,
                    at: at + off + 500.0,
                    ..Sample::default()
                };
                self.asked.push((at, *k, sample));
            }
        }
        // What the peer had when a question came to it, and what had left
        // when its answer is here.
        self.asked.sort_by(|a, b| a.0.total_cmp(&b.0));
        while self.asked.first().is_some_and(|(at, ..)| *at <= self.now) {
            let (at, k, mut sample) = self.asked.remove(0);
            self.arrive(at);
            sample.got = self.senders[&k].arrived;
            self.answers.push_back((at + 0.01, k, sample));
        }
        self.arrive(self.now);
        while self.answers.front().is_some_and(|(at, ..)| *at <= self.now) {
            let (_, k, mut sample) = self.answers.pop_front().unwrap();
            let now = self.now;
            sample.left = self.senders[&k].left;
            sample.round = self.round().0;
            self.law.tunnels.get_mut(&k).unwrap().sample(sample, now);
        }
        if self.n % ASK == ASK / 2 {
            let now = self.now;
            for (k, s) in self.law.tick(now) {
                self.said.push((now, k, s));
            }
            self.trace();
        }
        self.n += 1;
        self.now += DT;
    }

    /// What each tunnel is at, where `TRACE` says from when to when (s).
    fn trace(&self) {
        let Ok(span) = std::env::var("TRACE") else {
            return;
        };
        let (from, to) = span.split_once('-').unwrap();
        if !(from.parse().unwrap()..to.parse().unwrap()).contains(&self.now) {
            return;
        }
        for (k, t) in &self.law.tunnels {
            let lost = t.lost();
            let shares: Vec<String> = lost
                .iter()
                .rev()
                .take(8)
                .map(|r| format!("{:.1}", r.lost() / r.packets * 100.0))
                .collect();
            println!(
                "{:.2} {k}: {:?} limit {:.1} since {:.2} next {:.2} sends {:.1} gets {:.1} queue {:.0} ms own {:?} lost {}",
                self.now,
                t.state,
                t.limit.unwrap_or(0.0) / MBIT,
                t.since,
                t.next,
                t.sending(self.now) / MBIT,
                t.arrived_lately(0.0).unwrap_or(0.0) / MBIT,
                t.queue(self.now - 0.3, self.now).unwrap_or(0.0) * 1e3,
                t.own,
                shares.join(" ")
            );
        }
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
        assert!(p.loss() < 0.002, "{}", p.loss());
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
        assert!(p.limit(1).is_some_and(|l| (46.0..51.5).contains(&l)));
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
    assert!(p.loss() < 0.003, "{}", p.loss());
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
            assert!(a + b < 100.0 && a < 98.0, "{buffer} {start}: {a} + {b}");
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
                    p.run(5.0);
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
    let mut worst = (1.0_f64, 0.0);
    let mut uneven = 0;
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
                let ratio = (a / b).max(b / a);
                uneven += u32::from(ratio > 1.5);
                worst = (worst.0.max(ratio), a + b);
            }
        }
    }
    println!("worst {worst:?}, {uneven} of 90 over 1.5");
    assert!(worst.0 < 1.9 && uneven <= 4, "{worst:?}, {uneven}");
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
    assert!(worst < 0.68, "{worst}");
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

/// A tunnel whose peer says that it loses, whatever it sends, gets some of
/// another's limit for as long as its check takes, and no longer: where the
/// check ends with the loss at any rate, the other has its limit back.
#[test]
fn what_is_lent_for_a_loss_at_any_rate_is_given_back() {
    let mut checked = 0;
    for (on, off) in [(300.0, 0.0), (4.0, 16.0), (8.0, 30.0)] {
        for share in [0.01, 0.03] {
            let mut p = Path::new(100.0, 100e3, 0.0)
                .with(1, Wants::Steady(150.0), Some(98.0))
                .with(2, Wants::Steady(0.0), None);
            p.run(10.0);
            p.begin(2, Wants::Steady(15.0));
            p.run(10.0);
            let (from, got) = (p.now, p.senders[&1].got);
            while p.now < from + 300.0 {
                p.lies = ((p.now - from) % (on + off) < on).then_some((2, share));
                let lent = p.law.lent.clone();
                let n = p.said.len();
                // (One look of the law.)
                for _ in 0..ASK {
                    p.step();
                }
                let random = p.said[n..]
                    .iter()
                    .any(|(_, k, s)| *k == 2 && matches!(s, Said::Random { .. }));
                if let Some(lent) = lent.filter(|l| l.to == 2 && random) {
                    checked += 1;
                    let now = p.law.tunnels[&1].limit;
                    println!(
                        "{on} {share} at {:.1}: had {:?}, has {now:?}",
                        p.now, lent.had
                    );
                    assert_eq!(now, lent.had, "{on} {share} at {:.1}: {:?}", p.now, p.said);
                }
            }
            let a = (p.senders[&1].got - got) / 300.0 / MBIT;
            println!("{on} {share}: {a:.1} Mbit/s beside it");
            assert!(a > 82.0, "{on} {share}: {a}");
        }
    }
    assert!(checked > 0);
}

/// What another tunnel loses anyway, or its peer says it loses, is not what
/// it gave way to a try with: the try goes on.
#[test]
fn what_another_loses_anyway_does_not_end_a_try() {
    for (b, fair) in [(15.0, 84.0), (30.0, 68.5)] {
        for share in [0.0, 0.05, 0.1] {
            let mut p = Path::new(100.0, 100e3, 0.0)
                .with(1, Wants::Steady(150.0), Some(98.0))
                .with(2, Wants::Steady(0.0), None);
            p.lies = Some((2, share));
            p.run(10.0);
            p.begin(2, Wants::Steady(b));
            p.run(30.0);
            let got = p.senders[&1].got;
            p.run(120.0);
            let a = (p.senders[&1].got - got) / 120.0 / MBIT;
            println!(
                "beside {b} that says it loses {share}: {a:.1} Mbit/s: {:?}",
                p.limit(1)
            );
            assert!(a > fair * 0.93, "{b} {share}: {a}");
        }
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
        p.asked.clear();
    }
    p.random = 0.0;
    p.run(3.0);
    let after = p.limit(1).unwrap();
    println!("{before} {after} {:?}", p.said);
    assert!((after / before - 1.0).abs() < 0.04);
}

/// The ACKs of an upload the other way are far less than the path carries: what
/// a mobile cell loses of them for a moment, however much, is no limit, and the
/// next transfer has its rate at once.
#[test]
fn what_is_lost_far_below_the_known_rate_is_no_limit() {
    for (rate, share, secs) in [
        (2.2, 0.53, 1.0),
        (4.0, 0.3, 0.6),
        (5.0, 0.14, 2.0),
        (5.0, 0.6, 4.0),
        (20.0, 0.1, 1.5),
        (40.0, 0.05, 3.0),
    ] {
        for learned in [None, Some(98.0)] {
            // (Nothing learned: a transfer before it found the limit.)
            let begins = Wants::Steady(if learned.is_some() { rate } else { 150.0 });
            let mut p = Path::new(100.0, 100e3, 0.0).with(1, begins, learned);
            p.run(20.0);
            p.begin(1, Wants::Steady(rate));
            p.run(10.0);
            let before = p.limit(1).unwrap();
            for _ in 0..3 {
                p.random = share;
                p.run(secs);
                p.random = 0.0;
                p.run(7.0);
                let after = p.limit(1).unwrap();
                let what = format!("{rate} {share} {secs} {learned:?}: {before} {after}");
                assert!(after > before * 0.97, "{what}: {:?}", p.said);
            }
            p.begin(1, Wants::Relay(4));
            p.run(2.0);
            p.reset();
            p.run(5.0);
            assert!(p.rate() > 90.0, "{rate} {share} {secs}: {}", p.rate());
        }
    }
}

/// Nothing is known yet, and the first traffic is an upload the other way: what
/// is lost of its ACKs, or an outage, makes no first limit, and the first
/// transfer this way finds it as ever.
#[test]
fn the_acks_of_an_upload_make_no_first_limit() {
    for (rate, share, secs) in [(2.2, 0.53, 1.0), (4.0, 0.3, 0.6), (4.0, 0.14, 3.0)] {
        for outage in [false, true] {
            let mut p = Path::new(100.0, 100e3, 0.0).with(1, Wants::Steady(rate), None);
            p.gets = 60.0 * MBIT;
            p.run(10.0);
            for _ in 0..3 {
                p.random = share;
                p.run(secs);
                p.random = 0.0;
                if outage {
                    p.dead = p.now + 2.0;
                }
                p.run(9.0);
                assert_eq!(p.limit(1), None, "{rate} {share} {secs}: {:?}", p.said);
            }
            p.gets = 0.0;
            p.begin(1, Wants::Relay(4));
            p.run(10.0);
            p.reset();
            p.run(10.0);
            let limit = p.limit(1);
            assert!(
                p.rate() > 90.0,
                "{rate} {share} {secs}: {} {limit:?}",
                p.rate()
            );
        }
    }
}

/// The ACKs of a long upload lose a little all the time: that is no limit however
/// long it lasts, and the next transfer has its rate at once.
#[test]
fn a_little_that_acks_lose_for_long_is_no_limit() {
    for share in [0.01, 0.015, 0.025, 0.045, 0.07] {
        for seed in 1..=4 {
            for learned in [Some(95.0), None] {
                let mut p = Path::new(100.0, 300e3, 0.0).with(1, Wants::Steady(2.4), learned);
                p.seed = seed * 77;
                (p.size, p.gets) = (130.0, 60.0 * MBIT);
                p.run(5.0);
                p.random = share;
                for n in 0..30 {
                    p.run(1.0);
                    // (What it goes by, too, and not only what is known.)
                    let limit = p.law.tunnels[&1].limit(p.now).map(|l| l / MBIT);
                    let limit = limit.filter(|_| n > 2).or_else(|| p.limit(1));
                    let what = format!("{share} {seed} {learned:?}: {limit:?} {:?}", p.said);
                    assert!(limit.is_none_or(|l| l > 90.0), "{what}");
                    assert_eq!(limit.is_some(), learned.is_some(), "{what}");
                }
                (p.random, p.size, p.gets) = (0.0, PACKET, 0.0);
                p.begin(1, Wants::Relay(1));
                p.run(if learned.is_some() { 2.0 } else { 10.0 });
                p.reset();
                p.run(5.0);
                assert!(p.rate() > 85.0, "{share} {seed}: {} {:?}", p.rate(), p.said);
            }
        }
    }
}

/// A path that carries less than the ACKs of an upload take loses much of them:
/// that still says so.
#[test]
fn a_path_that_carries_less_than_the_acks_is_found() {
    for rate in [1.2, 1.8] {
        for buffer in [15e3, 100e3] {
            let mut p = Path::new(100.0, buffer, 0.0).with(1, Wants::Steady(2.4), Some(95.0));
            (p.size, p.gets) = (130.0, 60.0 * MBIT);
            p.run(10.0);
            p.rate = rate * MBIT;
            p.run(LASTS + 6.0);
            let limit = p.limit(1).unwrap();
            assert!(limit < rate * 1.15, "{rate} {buffer}: {limit} {:?}", p.said);
            let base = p.law.tunnels[&1].base;
            assert!(base < 0.002, "{rate} {buffer}: {base} {:?}", p.said);
        }
    }
}

/// The limit is known, and a download runs until now.
fn after_a_download(buffer: f64, seed: u32) -> Path {
    let mut p = Path::new(100.0, buffer, 0.0).with(1, Wants::Steady(0.4), None);
    p = p.delayed(Delays {
        sway: 0.015,
        lanes: 0.004,
        passes: seed.is_multiple_of(2),
    });
    let learned = Learned {
        rate: 95.0 * MBIT,
        firm: 95.0 * MBIT,
        loss: 0.0,
        t: 0.0,
    };
    p.law.tunnels.insert(1, Tunnel::new(Some(learned), 0.0));
    p.seed = u64::from(seed) * 77;
    p.whole = true;
    p.run(2.0 + f64::from(seed) * 0.21);
    p.begin(1, Wants::Relay(4));
    p.run(4.0 + f64::from(seed) * 0.13);
    p
}

/// The same where the upload begins right after a download, or a moment later: what
/// its ACKs lose is no loss at the rate of the download, nor at that of a try that
/// lost in it. (It was, for 2.5 s: in 745 of 2,400 of these the limit fell below 20
/// Mbit/s, down to 2.)
#[test]
fn what_acks_lose_right_after_a_download_is_no_limit() {
    let mut bad = Vec::new();
    let mut of = 0;
    for share in [0.011, 0.02, 0.035, 0.06] {
        for pause in [0.0, 0.2, 0.5, 1.0] {
            for buffer in [300e3, 1.2e6] {
                for seed in 1..=8 {
                    let mut p = after_a_download(buffer, seed);
                    if pause > 0.0 {
                        p.begin(1, Wants::Steady(0.4));
                        p.run(pause);
                    }
                    p.begin(1, Wants::Steady(3.0));
                    (p.size, p.gets, p.random) = (130.0, 80.0 * MBIT, share);
                    let (until, mut least) = (p.now + 20.0, f64::INFINITY);
                    while p.now < until {
                        p.step();
                        least = least.min(p.law.tunnels[&1].limit(p.now).unwrap() / MBIT);
                    }
                    of += 1;
                    if least < 75.0 {
                        bad.push((share, pause, buffer, seed, least));
                    }
                }
            }
        }
    }
    println!("{} of {of}: {bad:?}", bad.len());
    assert!(bad.is_empty(), "{} of {of}: {bad:?}", bad.len());
}

/// Where the limit was cut for so little all the same, and the ACKs that are all it
/// sends still lose, it is taken back beside them.
#[test]
fn a_cut_right_after_a_download_is_taken_back_beside_acks() {
    for (share, buffer) in [(0.025, 1.2e6), (0.035, 300e3)] {
        for seed in 1..=8 {
            let mut p = after_a_download(buffer, seed);
            p.begin(1, Wants::Steady(2.4));
            (p.size, p.gets, p.random) = (130.0, 60.0 * MBIT, share);
            p.run(1.0);
            let now = p.now;
            let t = p.law.tunnels.get_mut(&1).unwrap();
            t.cut(3.0 * MBIT, share, now);
            p.run(5.0);
            let limit = p.law.tunnels[&1].limit(p.now).unwrap() / MBIT;
            assert!(limit > 90.0, "{share} {seed}: {limit} {:?}", p.said);
        }
    }
}

/// On the way back up after a cut that said little another one comes: the way goes on
/// to where it went, and not to the limit in between.
#[test]
fn a_further_cut_leaves_the_way_back_its_aim() {
    let mut t = lost_of(&[(100.0, 0.0), (100.0, 40.0), (100.0, 40.0), (100.0, 40.0)]);
    t.limit = Some(20.0 * MBIT);
    t.back = Some(Back {
        to: 95.0 * MBIT,
        early: false,
    });
    t.cut(4.0 * MBIT, 0.4, 100.0);
    assert_eq!(t.weak, Some(95.0 * MBIT));
    t.goes_back(101.0);
    assert!(t.back.is_some_and(|back| back.to == 95.0 * MBIT));
}

/// What ACKs lose all the time the next transfer loses as well: it goes by that
/// from its first seconds on, and needs no lower limit to find it out.
#[test]
fn what_acks_lose_all_the_time_is_known_to_the_next_transfer() {
    // (TCP by itself gets hardly more than the ACKs through where more is lost.)
    for (share, all) in [
        (0.01, &[Wants::Relay(1), Wants::Relay(4), Wants::Tcp][..]),
        (0.015, &[Wants::Relay(1), Wants::Relay(4)][..]),
        (0.025, &[Wants::Relay(1), Wants::Relay(4)][..]),
    ] {
        for &wants in all {
            let mut p = Path::new(100.0, 1.2e6, 0.0).with(1, Wants::Steady(2.4), Some(95.0));
            (p.size, p.gets, p.random) = (130.0, 60.0 * MBIT, share);
            p.run(30.0);
            let base = p.law.tunnels[&1].base;
            assert!(base < 0.002, "{share}: {base} {:?}", p.said);
            (p.size, p.gets) = (PACKET, 0.0);
            p.begin(1, wants);
            p.run(3.0);
            let base = p.law.tunnels[&1].base;
            assert!(base > share * 0.7, "{share}: {base} {:?}", p.said);
            p.run(7.0);
            let limit = p.limit(1).unwrap();
            assert!(limit > 90.0, "{share}: {limit} {:?}", p.said);
            let cuts = |s: &&(f64, u8, Said)| matches!(s.2, Said::Cut { .. });
            assert_eq!(p.said.iter().filter(cuts).count(), 0, "{:?}", p.said);
        }
    }
}

/// The same where a cell loses of the ACKs again and again, with little time in
/// between.
#[test]
fn acks_that_are_lost_again_and_again_make_no_limit() {
    for (rate, share, secs, every) in [
        (2.2, 0.53, 0.8, 2.5),
        (2.2, 0.3, 0.4, 1.2),
        (4.0, 0.14, 1.0, 3.0),
    ] {
        let mut p = Path::new(100.0, 100e3, 0.0).with(1, Wants::Steady(rate), Some(98.0));
        p.gets = 60.0 * MBIT;
        p.run(10.0);
        for _ in 0..20 {
            p.random = share;
            p.run(secs);
            p.random = 0.0;
            p.run(every - secs);
            let limit = p.limit(1).unwrap();
            assert!(limit > 95.0, "{rate} {share} {secs}: {limit} {:?}", p.said);
        }
    }
}

/// Nor where it loses of a call or a stream, again and again.
#[test]
fn bursts_of_loss_far_below_the_known_rate_make_no_limit() {
    for (rate, share, secs, every) in [
        (4.0, 0.3, 0.8, 2.5),
        (4.0, 0.53, 1.0, 3.0),
        (15.0, 0.14, 0.4, 1.2),
        (30.0, 0.3, 2.0, 10.0),
    ] {
        let mut p = Path::new(100.0, 100e3, 0.0).with(1, Wants::Steady(rate), Some(98.0));
        p.run(10.0);
        for _ in 0..20 {
            p.random = share;
            p.run(secs);
            p.random = 0.0;
            p.run(every - secs);
            let limit = p.limit(1).unwrap();
            assert!(limit > 95.0, "{rate} {share} {secs}: {limit} {:?}", p.said);
        }
    }
}

/// Many connections on a path that carries next to nothing by now lose most of
/// what they send: its queue says that it is full, long before the loss lasted.
#[test]
fn a_full_path_that_carries_far_less_is_found_at_once() {
    let mut lost = 0.0;
    for seed in 1..=3 {
        let mut p = Path::new(100.0, 400e3, 0.0).with(1, Wants::Steady(2.0), Some(98.0));
        p.seed = seed * 77;
        #[allow(clippy::cast_precision_loss)]
        p.run(10.0 + seed as f64 * 0.37);
        p.rate = 5.0 * MBIT;
        p.run(5.0);
        p.begin(1, Wants::Relay(16));
        p.reset();
        p.run(60.0);
        println!("{seed}: {} {:?}", p.loss(), p.said);
        lost += p.loss() / 3.0;
    }
    assert!(lost < 0.15, "{lost}");
}

/// The same with a deep buffer, which takes most of what is too much: the loss
/// comes in waves some seconds apart, and the queue stands between them.
#[test]
fn a_path_that_carries_less_by_now_is_found_by_loss_in_waves_too() {
    for seed in 1..=3 {
        let mut p = Path::new(100.0, 400e3, 0.0).with(1, Wants::Steady(2.0), Some(98.0));
        p.seed = seed * 77;
        #[allow(clippy::cast_precision_loss)]
        p.run(10.0 + seed as f64 * 0.37);
        p.rate = 45.0 * MBIT;
        p.run(5.0);
        p.begin(1, Wants::Relay(4));
        p.run(60.0);
        let limit = p.limit(1).unwrap();
        assert!(
            (40.0..49.5).contains(&limit),
            "{seed}: {limit} {:?}",
            p.said
        );
    }
}

/// A line that stands for two seconds again and again: the loss is known when
/// the transfer is on its way up already, and counts by what was sent until it.
/// Judged by what is sent since, the cut came late and deep.
#[test]
fn a_transfer_is_soon_back_after_a_line_that_stood() {
    // (After 5 s the limit was cut already: what is lost far below it on the
    // way up again is no reason for the next cut either. And after 2 s no queue
    // stands beside the loss: what it was cut for is over. In 5 s at 3 Mbit/s the
    // cut comes as soon as the queue shows, and the way back takes some of the 10 s
    // that are left: 60 where nothing was cut for so long, 11 without a way back.)
    for (secs, least) in [(2.0, 60.0), (5.0, 35.0)] {
        let mut rate = 0.0;
        for seed in 1..=4 {
            let mut p = Path::new(100.0, 600e3, 0.0)
                .with(1, Wants::Tcp, Some(98.0))
                .delayed(Delays {
                    sway: 0.02,
                    lanes: 0.004,
                    passes: true,
                });
            p.seed = seed * 77;
            p.run(15.0);
            p.reset();
            for _ in 0..6 {
                p.rate = 3.0 * MBIT;
                p.run(secs);
                p.rate = 100.0 * MBIT;
                p.run(15.0 - secs);
            }
            println!(
                "{secs} {seed}: {} with {} lost, {:?}",
                p.rate(),
                p.loss(),
                p.said
            );
            rate += p.rate() / 4.0;
        }
        assert!(rate > least, "{secs}: {rate}");
    }
}

/// The limit is known, the line stands for `secs`, and then loses `share`
/// of what is sent for `tail` seconds more, whatever that is (a lane that is
/// not back yet). The transfer goes on or, `after` seconds later, a new one
/// begins: the least limit since then and the rate of the next 40 s.
fn stood(wants: Wants, secs: f64, (tail, share): (f64, f64), after: f64, seed: u64) -> (f64, f64) {
    let mut p = Path::new(100.0, 300e3, 0.0)
        .with(1, wants, Some(90.0))
        .delayed(Delays {
            sway: 0.015,
            lanes: 0.004,
            passes: true,
        });
    p.seed = seed * 77;
    p.run(12.0 + seed as f64 * 0.37);
    p.dead = p.now + secs;
    p.run(secs);
    let back = p.now;
    let mut least = f64::INFINITY;
    let mut on = |p: &mut Path, secs: f64| {
        let until = p.now + secs;
        while p.now < until {
            p.random = if p.now < back + tail { share } else { 0.0 };
            p.step();
            least = least.min(p.law.tunnels[&1].limit.unwrap_or_default() / MBIT);
        }
    };
    if after > 0.0 {
        p.begin(1, Wants::Steady(0.4));
        on(&mut p, after);
        p.begin(1, wants);
    }
    p.reset();
    on(&mut p, 40.0);
    println!(
        "{wants:?} {secs} {tail} {share} {after} {seed}: least {least}, {}, {:?}",
        p.rate(),
        p.said
    );
    (least, p.rate())
}

/// A line that stood loses for some moments more, and a transfer sends little
/// then: that is no measure of the path. (The limit went from 90 to 1 Mbit/s
/// after 3 s without a line, and it took 40 s to come back.)
#[test]
fn what_is_lost_after_an_outage_is_no_limit() {
    for wants in [Wants::Relay(1), Wants::Relay(4), Wants::Tcp] {
        for secs in [1.0, 3.0, 10.0] {
            for (tail, share, after) in [(1.0, 0.3, 0.0), (3.0, 0.3, 0.0), (5.0, 0.3, 3.0)] {
                let (least, rate) = stood(wants, secs, (tail, share), after, 1);
                let what = format!("{wants:?} {secs} {tail} {after}: {least} {rate}");
                // (A new transfer of the relay sends as much as before all the
                // while: what arrives of that may be all there is.)
                let sends_on = after > 0.0 && !matches!(wants, Wants::Tcp);
                assert!((least > 85.0 || sends_on) && rate > 70.0, "{what}");
            }
        }
    }
}

/// How long it takes until the limit is that of a line of `rate` (s, 40 at most).
fn found_in(p: &mut Path, rate: f64) -> f64 {
    let began = p.now;
    while p.now < began + 40.0 && p.limit(1) >= Some(rate * 1.15) {
        p.step();
    }
    p.now - began
}

/// The line carries less from one moment to the next, and for good. The transfer
/// that runs falls far below the limit by itself, and how it loses then says at
/// once that the path is full. (With a loss that had to go on for 5 s it took 2 to 4 s
/// longer. Connections of the relay find most by themselves and lose little, so it
/// takes a while all the same.)
#[test]
fn a_line_that_carries_less_for_good_is_found_at_once() {
    for (wants, rate, most) in [
        (Wants::Tcp, 3.0, 12.5),
        (Wants::Tcp, 10.0, 6.5),
        (Wants::Relay(1), 40.0, 17.5),
        (Wants::Relay(4), 40.0, 15.5),
    ] {
        let mut found = 0.0;
        for buffer in [50e3, 300e3, 1.2e6] {
            for seed in 1..=4_u32 {
                let mut p = after_a_download(buffer, seed);
                p.begin(1, wants);
                p.run(8.0 + f64::from(seed) * 0.37);
                p.rate = rate * MBIT;
                found += found_in(&mut p, rate) / 12.0;
            }
        }
        println!("{wants:?} {rate}: {found:.2} s");
        assert!(found < most, "{wants:?} {rate}: {found}");
    }
}

/// The same while an upload runs: its ACKs do not show it, but the transfer that
/// begins after it does as soon.
#[test]
fn a_line_that_got_slower_during_an_upload_is_found_at_once() {
    for (wants, rate, most) in [
        (Wants::Tcp, 10.0, 6.5),
        (Wants::Tcp, 40.0, 6.0),
        (Wants::Relay(1), 10.0, 23.5),
        (Wants::Relay(4), 10.0, 21.5),
    ] {
        let mut found = 0.0;
        for buffer in [15e3, 50e3, 300e3, 1.2e6] {
            for seed in 1..=4 {
                let mut p = after_a_download(buffer, seed);
                p.begin(1, Wants::Steady(2.4));
                (p.size, p.gets) = (130.0, 60.0 * MBIT);
                p.run(5.0);
                p.rate = rate * MBIT;
                p.run(20.0);
                (p.size, p.gets) = (PACKET, 0.0);
                p.begin(1, wants);
                found += found_in(&mut p, rate) / 16.0;
            }
        }
        println!("{wants:?} {rate}: {found:.2} s");
        assert!(found < most, "{wants:?} {rate}: {found}");
    }
}

/// What came late by the queue of a slow line counts for a moment only on the way
/// back up: each step would wait for that long.
#[test]
fn a_long_queue_does_not_hold_up_the_way_back() {
    let mut t = lost_of(&[(100.0, 0.0)]);
    (t.late, t.late_now) = (1.5, 1.5);
    for sent in [101.5, 103.0] {
        t.sample(
            Sample {
                sent,
                came: sent + 0.03,
                at: sent,
                ..Sample::default()
            },
            sent + 0.05,
        );
    }
    assert!(t.lag() > 1.5, "{}", t.lag());
    t.back = Some(Back {
        to: 95.0 * MBIT,
        early: false,
    });
    assert!(t.lag() < 0.31, "{}", t.lag());
}

/// Where that goes on for longer, the limit is cut all the same, as the path may
/// carry so much less by now. It is back as soon as the loss is over.
#[test]
fn a_deep_cut_for_little_traffic_is_soon_taken_back() {
    for wants in [Wants::Relay(1), Wants::Relay(4), Wants::Tcp] {
        for seed in 1..=3 {
            let (least, rate) = stood(wants, 3.0, (8.0, 0.3), 0.0, seed);
            assert!(least < 45.0, "{wants:?} {seed}: no cut, {least}");
            assert!(rate > 63.0, "{wants:?} {seed}: {rate}");
        }
    }
}

/// The same with a stream, which wants less than the steps on the way back up
/// offer: it is not held below what it wants.
#[test]
fn a_stream_is_not_held_down_after_a_deep_cut() {
    for rate in [4.0, 15.0, 40.0] {
        for seed in 1..=3_u64 {
            let mut p = Path::new(100.0, 300e3, 0.0).with(1, Wants::Steady(rate), Some(98.0));
            p.seed = seed * 77;
            p.run(10.0 + seed as f64 * 0.37);
            let (until, mut low) = (p.now + 8.0, f64::INFINITY);
            while p.now < until + 1.0 {
                p.random = if p.now < until { 0.3 } else { 0.0 };
                p.step();
                low = low.min(p.law.tunnels[&1].limit.unwrap() / MBIT);
            }
            assert!(low < rate, "{rate} {seed}: no cut, {low}");
            p.run(12.0);
            p.reset();
            p.run(5.0);
            let what = format!(
                "{rate} {seed}: {} at {:?}, {:?}",
                p.rate(),
                p.limit(1),
                p.said
            );
            assert!(p.rate() > rate * 0.98 && p.limit(1) > Some(90.0), "{what}");
        }
    }
}

/// The line carries a fifth for 5 s, again and again: the first step back up
/// comes while it does. It does not arrive, and that is no proof that the line
/// carries no more: the next tries are as large as without it. (With it the
/// limit stayed at 20 for all of the other 10 s, and the transfer got 28.)
#[test]
fn a_first_step_back_that_came_too_early_proves_nothing() {
    let mut rate = 0.0;
    for seed in 1..=4 {
        let mut p = Path::new(100.0, 100e3, 0.0)
            .with(1, Wants::Tcp, Some(98.0))
            .delayed(Delays {
                sway: 0.02,
                lanes: 0.004,
                passes: true,
            });
        p.seed = seed * 77;
        p.run(15.0);
        p.reset();
        for _ in 0..6 {
            p.rate = 20.0 * MBIT;
            p.run(5.0);
            p.rate = 100.0 * MBIT;
            p.run(10.0);
        }
        println!("{seed}: {}, {:?}", p.rate(), p.said);
        rate += p.rate() / 4.0;
    }
    assert!(rate > 44.0, "{rate}");
}

/// What the relay hears of the limit goes up with every step of a try that
/// arrived whole, and on the way back up with the one that runs.
#[test]
fn the_relay_hears_of_the_steps_of_a_try() {
    let mut p = Path::new(100.0, 300e3, 0.0).with(1, Wants::Tcp, Some(20.0));
    let mut steps = 0;
    let (from, mut last) = (p.law.tunnels[&1].learned().unwrap(), 0.0);
    while p.now < 30.0 && last < 60.0 * MBIT {
        p.step();
        let t = &p.law.tunnels[&1];
        if t.trying() && t.learned() == Some(from) {
            let steady = t.reached().unwrap();
            assert_eq!(Some(steady), t.learned_now());
            steps += usize::from(steady > last.max(from));
            last = last.max(steady);
        }
    }
    assert!(steps >= 4 && last > 50.0 * MBIT, "{steps} steps to {last}");
    let mut t = p.law.tunnels[&1].clone();
    t.state = State::Probe {
        from: 2.0 * MBIT,
        step: 3.0,
        began: p.now,
        delay: None,
    };
    t.limit = Some(4.0 * MBIT);
    for (early, heard) in [(None, 4.0), (Some(true), 16.0), (Some(false), 16.0)] {
        t.back = early.map(|early| Back {
            to: 98.0 * MBIT,
            early,
        });
        assert_eq!(t.reached(), Some(heard * MBIT), "{early:?}");
    }
}

/// The line carries little for so long that more than one step back up comes too
/// early. The limit before the cut stays the aim: as soon as a step of a quarter
/// arrives, the next ones are large again.
#[test]
fn the_way_back_outlasts_the_steps_that_came_too_early() {
    let mut rate = 0.0;
    for seed in 1..=8_u32 {
        let mut p = Path::new(107.0, 100e3, 0.0)
            .with(1, Wants::Steady(0.0), Some(105.0))
            .delayed(Delays {
                sway: 0.015,
                lanes: 0.004,
                passes: true,
            });
        p.seed = u64::from(seed) * 77;
        p.run(2.0 + f64::from(seed) * 0.21);
        p.begin(1, Wants::Tcp);
        p.run(8.0);
        p.rate = 3.0 * MBIT;
        p.run(20.0);
        p.rate = 107.0 * MBIT;
        p.reset();
        p.run(20.0);
        println!("{seed}: {}, {:?}", p.rate(), p.said);
        rate += p.rate() / 8.0;
    }
    assert!(rate > 55.0, "{rate}");
}

/// The path carries little for some seconds, and a small step finds the limit of
/// that time once more. It is no firm one yet while the limit before the cut is
/// the aim: steps of 4 % took it from 10 to 12 Mbit/s in 12 s.
#[test]
fn a_small_rate_found_twice_does_not_hold_the_way_back() {
    let mut p = Path::new(100.0, 300e3, 0.0).with(1, Wants::Tcp, Some(10.5));
    p.run(1.0);
    let mut t = p.law.tunnels[&1].clone();
    (t.limit, t.edge, t.blind) = (Some(10.5 * MBIT), 10.8 * MBIT, true);
    for (aim, edges, firm) in [
        (false, FIRM, true),
        (true, FIRM, false),
        (true, FIRM_BACK, true),
    ] {
        t.edges = edges;
        t.back = aim.then_some(Back {
            to: 105.0 * MBIT,
            early: true,
        });
        let small = t.larger(STEP * 2.0, true) < STEP_FIRM * 1.01;
        assert_eq!(small, firm, "{aim} {edges}");
    }

    for (low, wants, seed) in [(10.0, Wants::Tcp, 5_u32), (20.0, Wants::Relay(4), 1)] {
        let mut p = Path::new(107.0, 100e3, 0.0)
            .with(1, Wants::Steady(0.0), Some(105.0))
            .delayed(Delays {
                sway: 0.015,
                lanes: 0.004,
                passes: true,
            });
        let learned = Learned {
            rate: 105.0 * MBIT,
            firm: 105.0 * MBIT,
            loss: 0.0,
            t: 0.0,
        };
        p.law.tunnels.insert(1, Tunnel::new(Some(learned), 0.0));
        p.seed = u64::from(seed) * 77;
        p.run(2.0 + f64::from(seed) * 0.21);
        p.begin(1, Wants::Steady(1.0));
        p.run(3.0);
        p.rate = low * MBIT;
        p.begin(1, wants);
        p.run(12.0);
        p.rate = 107.0 * MBIT;
        p.reset();
        p.run(20.0);
        // (53.8 and 65.2; 43.3 and 44.1 where twice was enough.)
        assert!(p.rate() > 49.0, "{low}: {:.1}, {:?}", p.rate(), p.said);
    }
}

/// Up to a third is lost in the first seconds of a transfer that gives way to
/// that, and then nothing any more (the relay changes the size of its packets):
/// the limit stays where it was confirmed.
#[test]
fn what_a_transfer_loses_at_its_start_is_no_limit() {
    for wants in [Wants::Tcp, Wants::Weak, Wants::Steady(15.0)] {
        for share in [0.2, 0.28, 0.35] {
            for (from, secs) in [(0.0, 2.0), (0.5, 2.0), (1.1, 1.0)] {
                for seed in 1..=3_u64 {
                    let mut p = Path::new(107.0, 300e3, 0.0)
                        .with(1, Wants::Steady(0.4), Some(105.3))
                        .delayed(Delays {
                            sway: 0.015,
                            lanes: 0.004,
                            passes: seed % 2 == 0,
                        });
                    p.whole = true;
                    p.seed = seed * 77;
                    p.run(3.0 + seed as f64 * 0.21);
                    p.begin(1, wants);
                    let (began, mut least) = (p.now, f64::INFINITY);
                    while p.now < began + 20.0 {
                        let on = began + from..began + from + secs;
                        p.random = if on.contains(&p.now) { share } else { 0.0 };
                        p.step();
                        least = least.min(p.law.tunnels[&1].limit.unwrap_or_default() / MBIT);
                    }
                    let what = format!("{wants:?} {share} {from} {secs} {seed}: {least}");
                    assert!(least > 100.0, "{what}: {:?}", p.said);
                }
            }
        }
    }
}

/// Where the path does carry far less by now, a loss far below the known rate
/// goes on, and says so after some seconds.
#[test]
fn a_path_that_carries_far_less_by_now_is_found_with_little_traffic_too() {
    // (The connections of a relay find most of what the path carries by
    // themselves, and lose now and then only.)
    for (rate, wants, secs) in [
        (30.0, Wants::Steady(45.0), 6.0),
        (10.0, Wants::Steady(20.0), 6.0),
        (10.0, Wants::Tcp, 6.0),
        (10.0, Wants::Relay(4), 25.0),
    ] {
        let mut p = Path::new(100.0, 100e3, 0.0).with(1, Wants::Steady(2.0), Some(98.0));
        p.gets = 60.0 * MBIT;
        p.run(10.0);
        p.rate = rate * MBIT;
        p.run(5.0);
        p.begin(1, wants);
        p.run(LASTS + secs);
        let limit = p.limit(1).unwrap();
        p.reset();
        p.run(5.0);
        println!(
            "{rate} {wants:?}: {limit}, {} with {} lost, {:?}",
            p.rate(),
            p.loss(),
            p.said
        );
        assert!(
            (rate * 0.8..rate * 1.1).contains(&limit),
            "{rate} {wants:?}: {limit}"
        );
        assert!(p.rate() > rate * 0.9, "{rate} {wants:?}: {}", p.rate());
    }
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
            // (One that had only just begun shows less.)
            let least = if before > 1.0 { 60.0 } else { 40.0 };
            assert!((least..72.0).contains(&l), "{l} after {}", p.now - now);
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
        p.run(2.0);
        println!("{late}: {:?} {:?}", p.limit(1), p.said);
        assert!(p.limit(1).is_some_and(|l| (88.0..101.0).contains(&l)));
    }
}

/// A line that loses nothing, but delays by some 100 ms that change all the
/// time, differently on each lane, and lets the questions pass: nothing is
/// taken for lost, at what it carries and below that.
#[test]
fn what_comes_late_is_not_lost() {
    for (sway, lanes) in [(0.1, 0.03), (0.2, 0.05), (0.2, 0.15), (0.4, 0.1)] {
        for passes in [true, false] {
            for wants in [Wants::Steady(90.0), Wants::Tcp, Wants::Weak] {
                let delays = Delays {
                    sway,
                    lanes,
                    passes,
                };
                let rate = if matches!(wants, Wants::Steady(_)) {
                    300.0
                } else {
                    2000.0
                };
                let mut p = Path::new(rate, 3e6, 0.0)
                    .with(1, wants, None)
                    .delayed(delays);
                let mut least = f64::INFINITY;
                for _ in 0..600 {
                    p.run(0.1);
                    least = least.min(p.law.tunnels[&1].limit(p.now).unwrap_or(f64::INFINITY));
                }
                println!("{sway} {lanes} {passes}: {:.0}, {:?}", p.rate(), p.said);
                assert!(least.is_infinite(), "{} {:?}", least / MBIT, p.said);
            }
        }
    }
}

/// The same line where it drops above a rate: that is found and held, and a
/// rate that falls is seen within a few seconds.
#[test]
fn a_loss_is_seen_on_a_line_that_delays() {
    for (sway, lanes) in [(0.1, 0.03), (0.2, 0.05), (0.2, 0.15)] {
        for wants in [Wants::Steady(150.0), Wants::Tcp] {
            let delays = Delays {
                sway,
                lanes,
                passes: true,
            };
            let mut p = Path::new(100.0, 200e3, 0.0)
                .with(1, wants, None)
                .delayed(delays);
            p.run(20.0);
            p.reset();
            p.run(60.0);
            println!(
                "{sway} {lanes}: {:.1}, {:.4} lost, {:?}",
                p.rate(),
                p.loss(),
                p.said
            );
            // (A little of it in every try.)
            assert!(p.rate() > 95.0 && p.loss() < 0.006);
            p.said.clear();
            p.rate = 50.0 * MBIT;
            p.run(6.0);
            let now = p.limit(1);
            println!("half of it: {now:?} {:?}", p.said);
            assert!(now.is_some_and(|l| l < 52.0), "{now:?}");
            p.reset();
            p.run(30.0);
            assert!(
                p.rate() > 46.0 && p.loss() < 0.01,
                "{} {}",
                p.rate(),
                p.loss()
            );
        }
    }
}

/// A lane that holds its packets for a second, longer than anything came
/// late before: a limit made for that goes as soon as they are there.
#[test]
fn a_cut_for_what_came_after_all_is_taken_back() {
    for held in [0.5, 0.8, 1.2] {
        let mut p = Path::new(300.0, 3e6, 0.0).with(1, Wants::Steady(90.0), None);
        p.run(10.0);
        p.stuck = p.now + held;
        p.run(held + 2.0);
        println!("{held}: {:?} {:?}", p.limit(1), p.said);
        assert_eq!(p.law.tunnels[&1].limit(p.now), None);
        // ... and the next time nothing is made of it.
        p.said.clear();
        p.run(10.0);
        p.stuck = p.now + held;
        p.run(5.0);
        assert!(p.said.is_empty(), "{:?}", p.said);
    }
}

/// A cell that loses by chance, evenly or in bursts, whatever the rate: no
/// limit stays far below what it carries.
#[test]
fn loss_that_stays_gives_the_rate_back_soon() {
    for (random, bursts) in [
        (0.01, (0.0, 1.0)),
        (0.03, (0.0, 1.0)),
        (0.05, (0.0, 1.0)),
        (0.0, (0.1, 2.0)),
        (0.0, (0.3, 3.1)),
        (0.01, (0.2, 5.3)),
        (0.0, (0.3, 0.9)),
    ] {
        for delays in [
            Delays::default(),
            Delays {
                sway: 0.2,
                lanes: 0.05,
                passes: true,
            },
        ] {
            let mut p = Path::new(300.0, 3e6, random)
                .with(1, Wants::Steady(90.0), None)
                .delayed(delays);
            p.bursts = bursts;
            p.run(10.0);
            let (mut low, mut sent) = (0.0_f64, 0.0);
            let mut since = None;
            for _ in 0..3000 {
                p.run(0.1);
                let l = p.law.tunnels[&1].limit(p.now).unwrap_or(f64::INFINITY) / MBIT;
                sent += l.min(90.0) / 3000.0;
                since = since.or(Some(p.now)).filter(|_| l < 80.0);
                low = low.max(since.map_or(0.0, |s| p.now - s));
            }
            println!(
                "{random} {bursts:?} {}: {sent:.1}, {low:.1} s below 80, {:?}",
                delays.sway, p.said
            );
            assert!(sent > 86.0, "{sent}");
            assert!(low < 12.0, "{low}");
        }
    }
}

/// A limit known from an earlier run that is far too low (a build that took
/// late packets for lost, another line) is gone within seconds.
#[test]
fn a_wrong_low_limit_from_before_does_not_hold() {
    for learned in [1.0, 4.0, 10.0, 30.0] {
        for wants in [Wants::Steady(150.0), Wants::Tcp] {
            let mut p = Path::new(100.0, 200e3, 0.0)
                .with(1, wants, Some(learned))
                .delayed(Delays {
                    sway: 0.1,
                    lanes: 0.03,
                    passes: true,
                });
            let mut took = None;
            while p.now < 60.0 && took.is_none() {
                p.run(0.1);
                took = p.limit(1).filter(|l| *l > 94.0).map(|_| p.now);
            }
            println!("{learned}: {took:?} {:?}", p.said);
            assert!(took.is_some_and(|t| t < 20.0), "{took:?}");
        }
    }
}

/// A transfer begins with bursts that overflow a small buffer long before
/// the path is full, also where packets are lost by chance. What is learned
/// of that holds it down for a few seconds at most: it gets nearly what a
/// fixed limit lets it have.
#[test]
fn the_bursts_a_transfer_begins_with_cost_seconds_only() {
    let mut bad = Vec::new();
    let mut more = 0.0;
    for rate in [50.0, 100.0] {
        for random in [0.0, 0.01, 0.03, 0.05] {
            for (trip, bursts, seed) in [
                (0.05, 1.0, 1),
                (0.05, 3.0, 2),
                (0.1, 1.0, 3),
                (0.1, 1.0, 4),
                (0.1, 1.0, 5),
                (0.1, 3.0, 6),
                (0.1, 3.0, 7),
                (0.1, 3.0, 8),
            ] {
                let run = |fixed: Option<f64>| {
                    let mut p = Path::new(rate, 300_000.0, random)
                        .with(1, Wants::Starts(bursts), None)
                        .delayed(Delays {
                            sway: 0.03,
                            lanes: 0.008,
                            passes: true,
                        });
                    (p.seed, p.trip, p.fixed) = (seed, trip, fixed);
                    p.run(3.0);
                    p.reset();
                    p.run(7.0);
                    let first = p.rate();
                    p.run(30.0);
                    let all = p.rate();
                    p.reset();
                    p.run(20.0);
                    (first, all, p.loss())
                };
                let fixed = run(Some(rate * 0.98 * MBIT));
                let auto = run(None);
                let (first, all) = (auto.0 / fixed.0, auto.1 / fixed.1);
                println!(
                    "{rate} Mbit/s, {random} lost, {trip} s, bursts for {bursts} s, {seed}: {first:.2} to 10 s, {all:.2} to 40 s of {:.1} ({:.4} lost after that, {:.4} fixed)",
                    fixed.1, auto.2, fixed.2
                );
                more += (auto.2 - fixed.2) / 64.0;
                // (The worst: 5 % lost by chance and 3 s of bursts, where the first limit is
                // a fifth of the path and takes till second 10 to get to it.)
                if all < 0.9 || first < 0.45 || auto.2 > fixed.2 + 0.02 {
                    bad.push((rate, random, seed, first, all, auto.2, fixed.2));
                }
            }
        }
    }
    assert!(bad.is_empty(), "{} of 64: {bad:.2?}", bad.len());
    // What the tries lose, on average.
    assert!(more < 0.006, "{more}");
}

/// The most a limit may be on a path with a deep buffer whose delay moves: more
/// than the path carries arrives whole there for a while, only later.
#[test]
fn what_a_deep_buffer_takes_is_not_what_the_path_carries() {
    let mut bad = Vec::new();
    for rate in [50.0, 100.0] {
        for (bursts, seed) in [(0.5, 1), (1.0, 2), (1.0, 3), (2.0, 4), (2.0, 5), (3.0, 6)] {
            let mut p = Path::new(rate, 1_500_000.0, 0.0)
                .with(1, Wants::Starts(bursts), None)
                .delayed(Delays {
                    sway: 0.08,
                    lanes: 0.015,
                    passes: true,
                });
            (p.seed, p.trip) = (seed, 0.1);
            p.run(15.0);
            p.reset();
            let mut most: f64 = 0.0;
            for _ in 0..250 {
                p.run(0.1);
                most = most.max(p.limit(1).unwrap_or(f64::INFINITY));
            }
            println!(
                "{rate} Mbit/s, bursts for {bursts} s, {seed}: {:.1} through, limit {most:.1} at most, {:.4} lost",
                p.rate(),
                p.loss()
            );
            if most > rate * 1.15 || p.rate() < rate * 0.93 {
                bad.push((rate, seed, most, p.rate()));
            }
        }
    }
    assert!(bad.is_empty(), "{} of 12: {bad:.1?}", bad.len());
}

/// Traffic that takes a moment to grow into a step takes it all the same: the
/// tries go on up to what the path carries.
#[test]
fn traffic_that_grows_slowly_ends_no_try() {
    let mut took = Vec::new();
    for trip in [0.06, 0.08, 0.1, 0.12] {
        for seed in 1..=4 {
            let mut p = Path::new(50.0, 200_000.0, 0.0).with(1, Wants::Grows, None);
            (p.seed, p.trip) = (seed, trip);
            p.run(20.0);
            p.rate = 150.0 * MBIT;
            let from = p.now;
            while p.limit(1).is_none_or(|l| l < 135.0) && p.now < from + 60.0 {
                p.run(0.1);
            }
            took.push(p.now - from);
        }
    }
    println!("{took:.1?}");
    assert!(took.iter().all(|t| *t < 14.0), "{took:.1?}");
}

/// The steps of a try that arrived whole hold where the traffic pauses in it.
/// (A line carried 62 Mbit/s for two seconds. Transfers of 8 s with 2 s between
/// them then each began at that again, for half a minute.)
#[test]
fn a_pause_keeps_the_steps_of_a_try_that_arrived_whole() {
    let mut p = Path::new(100.0, 600e3, 0.0)
        .with(1, Wants::Steady(84.0), Some(62.0))
        .delayed(Delays {
            sway: 0.02,
            lanes: 0.004,
            passes: true,
        });
    let reached = loop {
        p.step();
        let t = &p.law.tunnels[&1];
        if let (State::Probe { from, .. }, Some(limit)) = (t.state, t.limit)
            && limit > from * 1.1
        {
            break limit;
        }
        assert!(p.now < 30.0, "no try gets that far: {:?}", p.said);
    };
    p.begin(1, Wants::Steady(0.0));
    p.run(2.2);
    p.begin(1, Wants::Steady(84.0));
    p.run(1.0);
    let limit = p.law.tunnels[&1].limit.unwrap();
    assert!(limit > reached * 0.99, "{limit} {reached} {:?}", p.said);
}

/// A line that gets faster is used soon, however long it was the same.
#[test]
fn a_line_that_gets_faster_is_used_within_seconds() {
    let mut took = Vec::new();
    for (same, seed) in [
        (17.0, 1),
        (19.0, 2),
        (21.0, 3),
        (23.0, 4),
        (25.0, 5),
        (27.0, 6),
    ] {
        let mut p = Path::new(50.0, 200_000.0, 0.0).with(1, Wants::Tcp, None);
        p.seed = seed;
        p.run(same);
        p.rate = 100.0 * MBIT;
        let from = p.now;
        while p.limit(1).is_none_or(|l| l < 90.0) && p.now < from + 40.0 {
            p.run(0.1);
        }
        took.push(p.now - from);
    }
    println!("{took:.1?}");
    let mean = took.iter().sum::<f64>() / took.len() as f64;
    assert!(mean < 8.0 && took.iter().all(|t| *t < 13.0), "{took:.1?}");
}

/// The limit of a line that gets faster and slower again is above what it
/// carries for moments only: a loss that goes on there is one of the rate.
#[test]
fn a_limit_above_the_line_does_not_stay() {
    let mut bad = Vec::new();
    for random in [0.0, 0.01, 0.03] {
        for (trip, every, seed) in [
            (0.02, 5.0, 1),
            (0.02, 0.4, 2),
            (0.02, 0.7, 3),
            (0.05, 5.0, 4),
            (0.05, 0.5, 5),
            (0.05, 0.9, 6),
            (0.1, 0.8, 7),
            (0.1, 1.2, 8),
        ] {
            let mut p = Path::new(50.0, 200_000.0, random).with(1, Wants::Starts(1.0), None);
            (p.seed, p.trip) = (seed, trip);
            // (Several connections that begin one after the other: each has
            // its bursts, and they end by themselves.)
            while p.now < 4.0 {
                p.run(every);
                p.begin(1, Wants::Starts(1.0));
            }
            p.run(3.0);
            p.reset();
            let (mut above, mut longest) = (0.0, 0.0_f64);
            for (rate, secs) in [(50.0, 20), (100.0, 25), (50.0, 25)] {
                p.rate = rate * MBIT;
                for _ in 0..secs * 10 {
                    p.run(0.1);
                    let over = p.limit(1).is_none_or(|l| l > rate * 1.04);
                    above = if over { above + 0.1 } else { 0.0 };
                    longest = longest.max(above);
                }
            }
            println!(
                "{random} lost, {trip} s, one every {every} s, {seed}: {:.1} Mbit/s, {:.4} lost, above for {longest:.1} s at most",
                p.rate(),
                p.loss()
            );
            if longest > 6.0 || p.loss() > random + 0.015 {
                bad.push((random, seed, longest, p.loss()));
            }
        }
    }
    assert!(bad.is_empty(), "{} of 24: {bad:.3?}", bad.len());
}

/// A path without a loss of its own whose deep buffer runs over: that comes of
/// the rate, and is not taken for a loss at any rate, however many connections
/// begin there, and whatever they send around it.
#[test]
fn what_a_full_buffer_drops_is_no_loss_at_any_rate() {
    let mut bad = Vec::new();
    let mut of = 0;
    for rate in [50.0, 100.0] {
        for (wants, buffer) in [
            (Wants::Swings(rate * 0.95), 1.5e6),
            (Wants::Starts(1.0), 1.5e6),
            (Wants::Relay(4), 4e5),
            (Wants::Relay(16), 8e5),
            (Wants::Relay(60), 1.5e6),
        ] {
            for seed in 1..=6 {
                let mut p = Path::new(rate, buffer, 0.0)
                    .with(1, wants, None)
                    .delayed(Delays {
                        sway: 0.08,
                        lanes: 0.015,
                        passes: true,
                    });
                (p.seed, p.trip) = (seed * 77, 0.1);
                p.run(30.0);
                let wrong: Vec<_> = p
                    .said
                    .iter()
                    .filter(|(.., s)| matches!(s, Said::Random { .. }))
                    .map(|(t, _, s)| (*t, *s))
                    .collect();
                println!(
                    "{rate} Mbit/s, {buffer} bytes, {seed}: {:.1} through, {:.4} lost, limit {:?}, {wrong:.3?}",
                    p.rate(),
                    p.loss(),
                    p.limit(1)
                );
                of += 1;
                if !wrong.is_empty() {
                    bad.push((rate, buffer, seed));
                }
            }
        }
    }
    assert!(bad.is_empty(), "{} of {of}: {bad:?}", bad.len());
}

/// Rounds of so many packets, and what was lost of each.
fn lost_of(rounds: &[(f64, f64)]) -> Tunnel {
    let mut t = Tunnel::new(None, 0.0);
    for (n, (packets, lost)) in (10..).zip(rounds) {
        t.rounds.push_back(Round {
            n,
            packets: *packets,
            bytes: packets * 1000.0,
            got: packets - lost,
            waits: 0.0,
        });
    }
    t.samples.push_back(Sample {
        sent: 100.0,
        ..Sample::default()
    });
    t
}

/// A path that is full lets the same through whatever is sent, and all that is too
/// much is missing. What is lost by chance goes by what is sent, and scatters.
#[test]
fn a_full_path_shows_by_how_it_loses() {
    let of = |rounds: &[(f64, f64)]| lost_of(rounds).goes_by_rate(10, 100.0);
    // 380 get through.
    let sent = [400.0, 800.0, 500.0, 700.0, 600.0];
    let full = sent.map(|sent| (sent, sent - 380.0));
    assert!(of(&full));
    // (Two rounds may be anything.)
    assert!(!of(&full[..2]));
    // A fifth of them by chance, of the same rounds and of even ones.
    let chance = [83.0, 155.0, 104.0, 138.0, 118.0];
    let chance: Vec<_> = sent.into_iter().zip(chance).collect();
    assert!(!of(&chance));
    let off = [4, -9, 12, -3, 8, -14, 6, 1, -7, 11, -5, 9, -12, 2, -1, 10];
    let chance = off.map(|off| (600.0, 120.0 + f64::from(off)));
    assert!(!of(&chance));
    // A steady stream into a full path: every round loses the same.
    let full = off.map(|off| (600.0, 120.0 + f64::from(off) / 8.0));
    assert!(of(&full));
    assert!(!of(&full[..FULL_ROUNDS - 1]));
}

/// The loss comes in heaps, and that alone is no sign: a line that drops all for a
/// moment does the same. With a queue beside it, it is one.
#[test]
fn heaps_of_loss_beside_a_queue_are_a_full_path() {
    let lost = [0.0, 40.0, 2.0, 0.0, 55.0, 1.0, 38.0, 0.0];
    let mut t = lost_of(&lost.map(|lost| (300.0, lost)));
    t.samples.clear();
    for (n, waits) in (0..10).zip([0.0, 0.02, 0.05].into_iter().cycle()) {
        let sent = 100.0 - f64::from(n) * 0.1;
        t.samples.push_front(Sample {
            sent,
            came: sent + 0.03 + waits,
            ..Sample::default()
        });
    }
    t.floor = Some((0.03, 100.0));
    assert!(t.goes_by_rate(10, 100.0));
    t.floor = Some((0.06, 100.0));
    assert!(!t.goes_by_rate(10, 100.0));
}

/// What is lost at far less than the limit is no reason for a second cut either: a
/// transfer comes up again after the line carried next to nothing for a while.
#[test]
fn a_loss_far_below_the_limit_is_no_second_cut() {
    let after = |times: f64| {
        // (About a fifth, by chance.)
        let rounds = [
            (300.0, 75.0),
            (260.0, 40.0),
            (340.0, 62.0),
            (280.0, 66.0),
            (320.0, 50.0),
            (300.0, 58.0),
        ]
        .map(|(packets, lost)| (packets * times, lost * times));
        let from = 95.0 * MBIT;
        let mut t = lost_of(&rounds);
        (t.limit, t.shown, t.new) = (Some(from), from, false);
        t.cut_at = 99.5;
        t.state = State::Check {
            from: Some(from),
            share: 0.3,
            cuts: 1,
        };
        let mut law = Law::default();
        law.tunnels.insert(1_u8, t);
        law.look(&1, 100.0);
        law.tunnels[&1].limit.unwrap() / MBIT
    };
    let (little, much) = (after(1.0), after(4.0));
    assert!((little - 95.0).abs() < 1e-6, "{little}");
    // (At most of the limit it is one.)
    assert!((40.0..80.0).contains(&much), "{much}");
}

/// All of a loss that goes on says that the path is full, also what came before the
/// wait began. And then the cut goes to what came through, not to what the path has
/// shown before.
#[test]
fn a_full_path_ends_the_wait_and_says_what_it_carries() {
    let known = |sent: &[f64]| {
        // 380 get through.
        let rounds: Vec<_> = sent
            .iter()
            .map(|sent| (*sent, (sent - 380.0).max(0.0)))
            .collect();
        let mut t = lost_of(&rounds);
        (t.limit, t.shown, t.new) = (Some(95.0 * MBIT), 95.0 * MBIT, false);
        t
    };
    let mut t = known(&[400.0, 800.0, 500.0, 700.0, 600.0, 650.0]);
    t.little = Some(14);
    assert!(!t.not_of_rate(0.0, 100.0) && t.full);
    // (Not in each round.)
    let mut t = known(&[300.0, 800.0, 500.0, 320.0, 700.0, 600.0]);
    t.little = Some(11);
    assert!(!t.not_of_rate(0.0, 100.0) && t.full);
    let carries = t.carries(&t.lost()).unwrap() / MBIT;
    assert!((22.0..23.0).contains(&carries), "{carries}");
}

/// Of a long queue the questions of the last second have no answer yet: those that
/// were answered last tell of it.
#[test]
fn a_queue_shows_before_the_last_questions_are_answered() {
    let mut t = lost_of(&[]);
    t.samples.clear();
    for n in 0..10 {
        let sent = 95.0 + f64::from(n) * 0.1;
        t.samples.push_back(Sample {
            sent,
            came: sent + 2.0,
            ..Sample::default()
        });
    }
    t.floor = Some((0.03, 100.0));
    assert!(t.over(98.0, QUEUE_STANDS));
}

/// Packets lost by chance are lost of each round, and as much of one that is
/// half as large. A buffer that is full drops in a small round too, but not in
/// the next.
#[test]
fn a_small_round_that_lost_is_no_loss_at_any_rate() {
    let chance = [
        (1400.0, 40.0),
        (1500.0, 47.0),
        (600.0, 17.0),
        (1450.0, 41.0),
        (500.0, 16.0),
        (620.0, 19.0),
        (1380.0, 44.0),
        (580.0, 15.0),
    ];
    assert!(lost_of(&chance).same_at_less().is_some());
    let buffer = [
        (1700.0, 0.0),
        (1650.0, 0.0),
        (1720.0, 20.0),
        (640.0, 32.0),
        (600.0, 34.0),
        (820.0, 0.0),
        (790.0, 0.0),
        (1200.0, 0.0),
    ];
    assert_eq!(lost_of(&buffer).same_at_less(), None);
}

/// A transfer that grows sends larger packets than before: the bytes that came
/// are those of the packets that came, not of the mean one.
#[test]
fn what_came_is_as_large_as_it_was_sent() {
    let mut t = lost_of(&[(1000.0, 0.0), (1000.0, 0.0), (1000.0, 0.0), (1000.0, 0.0)]);
    for (round, size) in t.rounds.iter_mut().zip([500.0, 500.0, 1000.0, 1400.0]) {
        round.bytes = round.packets * size;
    }
    let mut then = Sample::default();
    (then.sent, then.at) = (99.0, 99.0);
    let mut now = Sample::default();
    (now.sent, now.at) = (100.0, 100.0);
    // (Of the last two rounds.)
    (now.got[12], now.got[13]) = (1000.0, 1000.0);
    t.samples = VecDeque::from([then, now]);
    let came = t.comes_out(1.0).unwrap();
    assert!((came - 2_400_000.0).abs() < 1.0, "{came}");
}

/// A limit above what the path carries, whose deep buffer takes the rest
/// without a loss, with questions that pass it: the queue that stands there
/// brings the limit down, however the delay moves. Where the packets are just
/// longer on the way than a question, nothing is made of it.
#[test]
fn a_queue_that_stands_behind_the_questions_lowers_the_limit() {
    for seed in 1..=8 {
        for sway in [0.0, 0.08] {
            let delays = Delays {
                sway,
                lanes: 0.015,
                passes: true,
            };
            let mut p = Path::new(50.0, 4e6, 0.0)
                .with(1, Wants::Steady(52.0), Some(52.0))
                .delayed(delays);
            p.seed = seed;
            p.run(10.0);
            let mut queue = 0.0;
            for _ in 0..300 {
                p.run(0.1);
                queue += p.queue / p.rate / 300.0;
            }
            println!(
                "{sway} {seed}: limit {:?}, {queue:.3} s waits, {:.3} s at most, {:?}",
                p.limit(1),
                p.longest,
                p.said
            );
            assert!(p.limit(1).is_some_and(|l| (45.0..53.0).contains(&l)));
            assert!(queue < 0.15 && p.longest < 0.4);

            let mut p = Path::new(300.0, 1e6, 0.0)
                .with(1, Wants::Steady(90.0), Some(80.0))
                .delayed(delays);
            (p.seed, p.longer) = (seed, 0.2);
            p.run(40.0);
            println!("  longer: {:?} {:?}", p.limit(1), p.said);
            assert!(p.limit(1).is_none_or(|l| l > 85.0), "{:?}", p.limit(1));
        }
    }
}

/// A line that always carries the same, behind a deep buffer that takes a step
/// far too large for a while: once the same rate was found a few times, a try
/// goes only a little over it. What it loses is next to nothing, and no rate is
/// lost for that.
#[test]
fn tries_at_a_rate_found_before_go_only_a_little_over_it() {
    let mut all = Vec::new();
    for (wants, what) in [
        (Wants::Relay(1), "1 connection"),
        (Wants::Relay(4), "4 connections"),
        (Wants::Steady(150.0), "UDP"),
        (Wants::Tcp, "TCP"),
    ] {
        for sway in [0.0, 0.04] {
            let (mut rate, mut loss, mut far, mut tries) = (0.0, 0.0, 0.0_f64, 0);
            for seed in 1..=6 {
                let mut p = Path::new(98.0, 2e6, 0.0)
                    .with(1, wants, None)
                    .delayed(Delays {
                        sway,
                        lanes: 0.01,
                        passes: true,
                    });
                p.seed = seed * 77;
                p.run(60.0);
                p.reset();
                let mut trying = false;
                while p.now < 180.0 {
                    p.step();
                    let t = &p.law.tunnels[&1];
                    let now = t.limit(p.now).unwrap_or(0.0) / MBIT;
                    if now > 98.0 * 1.15 && far <= 98.0 * 1.15 {
                        println!(
                            "   {what} {sway} seed {seed} at {:.1}: {now:.0}, found {} times at {:.1}, {:?}",
                            p.now,
                            t.edges,
                            t.edge / MBIT,
                            p.said
                        );
                    }
                    far = far.max(now);
                    tries += u32::from(t.trying() && !trying);
                    trying = t.trying();
                }
                rate += p.rate() / 6.0;
                loss += p.loss() * 100.0 / 6.0;
            }
            println!(
                "{what}, sway {sway}: {rate:.1} Mbit/s, {loss:.2} % lost, at most {far:.0} tried, {:.1} s between tries",
                720.0 / f64::from(tries.max(1))
            );
            all.push((what, sway, rate, loss, far));
        }
    }
    for (what, sway, rate, loss, far) in all {
        assert!(far < 98.0 * 1.2, "{what} {sway}: {far} tried");
        assert!(loss < 0.6, "{what} {sway}: {loss} % lost");
        assert!(rate > 98.0 * 0.96 || sway > 0.0, "{what} {sway}: {rate}");
    }
}

/// A rate found once, far below the one found several times before, does not
/// hold the next start back. A line that really carries that little now is
/// still used as well as before, and little is lost for the rate that was true
/// once.
#[test]
fn a_start_begins_at_the_rate_that_was_found_several_times() {
    for (wants, what) in [
        (Wants::Relay(4), "4 connections"),
        (Wants::Tcp, "TCP"),
        (Wants::Steady(150.0), "UDP"),
    ] {
        for line in [98.0, 38.0] {
            let mut p = Path::new(line, 1.2e6, 0.0).with(1, wants, None);
            let learned = Learned {
                rate: 38.2 * MBIT,
                firm: 97.0 * MBIT,
                loss: 0.0,
                t: 0.0,
            };
            p.law.tunnels.insert(1, Tunnel::new(Some(learned), 0.0));
            p.run(2.0);
            p.reset();
            p.run(4.0);
            let soon = p.rate();
            p.run(4.0);
            p.reset();
            p.run(20.0);
            println!(
                "{what}, line of {line}: {soon:.1} Mbit/s from 2 to 6 s, {:.1} from 10 s on with {:.2} % lost, limit {:.1?}, {:?}",
                p.rate(),
                p.loss() * 100.0,
                p.limit(1),
                p.said
            );
            assert!(soon > line * 0.9, "{what} {line}: {soon}");
            assert!(p.rate() > line * 0.95, "{what} {line}: {}", p.rate());
            assert!(p.loss() < 0.01, "{what} {line}: {}", p.loss());
        }
    }
}

/// A transfer begins on a line that loses some packets by chance, far below
/// what it carries. The first limit comes of that loss. That the rate does not
/// matter shows soon, and the limit does not stay far too low for seconds. (What
/// came out over the first second, with the beginning, was taken for what the path
/// carried then. No cut went below that, and up to eight came one after the other.)
#[test]
fn chance_loss_at_the_start_holds_nothing_down_for_long() {
    let mut bad = Vec::new();
    // (The bounds are for what it does now, the rules before missed the second and
    // the third. A burst that fills the buffer first still holds it down longest.)
    for (wants, trip, what, bound) in [
        (Wants::Relay(4), 0.06, "4 connections", 3.0),
        (Wants::Starts(2.0), 0.12, "a slow start", 9.5),
        (Wants::Starts(3.0), 0.16, "a slower start", 4.0),
        (Wants::Grows, 0.06, "grows", 5.0),
    ] {
        for random in [0.03, 0.05] {
            let mut held = Vec::new();
            for seed in 1..=8 {
                let mut p = Path::new(100.0, 300e3, random)
                    .with(1, wants, None)
                    .delayed(Delays {
                        sway: 0.03,
                        lanes: 0.008,
                        passes: false,
                    });
                (p.seed, p.trip) = (seed * 31, trip);
                // (How long it has a limit far below the line.)
                let mut low = 0.0;
                while p.now < 20.0 {
                    p.run(0.1);
                    if p.limit(1).is_some_and(|l| l < 60.0) {
                        low += 0.1;
                    }
                }
                held.push(low);
            }
            let most = held.iter().copied().fold(0.0, f64::max);
            println!("{what}, {random} lost: held down for {held:.1?} s");
            if most > bound {
                bad.push((what, random, most));
            }
        }
    }
    assert!(bad.is_empty(), "{bad:.1?}");
}

/// The end of a try in which the buffer ran over and the connections paused
/// right after it: of those rounds little was sent, so what arrived of them says
/// nothing of the path. (A line of 98 Mbit/s: the limit went from 95 to 38.)
#[test]
fn rounds_that_sent_little_do_not_say_what_the_path_carries() {
    for (rounds, what) in [
        (
            vec![(1700.0, 0.0), (1650.0, 250.0), (700.0, 130.0), (600.0, 0.0)],
            "one full round that lost",
        ),
        (
            vec![
                (1700.0, 0.0),
                (1680.0, 90.0),
                (1650.0, 250.0),
                (700.0, 130.0),
                (500.0, 0.0),
            ],
            "two",
        ),
    ] {
        let from = 95.0 * MBIT;
        let mut t = lost_of(&rounds);
        t.limit = Some(from);
        t.state = State::Probe {
            from,
            step: 0.04,
            began: 1.0,
            delay: None,
        };
        let mut law = Law::default();
        law.tunnels.insert(1_u8, t);
        law.try_goes_on(&1, 2.1);
        let t = &law.tunnels[&1];
        let limit = t.limit.unwrap() / MBIT;
        println!("{what}: {:?} {limit:.1}", t.state);
        assert!(!t.trying(), "{what}: the try goes on");
        assert!(limit > 85.0, "{what}: {limit}");
    }
}

/// A buffer that runs over during a try, while the connections pause now and
/// then: what little of a round arrives then is not what the path carries. The
/// limit stays near it, and what lowers it says so.
#[test]
fn a_pause_during_a_try_does_not_lower_the_limit_far() {
    let mut worst = Vec::new();
    for (wants, what) in [
        (Wants::Swings(110.0), "swings"),
        (Wants::Relay(4), "4 connections"),
        (Wants::Relay(1), "1 connection"),
        (Wants::Tcp, "TCP"),
    ] {
        for (buffer, sway) in [(1.2e6, 0.05), (1.2e6, 0.0), (3e5, 0.03), (3e6, 0.03)] {
            let mut least: (f64, u64, f64) = (f64::INFINITY, 0, 0.0);
            for seed in 1..=12 {
                let mut p = Path::new(98.0, buffer, 0.0)
                    .with(1, wants, Some(104.4))
                    .delayed(Delays {
                        sway,
                        lanes: 0.01,
                        passes: true,
                    });
                p.seed = seed * 77;
                p.run(8.0);
                while p.now < 60.0 {
                    p.step();
                    if let Some(limit) = p.limit(1).filter(|l| *l < least.0) {
                        least = (limit, seed, p.now);
                    }
                }
            }
            println!("{what}, buffer {buffer}, sway {sway}: least {least:.1?}");
            worst.push((least.0, what, buffer, sway));
        }
    }
    for (least, what, buffer, sway) in worst {
        assert!(least > 98.0 * 0.8, "{what} {buffer} {sway}: {least}");
    }
}

/// `blocks` of 5 s on 4 lanes and on `other` in turns, as `lanes = auto`
/// compares them; the path carries `rates` (Mbit/s) on them. What got through
/// and the share lost of each block, those on `other` second.
fn compare(p: &mut Path, other: u8, rates: (f64, f64), blocks: u32) -> Vec<[(f64, f64); 2]> {
    let mut block = |lanes: u8, rate: f64| {
        let now = Lanes {
            usual: 4,
            now: lanes,
            other: Some(other),
            still: true,
        };
        p.rate = rate * MBIT;
        p.law.tunnels.get_mut(&1).unwrap().set_lanes(now, p.now);
        p.reset();
        p.run(5.0);
        (p.rate(), p.loss())
    };
    (0..blocks)
        .map(|_| [block(4, rates.0), block(other, rates.1)])
        .collect()
}

/// How `lanes = auto` left the comparison, with `lanes` that hold.
fn ends_with(p: &mut Path, lanes: u8) {
    let over = Lanes {
        usual: lanes,
        now: lanes,
        ..Lanes::default()
    };
    p.law.tunnels.get_mut(&1).unwrap().set_lanes(over, p.now);
}

/// Where another number of lanes carries the same the limit stays, and no more
/// is lost than otherwise: neither on fewer, nor on more, where it tries at
/// once whether there is more.
#[test]
fn a_comparison_of_lanes_loses_no_more_than_usual() {
    for (wants, buffer) in [
        (Wants::Steady(130.0), 60e3),
        (Wants::Relay(4), 60e3),
        (Wants::Tcp, 60e3),
    ] {
        for other in [2, 8] {
            let mut p = Path::new(100.0, buffer, 0.0).with(1, wants, None);
            ends_with(&mut p, 4);
            p.run(30.0);
            let before = p.limit(1).unwrap();
            p.reset();
            p.run(30.0);
            let usual = p.loss();
            let blocks = compare(&mut p, other, (100.0, 100.0), 6);
            ends_with(&mut p, 4);
            let after = p.limit(1).unwrap();
            assert!((after / before - 1.0).abs() < 0.03, "{before} {after}");
            let what = format!("{wants:?} {other}, {usual} else: {blocks:?}");
            for [(four, lost), (there, lost_there)] in &blocks {
                assert!((there / four - 1.0).abs() < 0.04, "{what}");
                assert!(lost.max(*lost_there) < usual + 0.02, "{what}");
            }
            let all: f64 = blocks.iter().flatten().map(|(_, lost)| lost).sum();
            assert!(all / 12.0 < usual + 0.004, "{what}");
        }
    }
}

/// With a limit per lane each number has its own: fewer lanes are cut once and
/// not in every block, more find what they carry in the first of them, and
/// the number that holds keeps its own.
#[test]
fn each_number_of_lanes_has_a_limit_of_its_own() {
    for wants in [Wants::Steady(130.0), Wants::Relay(4)] {
        for (other, carries) in [(2, 24.0), (8, 96.0)] {
            let mut p = Path::new(48.0, 60e3, 0.0).with(1, wants, None);
            ends_with(&mut p, 4);
            p.run(40.0);
            let four = p.limit(1).unwrap();
            assert!((45.0..=48.0).contains(&four), "{four}");
            let blocks = compare(&mut p, other, (48.0, carries), 4);
            let what = format!("{wants:?} {other}: {blocks:?}");
            for (n, [(rate, lost), (there, lost_there)]) in blocks.iter().enumerate() {
                assert!((44.0..=48.1).contains(rate), "{what}");
                assert!(*lost < 0.01, "{what}");
                // (What the cut takes, once.)
                assert!(*lost_there < if n == 0 { 0.3 } else { 0.015 }, "{what}");
                let least = if n == 0 { 0.6 } else { 0.9 };
                assert!(*there > carries * least, "{what}");
            }
            // The one that holds goes on with what it had, the other one with
            // what was found for it.
            let mut q = p;
            ends_with(&mut q, if other == 8 { 8 } else { 4 });
            let expected = if other == 8 { carries } else { 48.0 };
            let limit = q.limit(1).unwrap();
            assert!((limit / expected - 1.0).abs() < 0.08, "{what}: {limit}");
            assert!(q.law.tunnels[&1].parked.is_none());
        }
    }
}

/// What is known of the other number goes with the limit of the one that
/// holds; and that one is there again however the comparison ended.
#[test]
fn what_is_known_of_other_lanes_follows_the_line() {
    let lanes = |usual, now, other| Lanes {
        usual,
        now,
        other,
        still: true,
    };
    let start = || {
        let mut t = Tunnel::new(None, 0.0);
        t.limit = Some(100.0 * MBIT);
        assert!(!t.set_lanes(lanes(4, 4, None), 1.0));
        assert!(t.set_lanes(lanes(4, 2, Some(2)), 2.0));
        assert!(t.on_other() && t.usual().limit == Some(100.0 * MBIT));
        t.limit = Some(60.0 * MBIT);
        t
    };
    let is = |t: &Tunnel, rate: f64| (t.limit.unwrap() / MBIT - rate).abs() < 0.01;
    let mut t = start();
    assert!(t.set_lanes(lanes(4, 4, Some(2)), 7.0) && is(&t, 100.0));
    // (The line got slower meanwhile.)
    t.limit = Some(50.0 * MBIT);
    assert!(t.set_lanes(lanes(4, 2, Some(2)), 12.0) && is(&t, 30.0));
    assert!(t.set_lanes(lanes(4, 4, Some(2)), 17.0) && is(&t, 50.0));
    // (Nothing holds it back any more: what was known is too old.)
    t.limit = None;
    assert!(t.set_lanes(lanes(4, 2, Some(2)), 22.0) && t.limit.is_none());
    // It ends in a block with the other number: that one holds from now on,
    // or the usual one goes on, also where nothing finds the number now.
    let mut t = start();
    assert!(!t.set_lanes(lanes(2, 2, None), 7.0) && is(&t, 60.0));
    assert!(t.parked.is_none());
    for after in [lanes(4, 4, None), Lanes::default()] {
        let mut t = start();
        assert!(t.set_lanes(after, 7.0) && is(&t, 100.0));
        assert!(t.parked.is_none() && !t.on_other());
    }
    // (More lanes carried more: what they left is let go first.)
    let mut t = Tunnel::new(None, 0.0);
    t.limit = Some(50.0 * MBIT);
    t.set_lanes(lanes(4, 4, None), 1.0);
    t.set_lanes(lanes(4, 8, Some(8)), 2.0);
    t.limit = Some(90.0 * MBIT);
    t.set_lanes(lanes(4, 4, Some(8)), 7.0);
    assert!(is(&t, 50.0) && t.limit(7.1).unwrap() < 45.0 * MBIT);
    assert!((7.7..8.2).contains(&t.since), "{}", t.since);
    assert_eq!(t.limit(8.2), t.limit);
    // Another number by the settings: with what there is.
    let mut t = start();
    assert!(t.set_lanes(lanes(4, 4, None), 7.0));
    assert!(!t.set_lanes(lanes(8, 8, None), 8.0) && is(&t, 100.0));
}

/// A limit switched on while the tunnel sends on the other number is that of
/// the number that holds, with what was learned before: what the block finds
/// is for the other one.
#[test]
fn a_limit_that_begins_within_a_comparison_is_not_for_the_other_number() {
    let lanes = |other, now| Lanes {
        usual: 4,
        now,
        other: Some(other),
        still: true,
    };
    for kept in [None, Some(100.0)] {
        let learned = kept.map(|rate| Learned {
            rate: rate * MBIT,
            firm: rate * MBIT,
            loss: 0.0,
            t: 0.0,
        });
        for (other, found) in [(2, 50.0), (8, 190.0)] {
            let mut t = Tunnel::new(learned, 0.0);
            let begins = t.limit;
            assert!(t.set_lanes(lanes(other, other), 0.0) && t.on_other());
            assert_eq!((t.limit, t.usual().limit), (begins, begins));
            t.limit = Some(found * MBIT);
            assert!(t.set_lanes(lanes(other, 4), 5.0) && !t.on_other());
            assert_eq!(t.limit, begins, "{kept:?} {other}");
            // The next block goes on with what the first one found, where the
            // number that holds has the same limit as then.
            assert!(t.set_lanes(lanes(other, other), 10.0));
            assert_eq!(t.limit, Some(found * MBIT));
        }
    }
    // On a line with a limit per lane, in the third of five seconds on two of
    // them: the four after it get what they carry at once.
    let mut p = Path::new(50.0, 60e3, 0.0).with(1, Wants::Steady(130.0), None);
    p.law
        .tunnels
        .get_mut(&1)
        .unwrap()
        .set_lanes(lanes(2, 2), 0.0);
    p.run(3.0);
    let two = p.limit(1).unwrap();
    assert!(two < 55.0, "{two}");
    p.rate = 100.0 * MBIT;
    p.law
        .tunnels
        .get_mut(&1)
        .unwrap()
        .set_lanes(lanes(2, 4), 3.0);
    p.run(1.0);
    p.reset();
    p.run(4.0);
    assert!(p.rate() > 88.0, "{} with {:?}", p.rate(), p.limit(1));
}

/// The first limit is on its way for some seconds, and then found.
#[test]
fn a_new_limit_says_how_long_it_learns() {
    let mut p = Path::new(100.0, 60e3, 0.0).with(1, Wants::Tcp, None);
    let mut learned = 0;
    for _ in 0..300 {
        p.run(0.1);
        learned += u32::from(p.law.tunnels[&1].learns(p.now));
    }
    assert!(!p.law.tunnels[&1].learns(p.now));
    assert!((1..200).contains(&learned), "{learned}");
}
