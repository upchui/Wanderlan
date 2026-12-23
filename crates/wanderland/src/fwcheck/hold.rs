//! The new connections of the strict breakouts that wait for a verdict (see
//! [`wanderlan_core::fwcheck::strict`]): which packets wait, in which order
//! their tests go out, and when one has waited long enough. Only the
//! bookkeeping: the packets themselves are in the kernel, and
//! [`super::strict`] sends the tests and gives the verdicts.
//!
//! One test serves every connection of a device to the same target. Its
//! packets leave in the order they came. Everything has a limit, and beyond
//! it a connection is refused, never let through:
//!
//! * [`TOTAL_PACKETS`] and [`TOTAL_BYTES`] in all; the last quarter of them
//!   only for devices with few waiting targets ([`FEW`]), so that one
//!   device that opens very many leaves room for the others;
//! * [`DEVICE_TARGETS`] and [`DEVICE_BYTES`] for one device;
//! * [`FLOW_PACKETS`] and [`FLOW_BYTES`] for one connection: what is beyond
//!   is dropped and the connection waits on (its program sends on without
//!   an answer, as over a slow line);
//! * the tests go out at the pace the firewall answers at
//!   ([`TESTS_V4`], [`TESTS_V6`] a second), the devices in turn.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::time::{Duration, Instant};

use wanderlan_core::fwcheck::strict::Target;
use wanderlan_core::fwcheck::{Flow, PROTO_UDP, ProbeKey};

/// The most packets that wait at once. (The kernel finds a packet by going
/// through the queue, so this bounds the work of a verdict too.)
pub const TOTAL_PACKETS: usize = 2048;
/// Their most bytes: they are in the memory of the kernel.
const TOTAL_BYTES: usize = 8 << 20;
/// The most targets one device (by its MAC address) waits for.
const DEVICE_TARGETS: usize = 128;
/// The most bytes of one device.
const DEVICE_BYTES: usize = 256 << 10;
/// A device that waits for no more targets than this has few.
const FEW: usize = 8;
/// The most packets of one connection that wait.
const FLOW_PACKETS: usize = 16;
/// Their most bytes.
const FLOW_BYTES: usize = 64 << 10;

/// Tests a second over IPv4 (as in fast mode).
const TESTS_V4: u32 = 500;
/// Over IPv6: pf (FreeBSD) answers with at most 100 ICMPv6 errors a second;
/// a test beyond that would look like one without an answer.
const TESTS_V6: u32 = 80;
/// How long the tests of that time may go out at once.
const BURST: Duration = Duration::from_millis(200);

/// A test goes out a second time this long after the first, unless an
/// answer came: one lost packet makes no verdict.
const RESEND_AFTER: Duration = Duration::from_millis(300);
/// And then this often until it went out [`TESTS_SOON`] times (within the
/// default wait): on a line that is full two in a row get lost now and then,
/// and that would refuse an allowed target.
const RESEND_SOON: Duration = Duration::from_millis(175);
const TESTS_SOON: u32 = 5;
/// And then this often, as long as it waits: what began while the server
/// was away for a moment gets its answer once it is back.
const RESEND_EVERY: Duration = Duration::from_secs(1);

/// How long after a test went out for the `tests`th time it goes out again
/// (in fast mode too).
pub fn resend_after(tests: u32) -> Duration {
    match tests {
        0 | 1 => RESEND_AFTER,
        2..TESTS_SOON => RESEND_SOON,
        _ => RESEND_EVERY,
    }
}

/// A packet in the queue of the kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Packet {
    /// Its number there.
    pub id: u32,
    pub len: usize,
    /// The connection it belongs to.
    pub flow: ProbeKey,
}

/// What becomes of a packet that arrives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arrived {
    /// It waits: the first one to its target (which needs a test).
    First,
    /// It waits with others to the same target.
    Waits,
    /// Beyond what one connection may have waiting, or the same SYN or ping
    /// again:
    /// dropped without an answer.
    Beyond,
    /// Beyond a limit of its device or of all: refused.
    Full,
}

/// One target for which packets wait.
#[derive(Debug, Clone)]
pub struct Waiting {
    /// The connection that came first: its test is made of it.
    pub flow: Flow,
    /// The device.
    pub device: [u8; 6],
    /// When its first packet came, and how long it waits at most.
    pub since: Instant,
    pub until: Instant,
    /// When its test went out first; `None`: not yet.
    pub sent: Option<Instant>,
    /// How often it went out.
    tests: u32,
    /// When it goes out again, unless an answer comes.
    again: Option<Instant>,
    /// The server was asked whether it is there, because no answer came.
    asked: bool,
    /// The server answered something after the test went out.
    pub server_there: bool,
    /// The packets, in their order.
    pub packets: Vec<Packet>,
    bytes: usize,
}

impl Waiting {
    /// How long it waits in all.
    fn wait(&self) -> Duration {
        self.until.saturating_duration_since(self.since)
    }
}

/// What a target needs now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Due {
    /// It has waited as long as it may: refused.
    Over,
    /// Half of the time passed without an answer: is the server there?
    Ask,
}

/// What one device has waiting.
#[derive(Debug, Default)]
struct Device {
    targets: usize,
    bytes: usize,
    /// Its targets whose test is to go out, in their order.
    tests: VecDeque<Target>,
}

/// Tests a family may still send.
#[derive(Debug)]
struct Pace {
    per_second: u32,
    /// When the next one would go out at an even pace.
    next: Option<Instant>,
}

impl Pace {
    const fn new(per_second: u32) -> Self {
        Self {
            per_second,
            next: None,
        }
    }

    /// Takes one at `now`; false: none is left yet.
    fn take(&mut self, now: Instant) -> bool {
        // (What was not used for a while adds up to the burst.)
        let full = now.checked_sub(BURST).unwrap_or(now);
        let next = self.next.map_or(full, |n| n.max(full));
        if next > now {
            return false;
        }
        self.next = Some(next + Duration::from_secs(1) / self.per_second);
        true
    }
}

/// Everything that waits.
#[derive(Debug)]
pub struct Hold {
    waiting: HashMap<Target, Waiting>,
    devices: HashMap<[u8; 6], Device>,
    /// The devices with tests to send, in turn.
    turns: VecDeque<[u8; 6]>,
    v4: Pace,
    v6: Pace,
    packets: usize,
    bytes: usize,
}

impl Default for Hold {
    fn default() -> Self {
        Self {
            waiting: HashMap::new(),
            devices: HashMap::new(),
            turns: VecDeque::new(),
            v4: Pace::new(TESTS_V4),
            v6: Pace::new(TESTS_V6),
            packets: 0,
            bytes: 0,
        }
    }
}

impl Hold {
    /// A packet `id` of `len` bytes of `device`, the first bytes of which
    /// say `flow`, arrives in the queue at `now` on its way to `target`. A
    /// new target waits `wait` at most.
    pub fn arrive(
        &mut self,
        target: Target,
        flow: &Flow,
        device: [u8; 6],
        (id, len): (u32, usize),
        wait: Duration,
        now: Instant,
    ) -> Arrived {
        let packet = Packet {
            id,
            len,
            flow: flow.key,
        };
        let known = self.devices.get(&device);
        let (targets, bytes) = known.map_or((0, 0), |d| (d.targets, d.bytes));
        let first = !self.waiting.contains_key(&target);
        // Room in all, and the last quarter only for who has few.
        let room = |most: usize, used: usize, more: usize| {
            used + more <= if targets <= FEW { most } else { most / 4 * 3 }
        };
        let full = !room(TOTAL_PACKETS, self.packets, 1)
            || !room(TOTAL_BYTES, self.bytes, len)
            || bytes + len > DEVICE_BYTES;
        if first {
            if full || targets >= DEVICE_TARGETS {
                return Arrived::Full;
            }
            self.waiting.insert(
                target,
                Waiting {
                    flow: *flow,
                    device,
                    since: now,
                    until: now + wait,
                    sent: None,
                    tests: 0,
                    again: None,
                    asked: false,
                    server_there: false,
                    packets: Vec::new(),
                    bytes: 0,
                },
            );
            self.devices.entry(device).or_default().targets += 1;
            self.queue_test(target, device);
        }
        let Some(w) = self.waiting.get_mut(&target) else {
            return Arrived::Full;
        };
        if !first {
            let own = w.packets.iter().filter(|p| p.flow == packet.flow);
            let (count, size) = own.fold((0, 0), |(n, b), p| (n + 1, b + p.len));
            // (TCP has only its SYN here: another one is the same again.
            // Of a ping the kernel lets only the first one through, see
            // [`strict::gate_postrouting`].)
            if count > 0 && packet.flow.proto != PROTO_UDP
                || count >= FLOW_PACKETS
                || count > 0 && size + len > FLOW_BYTES
            {
                return Arrived::Beyond;
            }
            if full {
                return if count > 0 {
                    Arrived::Beyond
                } else {
                    Arrived::Full
                };
            }
        }
        w.packets.push(packet);
        w.bytes += len;
        // (The device that came first bears them: the same address from
        // another MAC address is the same target.)
        if let Some(d) = self.devices.get_mut(&w.device) {
            d.bytes += len;
        }
        self.packets += 1;
        self.bytes += len;
        if first {
            Arrived::First
        } else {
            Arrived::Waits
        }
    }

    /// The test of `target` is to go out (again) when its device has its
    /// turn.
    fn queue_test(&mut self, target: Target, device: [u8; 6]) {
        let d = self.devices.entry(device).or_default();
        if d.tests.is_empty() {
            self.turns.push_back(device);
        }
        // (One that was decided and came again may be there still.)
        if !d.tests.contains(&target) {
            d.tests.push_back(target);
        }
    }

    /// The targets whose test goes out at `now`: as many as the pace has,
    /// the devices in turn. One `ready` says no to (nobody to send it to
    /// yet) keeps its place. The caller sends them, and says with
    /// [`Self::sent`] which went out.
    pub fn tests(&mut self, now: Instant, ready: impl Fn(&Target) -> bool) -> Vec<Target> {
        let mut out = Vec::new();
        // Each device once around without one that can go: nothing more to
        // do now.
        let mut idle = 0;
        while idle < self.turns.len() {
            let Some(mac) = self.turns.pop_front() else {
                break;
            };
            let Some(device) = self.devices.get_mut(&mac) else {
                continue;
            };
            // (What was decided meanwhile needs no test.)
            let waiting = &self.waiting;
            device.tests.retain(|t| waiting.contains_key(t));
            let mut taken = None;
            for (i, target) in device.tests.iter().enumerate() {
                if !ready(target) {
                    continue;
                }
                let pace = if target.key.device.is_ipv4() {
                    &mut self.v4
                } else {
                    &mut self.v6
                };
                if pace.take(now) {
                    taken = Some(i);
                    break;
                }
                // (The other family may have some left.)
            }
            match taken.and_then(|i| device.tests.remove(i)) {
                Some(target) => {
                    out.push(target);
                    idle = 0;
                }
                None => idle += 1,
            }
            if !device.tests.is_empty() {
                self.turns.push_back(mac);
            }
        }
        out
    }

    /// The test of `target` went out at `now`.
    pub fn sent(&mut self, target: &Target, now: Instant) {
        if let Some(w) = self.waiting.get_mut(target) {
            w.tests = w.tests.saturating_add(1);
            let again = now + resend_after(w.tests);
            w.again = Some(again).filter(|at| *at < w.until);
            w.sent.get_or_insert(now);
        }
    }

    /// It could not be sent at `now`: it has its turn again, one that went
    /// out before a while later.
    pub fn unsent(&mut self, target: Target, now: Instant) {
        let Some(w) = self.waiting.get_mut(&target) else {
            return;
        };
        if w.sent.is_some() {
            w.again = Some(now + RESEND_EVERY).filter(|at| *at < w.until);
            return;
        }
        let device = w.device;
        self.queue_test(target, device);
    }

    /// What is due at `now`, the longest waiting first. Tests due again get
    /// their turn.
    pub fn due(&mut self, now: Instant) -> Vec<(Target, Due)> {
        let mut out: Vec<(Instant, Target, Due)> = Vec::new();
        let mut again = Vec::new();
        for (target, w) in &mut self.waiting {
            if now >= w.until {
                out.push((w.since, *target, Due::Over));
                continue;
            }
            if w.again.is_some_and(|at| now >= at) {
                w.again = None;
                again.push((*target, w.device));
            }
            if !w.asked && w.sent.is_some() && now >= w.since + w.wait() / 2 {
                w.asked = true;
                out.push((w.since, *target, Due::Ask));
            }
        }
        again.sort_unstable_by_key(|(t, _)| *t);
        for (target, device) in again {
            self.queue_test(target, device);
        }
        out.sort_unstable_by_key(|(since, target, _)| (*since, *target));
        out.into_iter().map(|(_, t, due)| (t, due)).collect()
    }

    /// When something is due next: a deadline, a question, a further test
    /// (the answers of those that went out are read in between).
    pub fn next(&self) -> Option<Instant> {
        self.waiting
            .values()
            .flat_map(|w| {
                let ask = (!w.asked && w.sent.is_some()).then(|| w.since + w.wait() / 2);
                [Some(w.until), ask, w.again]
            })
            .flatten()
            .min()
    }

    /// Tests that went out and wait for their answer.
    pub fn awaited(&self) -> impl Iterator<Item = (&Target, &Waiting)> {
        self.waiting.iter().filter(|(_, w)| w.sent.is_some())
    }

    /// The server answered something at `now` (a question, a test): a
    /// target without an answer of its own has a firewall that is silent.
    pub fn server_answered(&mut self, id: impl Fn(u16) -> bool, asked: Instant) {
        for (target, w) in &mut self.waiting {
            if id(target.id) && w.sent.is_some_and(|at| at <= asked) {
                w.server_there = true;
            }
        }
    }

    /// Whether a target of the routers `id` names waits for an answer of the
    /// server that came before its test went out.
    pub fn unheard(&self, id: impl Fn(u16) -> bool) -> bool {
        self.waiting
            .iter()
            .any(|(t, w)| w.asked && !w.server_there && id(t.id))
    }

    /// The verdict is made: `target` waits no more. Its packets in their
    /// order.
    pub fn take(&mut self, target: &Target) -> Option<Waiting> {
        let w = self.waiting.remove(target)?;
        self.packets = self.packets.saturating_sub(w.packets.len());
        self.bytes = self.bytes.saturating_sub(w.bytes);
        if let Some(d) = self.devices.get_mut(&w.device) {
            d.targets = d.targets.saturating_sub(1);
            d.bytes = d.bytes.saturating_sub(w.bytes);
            if d.targets == 0 {
                self.devices.remove(&w.device);
                self.turns.retain(|mac| *mac != w.device);
            }
        }
        Some(w)
    }

    /// The kernel dropped every packet that waited (the rules were written
    /// anew): the tests go on for what the devices send again.
    pub fn dropped(&mut self) {
        for w in self.waiting.values_mut() {
            w.packets.clear();
            w.bytes = 0;
        }
        for d in self.devices.values_mut() {
            d.bytes = 0;
        }
        self.packets = 0;
        self.bytes = 0;
    }

    /// Every target of the routers `id` names.
    pub fn of(&self, id: impl Fn(u16) -> bool) -> Vec<Target> {
        let mut out: Vec<(Instant, Target)> = self
            .waiting
            .iter()
            .filter(|(t, _)| id(t.id))
            .map(|(t, w)| (w.since, *t))
            .collect();
        out.sort_unstable();
        out.into_iter().map(|(_, t)| t).collect()
    }

    pub fn get(&self, target: &Target) -> Option<&Waiting> {
        self.waiting.get(target)
    }

    /// How many targets wait.
    pub fn len(&self) -> usize {
        self.waiting.len()
    }

    /// Nothing waits.
    pub fn is_empty(&self) -> bool {
        self.waiting.is_empty()
    }

    /// The connections that wait behind a router.
    pub fn connections(&self, id: u16) -> u64 {
        let flows = self.waiting.iter().filter(|(t, _)| t.id == id);
        flows
            .map(|(_, w)| {
                let mut seen: Vec<&ProbeKey> = Vec::new();
                for p in &w.packets {
                    if !seen.contains(&&p.flow) {
                        seen.push(&p.flow);
                    }
                }
                seen.len() as u64
            })
            .sum()
    }
}

/// How long connections waited in the last ten minutes: in steps of ten
/// seconds, so it costs little however many there are.
#[derive(Debug, Default)]
pub struct Times {
    /// By step (seconds since `start`, divided by [`Self::STEP`]): how
    /// many, their sum, the longest.
    steps: BTreeMap<u64, (u64, Duration, Duration)>,
    start: Option<Instant>,
}

impl Times {
    const STEP: u64 = 10;
    const STEPS: u64 = 60;

    fn step(&mut self, now: Instant) -> u64 {
        let start = *self.start.get_or_insert(now);
        let step = now.saturating_duration_since(start).as_secs() / Self::STEP;
        self.steps = self
            .steps
            .split_off(&(step + 1).saturating_sub(Self::STEPS));
        step
    }

    /// One that waited `time` got its verdict at `now`.
    pub fn add(&mut self, time: Duration, now: Instant) {
        let step = self.step(now);
        let (count, sum, most) = self.steps.entry(step).or_default();
        *count += 1;
        *sum += time;
        *most = (*most).max(time);
    }

    /// The mean and the longest; `None` without any.
    pub fn read(&mut self, now: Instant) -> Option<(Duration, Duration)> {
        self.step(now);
        let (count, sum, most) = self.steps.values().fold(
            (0u64, Duration::ZERO, Duration::ZERO),
            |(n, s, m), (count, sum, most)| (n + count, s + *sum, m.max(*most)),
        );
        let mean = sum.checked_div(u32::try_from(count).unwrap_or(u32::MAX))?;
        Some((mean, most))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wanderlan_core::fwcheck::{FAMILY_V4, FAMILY_V6, PROTO_ICMP, PROTO_TCP};

    const WAIT: Duration = Duration::from_secs(1);

    fn device(n: u8) -> [u8; 6] {
        [2, 0, 0, 0, 0, n]
    }

    /// The connection from `from` of the device `n` to the port `to`.
    fn flow(n: u8, proto: u8, from: u16, to: u16) -> Flow {
        Flow {
            key: ProbeKey {
                family: FAMILY_V4,
                proto,
                device_port: from,
                remote_port: to,
                device: std::net::IpAddr::from([10, 20, 0, n]),
                remote: "203.0.113.5".parse().unwrap(),
            },
            seq: 0,
            running: false,
        }
    }

    fn target(flow: &Flow) -> Target {
        Target {
            id: 20,
            key: flow.verdict_key(),
        }
    }

    /// One packet of `flow` from the device `n`.
    fn arrive(hold: &mut Hold, n: u8, flow: &Flow, id: u32, len: usize, now: Instant) -> Arrived {
        hold.arrive(target(flow), flow, device(n), (id, len), WAIT, now)
    }

    #[test]
    fn packets_leave_in_the_order_they_came() {
        let now = Instant::now();
        let mut hold = Hold::default();
        let (a, b) = (flow(5, PROTO_UDP, 4000, 443), flow(5, PROTO_UDP, 4001, 443));
        assert_eq!(arrive(&mut hold, 5, &a, 1, 1200, now), Arrived::First);
        // Another connection to the same target waits with it.
        assert_eq!(arrive(&mut hold, 5, &b, 2, 1200, now), Arrived::Waits);
        assert_eq!(arrive(&mut hold, 5, &a, 3, 1200, now), Arrived::Waits);
        assert_eq!((hold.len(), hold.connections(20)), (1, 2));
        assert_eq!(hold.tests(now, |_| true), [target(&a)], "one test");
        let w = hold.take(&target(&a)).unwrap();
        assert_eq!(
            w.packets.iter().map(|p| p.id).collect::<Vec<_>>(),
            [1, 2, 3]
        );
        assert!(hold.is_empty() && hold.devices.is_empty() && hold.turns.is_empty());
        assert_eq!((hold.packets, hold.bytes), (0, 0));
    }

    /// A connection has room for what programs send before the first
    /// answer; a SYN sent again is none.
    #[test]
    fn a_connection_keeps_its_first_packets() {
        let now = Instant::now();
        let mut hold = Hold::default();
        let quic = flow(5, PROTO_UDP, 4000, 443);
        let kept = (0..20)
            .filter(|i| arrive(&mut hold, 5, &quic, *i, 1200, now) != Arrived::Beyond)
            .count();
        assert_eq!(kept, FLOW_PACKETS);
        let tcp = flow(5, PROTO_TCP, 4000, 443);
        assert_eq!(arrive(&mut hold, 5, &tcp, 30, 60, now), Arrived::First);
        assert_eq!(arrive(&mut hold, 5, &tcp, 31, 60, now), Arrived::Beyond);
        let other = flow(5, PROTO_TCP, 4001, 443);
        assert_eq!(arrive(&mut hold, 5, &other, 32, 60, now), Arrived::Waits);
        let ping = flow(5, PROTO_ICMP, 77, 0);
        assert_eq!(arrive(&mut hold, 5, &ping, 33, 84, now), Arrived::First);
        assert_eq!(arrive(&mut hold, 5, &ping, 34, 84, now), Arrived::Beyond);
        // Large ones by their bytes.
        let big = flow(6, PROTO_UDP, 4000, 443);
        assert_eq!(arrive(&mut hold, 6, &big, 40, 60_000, now), Arrived::First);
        assert_eq!(arrive(&mut hold, 6, &big, 41, 60_000, now), Arrived::Beyond);
    }

    /// One device that opens very many is refused beyond its own limit; the
    /// others go on waiting as before.
    #[test]
    fn a_device_that_opens_many_leaves_room_for_the_others() {
        let now = Instant::now();
        let mut hold = Hold::default();
        let mut id = 0;
        let mut scan = |hold: &mut Hold, n: u8, count: u16| {
            (0..count)
                .filter(|port| {
                    id += 1;
                    arrive(hold, n, &flow(n, PROTO_TCP, 4000, *port), id, 60, now) == Arrived::First
                })
                .count()
        };
        assert_eq!(scan(&mut hold, 1, 1000), DEVICE_TARGETS);
        // Very many devices that do: the last quarter stays for those with
        // few.
        for n in 2..=40 {
            scan(&mut hold, n, 1000);
        }
        assert!(
            hold.packets <= TOTAL_PACKETS / 4 * 3 + 40 * (FEW + 1),
            "{}",
            hold.packets
        );
        assert_eq!(scan(&mut hold, 200, 5), 5);
        assert_eq!(scan(&mut hold, 201, 100), FEW + 1);
        // Bytes of one device.
        let mut hold = Hold::default();
        let fit = (0..100u16)
            .filter(|port| {
                arrive(&mut hold, 1, &flow(1, PROTO_UDP, 4000, *port), 1, 9000, now)
                    == Arrived::First
            })
            .count();
        assert_eq!(fit, DEVICE_BYTES / 9000);
    }

    /// The tests go out at their pace, the devices in turn: one that opens
    /// many does not make the others wait for all of its tests.
    #[test]
    fn the_devices_take_turns_with_their_tests() {
        let now = Instant::now();
        let mut hold = Hold::default();
        for port in 0..120 {
            arrive(&mut hold, 1, &flow(1, PROTO_TCP, 4000, port), 1, 60, now);
        }
        arrive(&mut hold, 2, &flow(2, PROTO_TCP, 4000, 443), 2, 60, now);
        let first = hold.tests(now, |_| true);
        let burst = (BURST.as_millis() * u128::from(TESTS_V4) / 1000) as usize;
        assert!(first.len() <= burst + 1, "{}", first.len());
        let turn = first
            .iter()
            .position(|t| t.key.device.to_string() == "10.20.0.2");
        assert!(turn.is_some_and(|at| at <= 1), "{turn:?}");
        // The rest at the pace, each once.
        let mut all = first.len();
        let mut at = now;
        while all < 121 {
            at += Duration::from_millis(10);
            let more = hold.tests(at, |_| true).len();
            assert!(more <= 6, "{more}");
            all += more;
        }
        assert!(hold.tests(at + WAIT, |_| true).is_empty());
        assert!(at - now <= Duration::from_millis(100), "{:?}", at - now);
        // IPv6 has a pace of its own, that of the answers of pf.
        let mut hold = Hold::default();
        for port in 0..100 {
            let mut v6 = flow(1, PROTO_TCP, 4000, port);
            v6.key.family = FAMILY_V6;
            v6.key.device = "2001:db8:20::5".parse().unwrap();
            v6.key.remote = "2001:db8::5".parse().unwrap();
            arrive(&mut hold, 1, &v6, 1, 80, now);
        }
        arrive(&mut hold, 2, &flow(2, PROTO_TCP, 4000, 443), 2, 60, now);
        let burst = (BURST.as_millis() * u128::from(TESTS_V6) / 1000) as usize;
        let tests = hold.tests(now, |_| true);
        assert!(tests.len() <= burst + 2, "{}", tests.len());
        assert!(tests.iter().any(|t| t.key.device.is_ipv4()));
    }

    /// Without a gateway to ask, a test waits for it without being lost.
    #[test]
    fn a_test_without_a_way_keeps_its_place() {
        let now = Instant::now();
        let mut hold = Hold::default();
        let f = flow(5, PROTO_TCP, 4000, 443);
        arrive(&mut hold, 5, &f, 1, 60, now);
        assert!(hold.tests(now, |_| false).is_empty());
        assert_eq!(hold.tests(now, |_| true), [target(&f)]);
        assert!(hold.tests(now, |_| true).is_empty(), "once");
        // Not sent after all: again.
        hold.unsent(target(&f), now);
        assert_eq!(hold.tests(now + BURST, |_| true), [target(&f)]);
        hold.sent(&target(&f), now);
        assert_eq!(hold.awaited().count(), 1);
    }

    /// Rules written anew: the device sends its SYN again, which waits for
    /// the test that is under way.
    #[test]
    fn what_the_kernel_dropped_may_come_again() {
        let now = Instant::now();
        let mut hold = Hold::default();
        let f = flow(5, PROTO_TCP, 4000, 443);
        arrive(&mut hold, 5, &f, 1, 60, now);
        hold.tests(now, |_| true);
        hold.sent(&target(&f), now);
        hold.dropped();
        assert_eq!((hold.len(), hold.packets, hold.bytes), (1, 0, 0));
        assert_eq!(arrive(&mut hold, 5, &f, 2, 60, now), Arrived::Waits);
        let w = hold.take(&target(&f)).unwrap();
        assert_eq!(w.packets.iter().map(|p| p.id).collect::<Vec<_>>(), [2]);
        assert!(hold.devices.is_empty());
    }

    /// The second test, the question for the server and the end, each once
    /// and in time.
    #[test]
    fn a_target_waits_no_longer_than_its_deadline() {
        let now = Instant::now();
        let ms = |n| now + Duration::from_millis(n);
        let mut hold = Hold::default();
        let f = flow(5, PROTO_TCP, 4000, 443);
        let t = target(&f);
        arrive(&mut hold, 5, &f, 1, 60, now);
        assert_eq!(hold.next(), Some(ms(1000)), "not sent: only the end");
        hold.tests(now, |_| true);
        hold.sent(&t, now);
        assert_eq!(hold.next(), Some(now + RESEND_AFTER));
        assert!(hold.due(ms(299)).is_empty() && hold.tests(ms(299), |_| true).is_empty());
        assert!(hold.due(ms(300)).is_empty());
        assert_eq!(hold.tests(ms(300), |_| true), [t]);
        hold.sent(&t, ms(300));
        assert_eq!(
            hold.get(&t).unwrap().sent,
            Some(now),
            "the first one counts"
        );
        assert_eq!(hold.due(ms(500)), [(t, Due::Ask)]);
        assert!(hold.due(ms(999)).is_empty());
        // The server answers a question sent after the test.
        hold.server_answered(|id| id == 30, ms(500));
        assert!(!hold.get(&t).unwrap().server_there, "another breakout's");
        assert!(hold.unheard(|id| id == 20) && !hold.unheard(|id| id == 30));
        hold.server_answered(|id| id == 20, ms(500));
        assert!(hold.get(&t).unwrap().server_there && !hold.unheard(|_| true));
        assert_eq!(hold.due(ms(1000)), [(t, Due::Over)]);
        assert_eq!(hold.of(|id| id == 20), [t]);
        assert!(hold.take(&t).is_some() && hold.take(&t).is_none());
        assert_eq!(hold.next(), None);
        // A short wait has no second test.
        hold.arrive(t, &f, device(5), (1, 60), Duration::from_millis(200), now);
        hold.tests(ms(1000), |_| true);
        hold.sent(&t, now);
        assert_eq!(hold.next(), Some(ms(100)));
    }

    /// With a long wait the test goes out every second: one of them comes
    /// after an outage that is shorter than the wait.
    #[test]
    fn the_test_goes_out_again_as_long_as_its_target_waits() {
        let now = Instant::now();
        let mut hold = Hold::default();
        let f = flow(5, PROTO_TCP, 4000, 443);
        let t = target(&f);
        hold.arrive(t, &f, device(5), (1, 60), Duration::from_secs(5), now);
        let mut out = Vec::new();
        for ms in (0..6000).step_by(10) {
            let at = now + Duration::from_millis(ms);
            if hold.due(at).contains(&(t, Due::Over)) {
                hold.take(&t);
            }
            for target in hold.tests(at, |_| true) {
                // (The tunnel is down for one of them.)
                if ms == 2840 {
                    hold.unsent(target, at);
                } else {
                    hold.sent(&target, at);
                }
                out.push(ms);
            }
        }
        assert_eq!(out, [0, 300, 480, 660, 840, 1840, 2840, 3840, 4840]);
    }

    #[test]
    fn the_waiting_times_are_those_of_the_last_ten_minutes() {
        let now = Instant::now();
        let ms = Duration::from_millis;
        let mut times = Times::default();
        assert_eq!(times.read(now), None);
        times.add(ms(10), now);
        times.add(ms(50), now + Duration::from_secs(300));
        let at = now + Duration::from_secs(590);
        assert_eq!(times.read(at), Some((ms(30), ms(50))));
        let at = now + Duration::from_secs(610);
        assert_eq!(times.read(at), Some((ms(50), ms(50))));
        assert_eq!(times.read(now + Duration::from_secs(3600)), None);
        assert!(times.steps.is_empty());
    }
}
