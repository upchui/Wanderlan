//! The connections that run without a verdict: those from before the start
//! of the daemon (a restart lets them run on), and those that passed
//! unchecked since (the tunnel or the server was away, too many came at
//! once). Once a test says something again they are tested after all, a few
//! a second, and a refused one is cut: nothing stays unchecked for good.
//!
//! The test is that of a new connection of the device to the same
//! destination, from a port of its own ([`test_flow`]): the firewall may
//! know the connection itself, where it began in the tunnel, and drops a
//! second SYN of it in silence. No answer cuts only after [`TRIES`] tests:
//! the connection ran so far, and a single test may get lost.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::{Duration, Instant};

use wanderlan_core::fwcheck::{self, Flow, ProbeKey, VERDICTS_MAX, VerdictKey};
use wanderlan_core::sys::fwcheck::Conn;

/// The tests a second of one breakout for connections that run (the
/// firewall may limit how often it answers; new connections go first).
pub const TESTS: usize = 20;
/// How often they are looked at while there is something to do.
pub const EVERY: Duration = Duration::from_secs(1);
/// The same at most, where none of them can be tested right now.
const SLOWEST: Duration = Duration::from_secs(30);
/// So many tests without an answer count as none,
const TRIES: u8 = 3;
/// so long apart.
const RETRY: Duration = Duration::from_secs(5);

/// Which connections of a breakout have no verdict.
#[derive(Debug, PartialEq, Eq)]
enum Which {
    /// Every one that runs when they are looked at next.
    All,
    These(HashSet<Conn>),
}

/// The connections of one breakout without a verdict.
#[derive(Debug)]
pub struct Open {
    which: Which,
    /// The targets whose tests got no answer: how many, and when the last
    /// one ended.
    silent: HashMap<VerdictKey, (u8, Instant)>,
    /// When they are looked at next, and the time to the look after it.
    pub next: Instant,
    wait: Duration,
}

impl Open {
    /// Every one that runs.
    pub fn all(now: Instant) -> Self {
        Self::of(Which::All, now)
    }

    /// None yet.
    pub fn none(now: Instant) -> Self {
        Self::of(Which::These(HashSet::new()), now)
    }

    fn of(which: Which, now: Instant) -> Self {
        Self {
            which,
            silent: HashMap::new(),
            next: now + EVERY,
            wait: EVERY,
        }
    }

    /// `conns` pass without a verdict (more than the sets of the table hold:
    /// every one is looked at).
    pub fn add(&mut self, conns: impl IntoIterator<Item = Conn>, now: Instant) {
        if let Which::These(these) = &mut self.which {
            these.extend(conns);
            if these.len() > VERDICTS_MAX as usize {
                self.which = Which::All;
            }
        }
        self.soon(now);
    }

    /// Something is new: the next look comes soon again.
    pub fn soon(&mut self, now: Instant) {
        self.wait = EVERY;
        self.next = self.next.min(now + EVERY);
    }

    /// Those of the `running` ones without a verdict, by target, with every
    /// connection there that runs. The others are forgotten: they ended.
    pub fn running(&mut self, running: &[Conn]) -> BTreeMap<VerdictKey, Vec<Conn>> {
        let mut targets: BTreeMap<VerdictKey, Vec<Conn>> = BTreeMap::new();
        for c in running {
            targets.entry(target_of(c)).or_default().push(*c);
        }
        let these: HashSet<Conn> = match &self.which {
            Which::All => running.iter().copied().collect(),
            Which::These(these) => running
                .iter()
                .filter(|c| these.contains(c))
                .copied()
                .collect(),
        };
        targets.retain(|_, conns| conns.iter().any(|c| these.contains(c)));
        self.which = Which::These(these);
        self.silent.retain(|k, _| targets.contains_key(k));
        targets
    }

    /// The target `key` has a verdict.
    pub fn settled(&mut self, key: &VerdictKey) {
        if let Which::These(these) = &mut self.which {
            these.retain(|c| target_of(c) != *key);
        }
        self.silent.remove(key);
    }

    /// A test of `key` got no answer: whether that counts now.
    pub fn unanswered(&mut self, key: VerdictKey, now: Instant) -> bool {
        let (tries, at) = self.silent.entry(key).or_insert((0, now));
        *tries += 1;
        *at = now;
        *tries >= TRIES
    }

    /// Whether `key` may be tested at `now`.
    pub fn may(&self, key: &VerdictKey, now: Instant) -> bool {
        self.silent
            .get(key)
            .is_none_or(|(_, at)| now >= *at + RETRY)
    }

    /// They were looked at, and some are left: when that comes again
    /// (`moved`: something came of it).
    pub fn looked(&mut self, moved: bool, now: Instant) {
        self.wait = if moved {
            EVERY
        } else {
            (self.wait * 2).min(SLOWEST)
        };
        self.next = now + self.wait;
    }

    /// Whether every connection has a verdict.
    pub fn is_done(&self) -> bool {
        matches!(&self.which, Which::These(these) if these.is_empty())
    }
}

/// What a verdict about `conn` holds for.
fn target_of(conn: &Conn) -> VerdictKey {
    VerdictKey {
        device: conn.src,
        proto: conn.proto,
        remote: conn.dst,
        port: if fwcheck::is_icmp(conn.proto) {
            0
        } else {
            conn.dport
        },
    }
}

/// A new connection of the device to the target `key`, from the port
/// `port`.
pub fn test_flow(key: &VerdictKey, port: u16) -> Flow {
    Flow {
        key: ProbeKey {
            family: fwcheck::family_of(key.device),
            proto: key.proto,
            device_port: port,
            remote_port: key.port,
            device: key.device,
            remote: key.remote,
        },
        seq: 1,
        running: false,
    }
}

/// A port for a test, that none of `conns` uses: from `random` on in the
/// range of the short-lived ones.
pub fn test_port(random: u16, conns: &[Conn]) -> u16 {
    const FIRST: u16 = 49_152;
    (0..=u16::MAX - FIRST)
        .map(|n| FIRST + (random.wrapping_add(n) % (u16::MAX - FIRST + 1)))
        .find(|p| conns.iter().all(|c| c.sport != *p))
        .unwrap_or(FIRST)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn(sport: u16, port: u16) -> Conn {
        Conn {
            proto: fwcheck::PROTO_TCP,
            src: "10.20.0.5".parse().unwrap(),
            dst: "203.0.113.5".parse().unwrap(),
            sport,
            dport: port,
        }
    }

    #[test]
    fn those_of_before_the_start_are_tested_until_each_has_a_verdict() {
        let now = Instant::now();
        let mut open = Open::all(now);
        assert!(!open.is_done(), "not looked at yet");
        let running = [conn(1, 443), conn(2, 443), conn(3, 25)];
        let targets = open.running(&running);
        assert_eq!(targets.len(), 2);
        let https = target_of(&running[0]);
        assert_eq!(targets[&https], running[..2]);
        open.settled(&https);
        // One that came since had its own test: only the rest is left.
        let later = [conn(2, 443), conn(3, 25), conn(4, 80)];
        let left: Vec<VerdictKey> = open.running(&later).into_keys().collect();
        assert_eq!(left, [target_of(&running[2])]);
        // It ended.
        assert!(open.running(&later[..1]).is_empty());
        assert!(open.is_done());
    }

    #[test]
    fn one_that_passed_unchecked_is_tested_with_all_of_its_target() {
        let now = Instant::now();
        let mut open = Open::none(now);
        assert!(open.is_done());
        open.add([conn(2, 443)], now);
        let running = [conn(1, 443), conn(2, 443), conn(3, 25)];
        let targets = open.running(&running);
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[&target_of(&running[0])], running[..2]);
        // Too many to remember: every one.
        let many = (0..=VERDICTS_MAX).map(|n| {
            let [_, a, b, c] = n.to_be_bytes();
            Conn {
                src: std::net::Ipv4Addr::new(10, a, b, c).into(),
                ..conn(1, 443)
            }
        });
        open.add(many, now);
        assert_eq!(open.running(&running).len(), 2);
    }

    #[test]
    fn only_the_third_test_without_an_answer_counts() {
        let now = Instant::now();
        let later = |s| now + Duration::from_secs(s);
        let mut open = Open::all(now);
        let running = [conn(1, 443)];
        let key = target_of(&running[0]);
        open.running(&running);
        assert!(open.may(&key, now));
        assert!(!open.unanswered(key, now));
        assert!(!open.may(&key, later(4)));
        assert!(open.may(&key, later(5)));
        assert!(!open.unanswered(key, later(6)));
        assert!(open.unanswered(key, later(12)));
    }

    #[test]
    fn a_test_takes_a_port_no_connection_uses() {
        let used = conn(49_152 + 7, 443);
        assert_eq!(test_port(7, &[]), 49_152 + 7);
        assert_eq!(test_port(7, &[used]), 49_152 + 8);
        let last = conn(u16::MAX, 443);
        assert_eq!(test_port(16_383, &[last]), 49_152);
        let flow = test_flow(&target_of(&used), 50_000);
        assert_eq!(flow.verdict_key(), target_of(&used));
        assert!(!flow.running);
    }

    #[test]
    fn looks_come_slower_while_nothing_can_be_tested() {
        let now = Instant::now();
        let mut open = Open::all(now);
        for wait in [2, 4, 8, 16, 30, 30] {
            open.looked(false, now);
            assert_eq!(open.next, now + Duration::from_secs(wait));
        }
        open.soon(now);
        assert_eq!(open.next, now + EVERY);
        open.looked(true, now);
        assert_eq!(open.next, now + EVERY);
    }
}
