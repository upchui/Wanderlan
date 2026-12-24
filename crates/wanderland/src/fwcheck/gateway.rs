//! The gateways of `check_gateway`: their MAC addresses. Those named by an
//! address are asked for through the tunnel to the server (ARP, neighbour
//! discovery: [`wanderlan_core::fwcheck::ask`]), every [`EVERY`], and soon
//! again where one does not answer or a test got no answer (a pair of
//! firewalls changed over).
//!
//! Only what comes back through that tunnel counts. Two devices that both
//! say they have the address: none of them counts, the status says so.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use wanderlan_core::api::CheckedGateway;
use wanderlan_core::breakout::mac_text;
use wanderlan_core::config::{CheckGateway, Gateway};
use wanderlan_core::fwcheck::{FAMILY_V4, FAMILY_V6, ask};

use crate::rawframe::{self, Tap};

/// How often the addresses are asked for again.
pub const EVERY: Duration = Duration::from_secs(30);
/// How soon again where one is missing, or a test got no answer.
pub const SOON: Duration = Duration::from_secs(2);
/// How soon again after the tunnel to the server came ([`Gateways::over`]),
/// while none is known: without one no test says anything, and strict mode
/// refuses every new connection.
const QUICK: Duration = Duration::from_millis(300);
/// So many times, then [`SOON`].
const QUICK_TRIES: u32 = 10;
/// How long an answer is waited for.
const WAIT: Duration = Duration::from_millis(600);
/// How long after the last address answered another answer is waited for.
const MORE: Duration = Duration::from_millis(100);
/// An address keeps the MAC address it had for so many questions in a row
/// without an answer, to them or to a test ([`Gateways::spoke`]).
const KEPT: u32 = 3;

/// The MAC address of one address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Found {
    /// Its device answered; questions since without an answer.
    Mac([u8; 6], u32),
    /// Two devices answered.
    Two([u8; 6], [u8; 6]),
}

/// The gateways of one breakout.
#[derive(Debug, Clone, Default)]
pub struct Gateways {
    setting: CheckGateway,
    found: BTreeMap<IpAddr, Found>,
    /// When the addresses are asked for next (`None`: now).
    next: Option<Instant>,
    /// A question is under way.
    asking: bool,
    /// The tunnel they are behind.
    tunnel: Option<String>,
    /// The questions left that are asked again after [`QUICK`].
    quick: u32,
}

impl Gateways {
    pub fn new(setting: CheckGateway) -> Self {
        Self {
            setting,
            ..Self::default()
        }
    }

    /// They are behind `tunnel` now (`None`: there is none). Where it is
    /// another one, it just came: what was asked before went nowhere, and
    /// they are asked for at once.
    pub fn over(&mut self, tunnel: Option<&str>) {
        if tunnel.is_some() && self.tunnel.as_deref() != tunnel {
            self.next = None;
            self.quick = QUICK_TRIES;
        }
        self.tunnel = tunnel.map(str::to_string);
    }

    /// The setting they are from.
    pub fn setting(&self) -> CheckGateway {
        self.setting
    }

    fn mac_of(&self, gateway: Gateway) -> Option<[u8; 6]> {
        match gateway {
            Gateway::Mac(mac) => Some(mac),
            Gateway::Address(address) => match self.found.get(&address) {
                Some(Found::Mac(mac, _)) => Some(*mac),
                _ => None,
            },
        }
    }

    /// Where the tests of `family` go: to the first gateway of that family
    /// whose MAC address is known (one named by its MAC address serves
    /// both); without one to the first of the other family (one box routes
    /// both).
    pub fn target(&self, family: u8) -> Option<[u8; 6]> {
        let of = |family: u8| {
            self.setting
                .iter()
                .filter(move |g| match g {
                    Gateway::Mac(_) => true,
                    Gateway::Address(IpAddr::V4(_)) => family == FAMILY_V4,
                    Gateway::Address(IpAddr::V6(_)) => family == FAMILY_V6,
                })
                .find_map(|g| self.mac_of(g))
        };
        let other = if family == FAMILY_V4 {
            FAMILY_V6
        } else {
            FAMILY_V4
        };
        of(family).or_else(|| of(other))
    }

    /// Whether `mac` is one of them.
    pub fn is_one(&self, mac: [u8; 6]) -> bool {
        self.setting.iter().any(|g| self.mac_of(g) == Some(mac))
    }

    /// Why no test can go out: no gateway has a MAC address yet.
    pub fn missing(&self) -> Option<String> {
        if self.setting.iter().any(|g| self.mac_of(g).is_some()) {
            return None;
        }
        let two = self.found.iter().find_map(|(address, f)| match f {
            Found::Two(a, b) => Some(format!(
                "two devices answer for the gateway {address} ({}, {}): name it by its MAC address",
                mac_text(a),
                mac_text(b)
            )),
            Found::Mac(..) => None,
        });
        Some(two.unwrap_or_else(|| format!("the gateway {} does not answer", self.setting)))
    }

    /// Them for the status.
    pub fn status(&self) -> Vec<CheckedGateway> {
        self.setting
            .iter()
            .map(|g| CheckedGateway {
                gateway: g.to_string(),
                mac: self.mac_of(g).map(|m| mac_text(&m)),
            })
            .collect()
    }

    /// When they are asked for next; `None`: they need no question (all by
    /// MAC address), or one is under way.
    pub fn next(&self, now: Instant) -> Option<Instant> {
        (!self.asking && self.setting.addresses().next().is_some())
            .then(|| self.next.unwrap_or(now))
    }

    /// A test got no answer though the server is there: they are asked for
    /// soon.
    pub fn doubt(&mut self, now: Instant) {
        let soon = now + SOON;
        if self.next.is_some_and(|at| at > soon) {
            self.next = Some(soon);
        }
    }

    /// A test got an answer from `mac`: that gateway is there, whatever
    /// became of the questions to it, and keeps its MAC address for
    /// [`KEPT`] of them again. (One that was forgotten, or whose address
    /// two devices have, has to answer a question first.) Whether it is one
    /// of them.
    pub fn spoke(&mut self, mac: [u8; 6]) -> bool {
        for found in self.found.values_mut() {
            if let Found::Mac(of, missed) = found
                && *of == mac
            {
                *missed = 0;
            }
        }
        self.is_one(mac)
    }

    /// The addresses to ask for; [`Self::heard`] follows.
    pub fn ask(&mut self) -> Vec<IpAddr> {
        self.asking = true;
        self.setting.addresses().collect()
    }

    /// What was heard, by address (an error, or no tunnel: `None`, nothing
    /// was learned): whether something changed.
    pub fn heard(
        &mut self,
        heard: Option<&BTreeMap<IpAddr, BTreeSet<[u8; 6]>>>,
        now: Instant,
    ) -> bool {
        self.asking = false;
        let before = self.found.clone();
        for address in self.setting.addresses() {
            let Some(heard) = heard else { continue };
            let mut macs = heard.get(&address).into_iter().flatten().copied();
            let found = match (macs.next(), macs.next()) {
                (Some(one), None) => Some(Found::Mac(one, 0)),
                (Some(one), Some(two)) => Some(Found::Two(one, two)),
                (None, _) => match self.found.get(&address) {
                    Some(Found::Mac(mac, missed)) if missed + 1 < KEPT => {
                        Some(Found::Mac(*mac, missed + 1))
                    }
                    _ => None,
                },
            };
            match found {
                Some(found) => self.found.insert(address, found),
                None => self.found.remove(&address),
            };
        }
        // Soon again while one is about to be forgotten, or none is known.
        // (One of a pair that is down for long is asked for with the
        // others.)
        let missing = self.missing().is_some();
        let open = heard.is_none()
            || missing
            || (self.found.values()).any(|f| matches!(f, Found::Mac(_, missed) if *missed > 0));
        let wait = match open {
            true if missing && self.quick > 0 => {
                self.quick -= 1;
                QUICK
            }
            true => SOON,
            false => EVERY,
        };
        self.next = Some(now + wait);
        self.found != before
    }
}

/// Asks for the MAC addresses of `addresses` through `tunnel` in VLAN `vid`,
/// from the MAC address `source` of this box: who answered for each. Waits
/// for the answers: off the threads of the runtime.
pub fn ask_for(
    tunnel: &str,
    vid: u16,
    source: [u8; 6],
    addresses: &[IpAddr],
) -> io::Result<BTreeMap<IpAddr, BTreeSet<[u8; 6]>>> {
    let mut taps = Vec::new();
    if addresses.iter().any(IpAddr::is_ipv4) {
        taps.push(Tap::open(tunnel, ask::ETH_ARP, ask::ARP_START, Some(vid))?);
    }
    if addresses.iter().any(IpAddr::is_ipv6) {
        taps.push(Tap::open_adverts(tunnel, vid)?);
    }
    for address in addresses {
        rawframe::send(tunnel, &ask::question(*address, source, vid))?;
    }
    let mut heard: BTreeMap<IpAddr, BTreeSet<[u8; 6]>> = BTreeMap::new();
    let mut until = Instant::now() + WAIT;
    let mut all = false;
    let polled: Vec<&Tap> = taps.iter().collect();
    loop {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(heard);
        }
        Tap::poll(&polled, left.max(Duration::from_millis(1)));
        let mut buf = [0u8; 256];
        for tap in &taps {
            while let Some(len) = tap.try_recv(&mut buf) {
                if let Some((address, mac)) = buf.get(..len).and_then(ask::answer)
                    && addresses.contains(&address)
                {
                    heard.entry(address).or_default().insert(mac);
                }
            }
        }
        // All of them answered: a moment more for a second one.
        if !all && addresses.iter().all(|a| heard.contains_key(a)) {
            all = true;
            until = until.min(Instant::now() + MORE);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: [u8; 6] = [2, 0, 0, 0, 0, 1];
    const B: [u8; 6] = [2, 0, 0, 0, 0, 2];
    const C: [u8; 6] = [2, 0, 0, 0, 0, 3];

    fn gateways(text: &str) -> Gateways {
        Gateways::new(CheckGateway::parse(text).unwrap())
    }

    fn said(answers: &[(&str, &[[u8; 6]])]) -> BTreeMap<IpAddr, BTreeSet<[u8; 6]>> {
        answers
            .iter()
            .map(|(address, macs)| (address.parse().unwrap(), macs.iter().copied().collect()))
            .collect()
    }

    /// The tests go to the first gateway of their family, an answer counts
    /// from each: a pair with a shared address answers with its own.
    #[test]
    fn tests_go_to_the_first_and_answers_come_from_each() {
        let now = Instant::now();
        let mut g = gateways("10.20.0.1, 10.20.0.2, 10.20.0.3, fe80::1");
        assert_eq!(g.next(now), Some(now), "asked at once");
        assert!(g.missing().unwrap().contains("does not answer"));
        assert_eq!(g.ask().len(), 4);
        assert_eq!(g.next(now), None, "under way");
        let heard = said(&[("10.20.0.1", &[A]), ("10.20.0.2", &[B]), ("fe80::1", &[C])]);
        assert!(g.heard(Some(&heard), now));
        assert_eq!(g.missing(), None);
        assert_eq!(g.target(FAMILY_V4), Some(A));
        assert_eq!(g.target(FAMILY_V6), Some(C));
        assert!(g.is_one(A) && g.is_one(B) && g.is_one(C));
        assert!(!g.is_one([2, 0, 0, 0, 0, 4]));
        // One of the pair is not there: with the others again.
        assert_eq!(g.next(now), Some(now + EVERY));
        assert_eq!(g.status()[2].mac, None);
        assert_eq!(g.status()[0].mac.as_deref(), Some("02:00:00:00:00:01"));
    }

    #[test]
    fn one_address_serves_both_families_and_a_mac_address_needs_no_question() {
        let now = Instant::now();
        let mut g = gateways("10.20.0.1");
        g.ask();
        g.heard(Some(&said(&[("10.20.0.1", &[A])])), now);
        assert_eq!(g.target(FAMILY_V6), Some(A));
        assert_eq!(g.next(now), Some(now + EVERY));
        let g = gateways("02:00:00:00:00:02");
        assert_eq!(g.next(now), None);
        assert_eq!(g.missing(), None);
        assert_eq!(g.target(FAMILY_V4), Some(B));
    }

    /// A gateway that answers no more keeps its MAC address for a moment; a
    /// box that takes its place has it at once.
    #[test]
    fn a_gateway_that_goes_is_forgotten() {
        let now = Instant::now();
        let mut g = gateways("10.20.0.1");
        g.ask();
        g.heard(Some(&said(&[("10.20.0.1", &[A])])), now);
        for _ in 1..KEPT {
            g.ask();
            g.heard(Some(&said(&[])), now);
            assert_eq!(g.target(FAMILY_V4), Some(A));
            assert_eq!(g.next(now), Some(now + SOON));
        }
        // Nothing was asked (the tunnel is down): nothing is forgotten.
        g.ask();
        assert!(!g.heard(None, now));
        assert_eq!(g.target(FAMILY_V4), Some(A));
        g.ask();
        assert!(g.heard(Some(&said(&[])), now));
        assert_eq!(g.target(FAMILY_V4), None);
        assert!(g.missing().is_some());
        g.ask();
        assert!(g.heard(Some(&said(&[("10.20.0.1", &[B])])), now));
        assert_eq!(g.target(FAMILY_V4), Some(B));
        assert!(!g.is_one(A));
        // A test without an answer brings the next question forward.
        g.doubt(now);
        assert_eq!(g.next(now), Some(now + SOON));
    }

    /// On a line that loses packets three questions in a row get lost now
    /// and then: the answers to the tests show that the gateway is there.
    /// One that is gone answers neither.
    #[test]
    fn an_answer_to_a_test_keeps_its_gateway() {
        let now = Instant::now();
        let mut g = gateways("10.20.0.1, 10.20.0.2");
        let lost = |g: &mut Gateways| {
            g.ask();
            g.heard(Some(&said(&[])), now);
        };
        g.ask();
        let both = said(&[("10.20.0.1", &[A]), ("10.20.0.2", &[B])]);
        g.heard(Some(&both), now);
        for _ in 0..3 * KEPT {
            lost(&mut g);
            assert!(g.spoke(A));
        }
        // It says nothing about the other one.
        assert!(!g.is_one(B));
        // It is still asked for soon, until it answers a question.
        lost(&mut g);
        assert_eq!(g.next(now), Some(now + SOON));

        // It goes: as soon forgotten as without the tests before.
        g.spoke(A);
        for _ in 1..KEPT {
            lost(&mut g);
            assert!(!g.spoke(C) && g.is_one(A));
        }
        lost(&mut g);
        assert!(!g.is_one(A) && g.missing().is_some());
        // Forgotten is forgotten until it answers a question.
        assert!(!g.spoke(A) && g.missing().is_some());

        // Another device has the address now: at once, whatever the one
        // before it answers.
        g.ask();
        g.heard(Some(&said(&[("10.20.0.1", &[A])])), now);
        g.spoke(A);
        g.ask();
        g.heard(Some(&said(&[("10.20.0.1", &[C])])), now);
        assert!(!g.spoke(A) && g.spoke(C));
    }

    /// After a start the first question goes out before the tunnel carries:
    /// once it is there they are asked for at once, and again soon until one
    /// answers.
    #[test]
    fn they_are_asked_for_as_soon_as_the_tunnel_is_there() {
        let now = Instant::now();
        let mut g = gateways("10.20.0.1");
        g.over(None);
        g.ask();
        g.heard(None, now);
        assert_eq!(g.next(now), Some(now + SOON));
        g.over(Some("vx1"));
        assert_eq!(g.next(now), Some(now));
        for _ in 0..QUICK_TRIES {
            g.ask();
            g.heard(Some(&said(&[])), now);
            assert_eq!(g.next(now), Some(now + QUICK));
            // (The same tunnel is nothing new.)
            g.over(Some("vx1"));
        }
        g.ask();
        g.heard(Some(&said(&[])), now);
        assert_eq!(g.next(now), Some(now + SOON));
        // It went and came again; the answer ends it.
        g.over(None);
        assert_eq!(g.next(now), Some(now + SOON));
        g.over(Some("vx1"));
        g.ask();
        g.heard(Some(&said(&[("10.20.0.1", &[A])])), now);
        assert_eq!(g.next(now), Some(now + EVERY));
    }

    #[test]
    fn an_address_two_devices_have_counts_for_none() {
        let now = Instant::now();
        let mut g = gateways("10.20.0.1");
        g.ask();
        g.heard(Some(&said(&[("10.20.0.1", &[A, B])])), now);
        assert_eq!(g.target(FAMILY_V4), None);
        assert!(!g.is_one(A));
        let why = g.missing().unwrap();
        assert!(why.contains("two devices answer"), "{why}");
        assert!(why.contains("02:00:00:00:00:02"), "{why}");
    }
}
