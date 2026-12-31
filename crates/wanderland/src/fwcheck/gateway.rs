//! The gateways of `check_gateway`: their MAC addresses. Those named by an
//! address are asked for through the tunnel to the server (ARP, neighbour
//! discovery: [`wanderlan_core::fwcheck::ask`]), every [`EVERY`], and soon
//! again where one does not answer or a test got no answer (a pair of
//! firewalls changed over).
//!
//! Only what comes back through that tunnel counts. Two devices that both
//! say they have the address: none of them counts, the status says so.
//!
//! By IPv4 some gateways answer nobody but the devices of the VLAN, so they
//! are asked in the name of one of them too ([`Device`]): one that opened a
//! connection a moment ago, or one the programs of the trunk ports heard
//! ([`wanderlan_core::sys::neigh`]). That no answer comes says something only
//! of a question the gateway would answer: one as it answered before
//! ([`Way`]). Where no device is there to ask for, it stays as it was.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use wanderlan_core::api::CheckedGateway;
use wanderlan_core::breakout::mac_text;
use wanderlan_core::config::{CheckGateway, Gateway};
use wanderlan_core::fwcheck::ask::Device;
use wanderlan_core::fwcheck::{FAMILY_V4, FAMILY_V6, ask};
use wanderlan_core::sys::neigh::Neighbour;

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
/// How often a question goes out within [`WAIT`] until it is answered: on a
/// line that loses packets no gateway counts as gone for that.
const SENDS: u32 = 3;
/// How long a device counts that opened a connection, and one the programs
/// heard: that one is known to have its address still, as another that takes
/// it is heard too.
const TALKS: Duration = Duration::from_secs(60);
const HEARD: Duration = Duration::from_secs(600);

/// The MAC address of one address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Found {
    /// Its device answered; questions since without an answer.
    Mac([u8; 6], u32),
    /// Two devices answered.
    Two([u8; 6], [u8; 6]),
}

/// How an IPv4 address answers: a question from nobody, and the one in the
/// name of this device.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Way {
    nobody: bool,
    device: Option<Device>,
}

/// What to ask.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Questions {
    pub addresses: Vec<IpAddr>,
    /// In whose name each answered last.
    known: BTreeMap<IpAddr, Device>,
    /// A device that opened a connection lately.
    talks: Option<Device>,
}

/// What came back.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Answers {
    /// Who answered for an address.
    pub macs: BTreeMap<IpAddr, BTreeSet<[u8; 6]>>,
    /// Those that answered the question from nobody.
    nobody: BTreeSet<IpAddr>,
    /// In whose name an address was asked for, and whether that was answered.
    device: BTreeMap<IpAddr, (Device, bool)>,
}

/// The gateways of one breakout.
#[derive(Debug, Clone, Default)]
pub struct Gateways {
    setting: CheckGateway,
    found: BTreeMap<IpAddr, Found>,
    ways: BTreeMap<IpAddr, Way>,
    /// Those that did not answer a question that says something, and have no
    /// MAC address.
    silent: BTreeSet<IpAddr>,
    /// A device that opened a connection, and when.
    talks: Option<(Device, Instant)>,
    /// It did so since the last question, which was without one.
    unasked: bool,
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
        Some(self.fault().unwrap_or_else(|| {
            format!(
                "the gateway {} does not answer this box, which has no address in the VLAN: it is asked for a device as soon as one sends something",
                self.setting
            )
        }))
    }

    /// The same, where it is known that something is wrong with them: not
    /// while they were only asked in a way that some do not answer.
    pub fn fault(&self) -> Option<String> {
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
        two.or_else(|| {
            (!self.silent.is_empty())
                .then(|| format!("the gateway {} does not answer", self.setting))
        })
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

    /// The device with this MAC address opened a connection from `address`:
    /// it asks for its gateway itself, so the box may in its name. At once
    /// where that is what was missing.
    pub fn seen(&mut self, mac: [u8; 6], address: IpAddr, now: Instant) {
        let IpAddr::V4(v4) = address else { return };
        let ours = self.setting.addresses().any(|a| a == address) || self.is_one(mac);
        let Some(device) = Device::new(mac, v4).filter(|_| !ours) else {
            return;
        };
        let new = (self.talks).is_none_or(|(_, at)| now > at + TALKS);
        self.talks = Some((device, now));
        if new && self.missing().is_some() {
            (self.next, self.unasked) = (None, true);
        }
    }

    /// What to ask for; [`Self::heard`] follows.
    pub fn ask(&mut self, now: Instant) -> Questions {
        (self.asking, self.unasked) = (true, false);
        let known = |(address, way): (&IpAddr, &Way)| Some((*address, way.device?));
        Questions {
            addresses: self.setting.addresses().collect(),
            known: self.ways.iter().filter_map(known).collect(),
            talks: (self.talks)
                .filter(|(_, at)| now <= *at + TALKS)
                .map(|(device, _)| device),
        }
    }

    /// What was heard (an error, or no tunnel: `None`, nothing was learned):
    /// whether something changed.
    pub fn heard(&mut self, heard: Option<&Answers>, now: Instant) -> bool {
        self.asking = false;
        let before = (self.found.clone(), self.silent.clone());
        for address in self.setting.addresses() {
            let Some(heard) = heard else { continue };
            let asked = heard.device.get(&address);
            let way = self.ways.entry(address).or_default();
            let mut macs = heard.macs.get(&address).into_iter().flatten().copied();
            let found = match (macs.next(), macs.next()) {
                (None, _) => {
                    // As it answered before; one that never did, in every way
                    // there is.
                    let same = |(device, _): &(Device, bool)| way.device == Some(*device);
                    let known = way.nobody || way.device.is_some();
                    let says =
                        address.is_ipv6() || way.nobody || asked.is_some_and(|a| !known || same(a));
                    match self.found.get(&address) {
                        Some(Found::Mac(mac, missed)) if says && missed + 1 < KEPT => {
                            Some(Found::Mac(*mac, missed + 1))
                        }
                        Some(found @ Found::Mac(..)) if !says => Some(*found),
                        _ => {
                            if says {
                                self.silent.insert(address);
                            } else {
                                self.silent.remove(&address);
                            }
                            None
                        }
                    }
                }
                (Some(one), two) => {
                    way.nobody = heard.nobody.contains(&address);
                    if let Some((device, true)) = asked {
                        way.device = Some(*device);
                    }
                    self.silent.remove(&address);
                    Some(two.map_or(Found::Mac(one, 0), |two| Found::Two(one, two)))
                }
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
            true if missing && self.unasked => Duration::ZERO,
            true if missing && self.quick > 0 => {
                self.quick -= 1;
                QUICK
            }
            true => SOON,
            false => EVERY,
        };
        self.next = Some(now + wait);
        (&self.found, &self.silent) != (&before.0, &before.1)
    }
}

/// The devices of VLAN `vid` behind this box, the last heard first: of
/// everything the programs heard, each address where it was heard last,
/// unless that was through a tunnel (`is_tunnel`, by the index of the
/// interface) or too long ago.
fn devices(heard: &[Neighbour], vid: u16, is_tunnel: impl Fn(u32) -> bool) -> Vec<Device> {
    let mut last: BTreeMap<Ipv4Addr, &Neighbour> = BTreeMap::new();
    for n in heard.iter().filter(|n| n.vid == vid) {
        let IpAddr::V4(address) = n.ip else { continue };
        let kept = last.entry(address).or_insert(n);
        if n.age < kept.age {
            *kept = n;
        }
    }
    let mut out: Vec<(Duration, Device)> = last
        .into_iter()
        .filter(|(_, n)| n.age < HEARD && !is_tunnel(n.ifindex))
        .filter_map(|(address, n)| Some((n.age, Device::new(n.mac, address)?)))
        .collect();
    out.sort_unstable();
    out.into_iter().map(|(_, device)| device).collect()
}

impl Questions {
    /// In whose name the gateway `address` is asked, of the `devices` heard:
    /// as it answered before, where that device still is there. Else the one
    /// whose address is nearest to the gateway's (most bits in common: the
    /// box does not know the subnet, and one from another says nothing), the
    /// last heard of these.
    fn device(&self, address: Ipv4Addr, devices: &[Device]) -> Option<Device> {
        let gateway = |d: &Device| self.addresses.contains(&d.address.into());
        let all = || self.talks.iter().chain(devices).filter(|d| !gateway(d));
        if let Some(known) = self.known.get(&address.into())
            && all().any(|d| d == known)
        {
            return Some(*known);
        }
        let apart = |d: &Device| u32::from(d.address) ^ u32::from(address);
        all().min_by_key(|d| 32 - apart(d).leading_zeros()).copied()
    }
}

/// Asks for the MAC addresses of the gateways of `questions` through
/// `tunnel` in VLAN `vid`, from the MAC address `source` of this box and in
/// the name of a device (`heard`: what the programs heard of them, read only
/// where that is asked): who answered for each. Waits for the answers: off
/// the threads of the runtime.
pub fn ask_for(
    tunnel: &str,
    vid: u16,
    source: [u8; 6],
    questions: &Questions,
    heard: impl FnOnce() -> Vec<Neighbour>,
) -> io::Result<Answers> {
    let addresses = &questions.addresses;
    let mut answers = Answers::default();
    if addresses.iter().any(IpAddr::is_ipv4) {
        let is_tunnel = |index| {
            wanderlan_core::sys::clsact::name_of(index)
                .is_none_or(|name| wanderlan_core::topology::is_tunnel_name(&name))
        };
        let devices = devices(&heard(), vid, is_tunnel);
        for address in addresses {
            if let IpAddr::V4(v4) = address
                && let Some(device) = questions.device(*v4, &devices)
            {
                answers.device.insert(*address, (device, false));
            }
        }
    }
    let mut taps = Vec::new();
    if addresses.iter().any(IpAddr::is_ipv4) {
        taps.push(Tap::open(tunnel, ask::ETH_ARP, ask::ARP_START, Some(vid))?);
    }
    if addresses.iter().any(IpAddr::is_ipv6) {
        taps.push(Tap::open_adverts(tunnel, vid)?);
    }
    let start = Instant::now();
    let mut until = start + WAIT;
    let mut sends = 0;
    let mut all = false;
    let polled: Vec<&Tap> = taps.iter().collect();
    loop {
        let now = Instant::now();
        if now >= until {
            return Ok(answers);
        }
        let again = start + WAIT / SENDS * sends;
        if !all && sends < SENDS && now >= again {
            sends += 1;
            for address in addresses {
                if answers.macs.contains_key(address) {
                    continue;
                }
                rawframe::send(tunnel, &ask::question(*address, source, vid))?;
                if let IpAddr::V4(v4) = address
                    && let Some((device, _)) = answers.device.get(address)
                {
                    rawframe::send(tunnel, &ask::question_as(*v4, *device, source, vid))?;
                }
            }
            continue;
        }
        let next = if !all && sends < SENDS {
            again.min(until)
        } else {
            until
        };
        let left = next.saturating_duration_since(now);
        Tap::poll(&polled, left.max(Duration::from_millis(1)));
        let mut buf = [0u8; 256];
        for tap in &taps {
            while let Some(len) = tap.try_recv(&mut buf) {
                let frame = buf.get(..len).unwrap_or_default();
                if let Some((address, mac)) = ask::answer(frame)
                    && addresses.contains(&address)
                {
                    answers.take(address, mac, ask::asked_by(frame), source);
                }
            }
        }
        // All of them answered: a moment more for a second one (and for the
        // answer to the other question).
        if !all && addresses.iter().all(|a| answers.macs.contains_key(a)) {
            all = true;
            until = until.min(Instant::now() + MORE);
        }
    }
}

impl Answers {
    /// These answered the question from nobody.
    #[cfg(test)]
    pub(super) fn of(answers: &[(IpAddr, [u8; 6])]) -> Self {
        let mut out = Self::default();
        for (address, mac) in answers {
            out.take(*address, *mac, Some([0; 6]), [0; 6]);
        }
        out
    }

    /// `mac` answered for `address`, to `to` (by IPv4): this box, which asked
    /// from `source`, or a device.
    fn take(&mut self, address: IpAddr, mac: [u8; 6], to: Option<[u8; 6]>, source: [u8; 6]) {
        self.macs.entry(address).or_default().insert(mac);
        if to == Some(source) {
            self.nobody.insert(address);
        }
        if let Some((device, answered)) = self.device.get_mut(&address) {
            *answered |= to == Some(device.mac);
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

    /// They answered the question from nobody.
    fn said(answers: &[(&str, &[[u8; 6]])]) -> Answers {
        let all = answers.iter().flat_map(|(address, macs)| {
            let address: IpAddr = address.parse().unwrap();
            macs.iter().map(move |mac| (address, *mac))
        });
        Answers::of(&all.collect::<Vec<_>>())
    }

    const PHONE: Device = Device {
        mac: [2, 0, 0, 0, 0, 0x51],
        address: Ipv4Addr::new(10, 20, 0, 51),
    };
    const PRINTER: Device = Device {
        mac: [2, 0, 0, 0, 0, 0x52],
        address: Ipv4Addr::new(10, 20, 0, 52),
    };

    /// 10.20.0.1 was asked in the name of `device`, and `mac` answered that
    /// alone, or nobody did.
    fn as_device(device: Device, mac: Option<[u8; 6]>) -> Answers {
        let address: IpAddr = "10.20.0.1".parse().unwrap();
        let mut answers = Answers::default();
        answers.device.insert(address, (device, false));
        if let Some(mac) = mac {
            answers.take(address, mac, Some(device.mac), [2, 0, 0, 0, 0, 9]);
        }
        answers
    }

    /// A gateway that answers only the devices of its subnet: until one is
    /// there it is not known, which is no fault of it; the first that opens
    /// a connection is asked for at once. After that no answer means
    /// something only to the question it answered before.
    #[test]
    fn a_gateway_that_answers_only_devices_never_counts_as_gone_without_one() {
        let now = Instant::now();
        let mut g = gateways("10.20.0.1");
        assert_eq!(g.fault(), None, "not asked yet");
        for _ in 0..=QUICK_TRIES + KEPT {
            assert_eq!(g.ask(now).talks, None);
            g.heard(Some(&Answers::default()), now);
        }
        assert!(g.missing().is_some() && g.fault().is_none());
        assert_eq!(g.next(now), Some(now + SOON));
        // A phone opens a connection while a question is under way.
        g.ask(now);
        g.seen(PHONE.mac, PHONE.address.into(), now);
        g.heard(Some(&Answers::default()), now);
        assert_eq!(g.next(now), Some(now), "at once");
        assert_eq!(g.ask(now).talks, Some(PHONE));
        assert!(g.heard(Some(&as_device(PHONE, Some(A))), now));
        assert_eq!((g.target(FAMILY_V4), g.missing()), (Some(A), None));
        assert_eq!(g.next(now), Some(now + EVERY));

        // The phone is gone, and it does not answer for the printer (which
        // is in another subnet, say).
        let later = now + TALKS + SOON;
        for heard in [Answers::default(), as_device(PRINTER, None)] {
            for _ in 0..3 * KEPT {
                assert_eq!(g.ask(later).talks, None);
                assert!(!g.heard(Some(&heard), later));
                assert_eq!(g.target(FAMILY_V4), Some(A));
                assert_eq!(g.next(later), Some(later + EVERY));
            }
        }
        // The phone is back, the gateway really gone.
        for missed in 1..=KEPT {
            assert!(g.is_one(A));
            g.ask(later);
            g.heard(Some(&as_device(PHONE, None)), later);
            assert_eq!(g.fault().is_some(), missed == KEPT);
        }
        // Without a device again nobody knows whether it still is.
        g.ask(later);
        assert!(g.heard(Some(&Answers::default()), later));
        assert!(g.missing().is_some() && g.fault().is_none());
    }

    /// One that never answered at all, not even for a device, is not there.
    #[test]
    fn an_address_nobody_has_is_a_fault() {
        let now = Instant::now();
        let mut g = gateways("10.20.0.1");
        g.ask(now);
        g.heard(Some(&as_device(PHONE, None)), now);
        assert!(g.fault().unwrap().contains("10.20.0.1 does not answer"));
        assert_eq!(g.missing(), g.fault());
        // By IPv6 every question says something.
        let mut g = gateways("fe80::1");
        g.ask(now);
        g.heard(Some(&Answers::default()), now);
        assert!(g.fault().is_some());
    }

    /// Whose name is taken: that of a device in the VLAN behind this box,
    /// not the gateway's own.
    #[test]
    fn a_gateway_is_asked_in_the_name_of_a_device_near_it() {
        let heard = |ifindex, vid, d: Device, ip: IpAddr, age| Neighbour {
            ifindex,
            vid,
            ip,
            mac: d.mac,
            age: Duration::from_secs(age),
        };
        let v4 = |d: Device| IpAddr::V4(d.address);
        const TRUNK: u32 = 4;
        const TUNNEL: u32 = 9;
        let away = Device {
            mac: C,
            address: Ipv4Addr::new(10, 20, 0, 60),
        };
        let far = Device {
            mac: C,
            address: Ipv4Addr::new(192, 168, 7, 1),
        };
        let gateway = Device {
            mac: A,
            address: Ipv4Addr::new(10, 20, 0, 1),
        };
        let all = [
            heard(TRUNK, 20, PRINTER, v4(PRINTER), 300),
            heard(TRUNK, 20, PHONE, v4(PHONE), 30),
            // Another device had the address of the phone before.
            heard(TRUNK, 20, away, v4(PHONE), 400),
            // This one is behind the tunnel now.
            heard(TRUNK, 20, away, v4(away), 90),
            heard(TUNNEL, 20, away, v4(away), 5),
            heard(TRUNK, 20, far, v4(far), 1),
            heard(TRUNK, 20, gateway, v4(gateway), 2),
            // Another VLAN, too long ago, IPv6.
            heard(TRUNK, 30, away, "10.20.0.61".parse().unwrap(), 1),
            heard(TRUNK, 20, away, "10.20.0.62".parse().unwrap(), 601),
            heard(TRUNK, 20, away, "fe80::3".parse().unwrap(), 1),
        ];
        let devices = devices(&all, 20, |index| index == TUNNEL);
        assert_eq!(devices, [far, gateway, PHONE, PRINTER]);
        let mut q = Questions {
            addresses: vec![v4(gateway)],
            ..Questions::default()
        };
        let of = |q: &Questions, devices: &[Device]| q.device(gateway.address, devices);
        assert_eq!(of(&q, &devices), Some(PHONE));
        assert_eq!(of(&q, &[]), None);
        assert_eq!(of(&q, &[gateway]), None);
        assert_eq!(of(&q, &[far]), Some(far), "better than none");
        // As it answered before, while that one is there.
        q.known.insert(v4(gateway), PRINTER);
        assert_eq!(of(&q, &devices), Some(PRINTER));
        assert_eq!(of(&q, &[PHONE]), Some(PHONE));
        // The one that opened a connection counts like them.
        q.talks = Some(PRINTER);
        assert_eq!(of(&q, &[PHONE]), Some(PRINTER));

        // A device that says it is the gateway is not asked for.
        let now = Instant::now();
        let mut g = gateways("10.20.0.1");
        g.seen(C, v4(gateway), now);
        g.seen(PHONE.mac, "fe80::51".parse().unwrap(), now);
        assert_eq!(g.ask(now).talks, None);
    }

    /// Whose question was answered: that from nobody goes back to this box.
    #[test]
    fn an_answer_says_whose_question_it_is_for() {
        let own = [2, 0, 0, 0, 0, 9];
        let address: IpAddr = "10.20.0.1".parse().unwrap();
        let mut answers = as_device(PHONE, None);
        answers.take(address, A, Some(own), own);
        assert_eq!(answers.device[&address], (PHONE, false));
        assert!(answers.nobody.contains(&address));
        let both = &mut answers;
        both.take(address, A, Some(PHONE.mac), own);
        assert_eq!(both.device[&address], (PHONE, true));
        assert_eq!(both.macs[&address], BTreeSet::from([A]));
        // One to another device shows that the gateway is there, no more.
        let mut other = as_device(PHONE, None);
        other.take(address, A, Some(PRINTER.mac), own);
        assert!(other.nobody.is_empty() && !other.device[&address].1);
        assert_eq!(other.macs[&address], BTreeSet::from([A]));
    }

    /// The tests go to the first gateway of their family, an answer counts
    /// from each: a pair with a shared address answers with its own.
    #[test]
    fn tests_go_to_the_first_and_answers_come_from_each() {
        let now = Instant::now();
        let mut g = gateways("10.20.0.1, 10.20.0.2, 10.20.0.3, fe80::1");
        assert_eq!(g.next(now), Some(now), "asked at once");
        assert!(g.missing().unwrap().contains("does not answer"));
        assert_eq!(g.ask(now).addresses.len(), 4);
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
        g.ask(now);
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
        g.ask(now);
        g.heard(Some(&said(&[("10.20.0.1", &[A])])), now);
        for _ in 1..KEPT {
            g.ask(now);
            g.heard(Some(&said(&[])), now);
            assert_eq!(g.target(FAMILY_V4), Some(A));
            assert_eq!(g.next(now), Some(now + SOON));
        }
        // Nothing was asked (the tunnel is down): nothing is forgotten.
        g.ask(now);
        assert!(!g.heard(None, now));
        assert_eq!(g.target(FAMILY_V4), Some(A));
        g.ask(now);
        assert!(g.heard(Some(&said(&[])), now));
        assert_eq!(g.target(FAMILY_V4), None);
        assert!(g.missing().is_some());
        g.ask(now);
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
            g.ask(now);
            g.heard(Some(&said(&[])), now);
        };
        g.ask(now);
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
        g.ask(now);
        g.heard(Some(&said(&[("10.20.0.1", &[A])])), now);
        g.spoke(A);
        g.ask(now);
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
        g.ask(now);
        g.heard(None, now);
        assert_eq!(g.next(now), Some(now + SOON));
        g.over(Some("vx1"));
        assert_eq!(g.next(now), Some(now));
        for _ in 0..QUICK_TRIES {
            g.ask(now);
            g.heard(Some(&said(&[])), now);
            assert_eq!(g.next(now), Some(now + QUICK));
            // (The same tunnel is nothing new.)
            g.over(Some("vx1"));
        }
        g.ask(now);
        g.heard(Some(&said(&[])), now);
        assert_eq!(g.next(now), Some(now + SOON));
        // It went and came again; the answer ends it.
        g.over(None);
        assert_eq!(g.next(now), Some(now + SOON));
        g.over(Some("vx1"));
        g.ask(now);
        g.heard(Some(&said(&[("10.20.0.1", &[A])])), now);
        assert_eq!(g.next(now), Some(now + EVERY));
    }

    #[test]
    fn an_address_two_devices_have_counts_for_none() {
        let now = Instant::now();
        let mut g = gateways("10.20.0.1");
        g.ask(now);
        g.heard(Some(&said(&[("10.20.0.1", &[A, B])])), now);
        assert_eq!(g.target(FAMILY_V4), None);
        assert!(!g.is_one(A));
        let why = g.missing().unwrap();
        assert!(why.contains("two devices answer"), "{why}");
        assert!(why.contains("02:00:00:00:00:02"), "{why}");
    }
}
