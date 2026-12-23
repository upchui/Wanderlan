//! One box interface over time: what its settings, the frames that come in
//! and the clock make of it. It decides, the daemon does: it sends the
//! frames, puts the address in place ([`super::plan`]) and tells what came
//! of it.

use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use ipnet::IpNet;

use super::arp::{self, Arp, Check, CheckStep};
use super::dhcp::{Action, Client, Reply};
use super::plan::BoxState;
use super::reserved::Reserved;
use super::route::{BoxRoute, Live, MAIN};
use super::slaac::{Advertisement, Slaac};
use super::status::{BoxAddress, BoxHealth, BoxInterfaceStatus};
use super::{BoxSpec, Common};
use crate::breakout::mac_text;
use crate::config::{BoxIpv4, BoxIpv6};

/// The wait until an address another device has is asked for again.
const TAKEN_AGAIN: Duration = Duration::from_secs(60);
/// How long something seen on the network (another device with the MAC or
/// the address) is named after it was seen last.
const SEEN: Duration = Duration::from_secs(600);
/// What another program does within this time is one time: a DHCP client
/// sets an address, then the routes.
const ONCE: Duration = Duration::from_secs(5);
/// The gap between two answers to a device that claims the address.
const DEFEND_GAP: Duration = Duration::from_secs(10);

/// How it gets its IPv4 address.
#[derive(Debug, Clone)]
enum V4 {
    Off,
    /// Entered: used once nobody else has it.
    Static {
        net: ipnet::Ipv4Net,
        free: bool,
        /// The device that has it, and when it is asked for again.
        taken: Option<([u8; 6], Instant)>,
    },
    Dhcp(Box<Client>),
}

/// How it gets its IPv6 address.
#[derive(Debug, Clone)]
enum V6 {
    Off,
    /// Entered (the kernel looks whether another device has it).
    Static(ipnet::Ipv6Net),
    Slaac(Slaac),
}

/// What other programs did to it.
#[derive(Debug, Clone)]
struct Foreign {
    what: String,
    times: u32,
    last: Instant,
}

/// One box interface that is to be there.
#[derive(Debug, Clone)]
pub struct Iface {
    spec: BoxSpec,
    mac: [u8; 6],
    hostname: String,
    v4: V4,
    v6: V6,
    /// The question whether an address is free.
    check: Option<Check>,
    /// It is there and up, frames come in.
    up: bool,
    /// What was put in place last.
    applied: Live,
    /// What the kernel found on another device (IPv6).
    duplicate: Option<IpNet>,
    /// Why it could not be put in place.
    failed: Option<String>,
    /// Another device with its MAC address, last seen then.
    double_mac: Option<Instant>,
    /// Another device with its IPv4 address, last seen then, and when that
    /// was answered.
    double_ip: Option<([u8; 6], Instant, Instant)>,
    foreign: Option<Foreign>,
    /// What is to be known, as the daemon found it when it looked last.
    notes: Vec<String>,
}

impl Iface {
    /// The interface of `spec` with its MAC address, from `now` on.
    /// `last`: the address DHCP gave it before; `random` numbers the
    /// exchange with the server; `hostname` goes into its list.
    pub fn new(
        spec: BoxSpec,
        mac: [u8; 6],
        hostname: &str,
        last: Option<Ipv4Addr>,
        random: u32,
        now: Instant,
    ) -> Self {
        let mut out = Self {
            mac,
            hostname: hostname.to_string(),
            v4: V4::Off,
            v6: V6::Off,
            check: None,
            up: false,
            applied: Live::default(),
            duplicate: None,
            failed: None,
            double_mac: None,
            double_ip: None,
            foreign: None,
            notes: Vec::new(),
            spec,
        };
        out.start_v4(last, random, now);
        out.start_v6(now);
        out
    }

    fn start_v4(&mut self, last: Option<Ipv4Addr>, random: u32, now: Instant) {
        self.check = None;
        self.double_ip = None;
        self.v4 = match self.spec.settings.ipv4 {
            BoxIpv4::Off => V4::Off,
            BoxIpv4::Static(net) => V4::Static {
                net,
                free: false,
                taken: None,
            },
            BoxIpv4::Dhcp => V4::Dhcp(Box::new(Client::new(
                self.mac,
                &self.hostname,
                last,
                random,
                now,
            ))),
        };
    }

    fn start_v6(&mut self, now: Instant) {
        self.duplicate = None;
        self.v6 = match self.spec.settings.ipv6 {
            BoxIpv6::Off => V6::Off,
            BoxIpv6::Static(net) => V6::Static(net),
            BoxIpv6::Slaac => V6::Slaac(Slaac::new(self.mac, now)),
        };
    }

    /// What it is to be.
    pub fn spec(&self) -> &BoxSpec {
        &self.spec
    }

    /// Its MAC address.
    pub fn mac(&self) -> [u8; 6] {
        self.mac
    }

    /// Takes new settings (of the same interface with the same MAC
    /// address); what they leave as it is goes on undisturbed.
    pub fn update(&mut self, spec: BoxSpec, random: u32, now: Instant) {
        let old = std::mem::replace(&mut self.spec, spec);
        if old.settings.ipv4 != self.spec.settings.ipv4 {
            self.start_v4(None, random, now);
        }
        if old.settings.ipv6 != self.spec.settings.ipv6 {
            self.start_v6(now);
        }
        // The network is there (again): what waits for an answer asks now.
        if self.spec.carried && !old.carried {
            self.ask(now);
        }
    }

    /// Asks for an address now: a tunnel came up, or the user wants it.
    pub fn ask(&mut self, now: Instant) {
        match &mut self.v4 {
            V4::Off => {}
            V4::Static { taken, .. } => {
                if let Some((_, again)) = taken {
                    *again = now;
                }
            }
            V4::Dhcp(client) => client.ask(now),
        }
        if let V6::Slaac(slaac) = &mut self.v6 {
            slaac.ask(now);
        }
    }

    /// The addresses it is to have now.
    pub fn live(&self) -> Live {
        let mut out = Live::default();
        let s = &self.spec.settings;
        match &self.v4 {
            V4::Off => {}
            V4::Static { net, free, .. } => out.v4 = free.then_some(*net),
            V4::Dhcp(client) => {
                if let Some(lease) = client.lease() {
                    out.v4 = Some(lease.address);
                    out.gateway = lease.gateway;
                }
            }
        }
        match &self.v6 {
            V6::Off => {}
            V6::Static(net) => out.v6 = Some(*net),
            V6::Slaac(slaac) => {
                out.v6 = slaac.address();
                out.gateway6 = slaac.router();
            }
        }
        out.gateway = s.gateway.or(out.gateway).filter(|_| out.v4.is_some());
        out.gateway6 = s
            .gateway6
            .or(out.gateway6)
            .filter(|g| out.v6.is_some() && *g != super::filter::link_local(self.mac));
        out
    }

    /// Its IPv4 address, and whether it was entered (then also one it does
    /// not use yet).
    fn holds(&self) -> Option<(Ipv4Addr, bool)> {
        match &self.v4 {
            V4::Off => None,
            V4::Static { net, .. } => Some((net.addr(), true)),
            V4::Dhcp(client) => client.lease().map(|l| (l.address.addr(), false)),
        }
    }

    /// The addresses no DHCP server may give it now; the frames to send. One
    /// of them that it has is given up: [`Self::changed`].
    fn reserve(&mut self, mut reserved: Reserved, now: Instant) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        if let Some(gateway) = self.spec.settings.gateway {
            reserved.add(gateway, "the gateway entered for it".into());
        }
        if let V4::Dhcp(client) = &mut self.v4 {
            let actions = client.reserve(reserved, now);
            if !actions.is_empty() {
                self.check = None;
            }
            self.act(actions, now, &mut out);
        }
        out
    }

    /// The address DHCP gave it, to be asked for after a restart.
    pub fn leased(&self) -> Option<Ipv4Addr> {
        match &self.v4 {
            V4::Dhcp(client) => client.lease().map(|l| l.address.addr()),
            _ => None,
        }
    }

    /// `net` is an address it was given by wanderlan.
    pub fn had(&self, net: IpNet) -> bool {
        [false, true]
            .into_iter()
            .any(|v6| self.applied.address(v6) == Some(net))
    }

    /// What it has is not what was put in place last.
    pub fn changed(&self) -> bool {
        self.live() != self.applied
    }

    /// The daemon put it in place with `live`, or why it could not
    /// (`failed`). `up`: it is there and its frames come in. The frames to
    /// send: the new address is told to the devices and switches of the
    /// VLAN.
    pub fn placed(
        &mut self,
        live: Live,
        failed: Option<String>,
        duplicate: Option<IpNet>,
        notes: Vec<String>,
        up: bool,
    ) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let new = live.v4.map(|n| n.addr());
        if failed.is_none()
            && let Some(address) = new.filter(|a| self.applied.v4.map(|n| n.addr()) != Some(*a))
        {
            out.push(arp::request(self.mac, address, address));
        }
        self.applied = live;
        self.failed = failed;
        self.duplicate = duplicate;
        self.notes = notes;
        self.up = up;
        out
    }

    /// Another program gave it an address or led a route out of it, which
    /// the daemon took away.
    pub fn meddled(&mut self, what: String, now: Instant) {
        let before = self
            .foreign
            .take()
            .filter(|f| now.saturating_duration_since(f.last) < SEEN);
        self.foreign = Some(match before {
            // (`last` stays: who goes on for longer does it again.)
            Some(mut f) if now.saturating_duration_since(f.last) < ONCE => {
                if !f.what.contains(&what) {
                    f.what = format!("{}, {what}", f.what);
                }
                f
            }
            before => Foreign {
                what,
                times: before.map_or(0, |f| f.times) + 1,
                last: now,
            },
        });
    }

    /// When [`Self::step`] is due next.
    pub fn wake(&self) -> Option<Instant> {
        if !self.up {
            return None;
        }
        let v4 = match &self.v4 {
            V4::Off => None,
            V4::Static { free, taken, .. } => (!free && self.check.is_none())
                .then(|| taken.map_or_else(Instant::now, |(_, again)| again)),
            V4::Dhcp(client) => client.wake(),
        };
        let v6 = match &self.v6 {
            V6::Slaac(slaac) => slaac.wake(),
            _ => None,
        };
        let check = self.check.as_ref().map(Check::wake);
        [v4, v6, check].into_iter().flatten().min()
    }

    /// What is due at `now`: the frames to send.
    pub fn step(&mut self, now: Instant) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        if !self.up {
            return out;
        }
        if let V4::Static { net, free, taken } = &self.v4
            && !free
            && self.check.is_none()
            && taken.is_none_or(|(_, again)| now >= again)
        {
            self.check = Some(Check::new(net.addr(), self.mac, now));
        }
        let actions = match &mut self.v4 {
            V4::Dhcp(client) => client.step(now),
            _ => Vec::new(),
        };
        self.act(actions, now, &mut out);
        if let V6::Slaac(slaac) = &mut self.v6 {
            let (frame, _) = slaac.step(now);
            out.extend(frame);
        }
        // (At most once round per probe: it waits after each.)
        while let Some(check) = &mut self.check {
            match check.step(now) {
                CheckStep::Send(frame) => out.push(frame),
                CheckStep::Wait(_) => break,
                CheckStep::Free => self.checked(None, now, &mut out),
            }
        }
        out
    }

    fn act(&mut self, actions: Vec<Action>, now: Instant, out: &mut Vec<Vec<u8>>) {
        for action in actions {
            match action {
                Action::Send(frame) => out.push(frame),
                Action::Check(address) => self.check = Some(Check::new(address, self.mac, now)),
                // (The client has it: `live`.)
                Action::Bound(_) => {}
                Action::Lost(why) => {
                    self.double_ip = None;
                    tracing::warn!("{} has no address any more: {why}", self.spec.name);
                }
            }
        }
    }

    /// The end of the question whether the address is free.
    fn checked(&mut self, by: Option<[u8; 6]>, now: Instant, out: &mut Vec<Vec<u8>>) {
        self.check = None;
        let actions = match &mut self.v4 {
            V4::Off => Vec::new(),
            V4::Static { free, taken, .. } => {
                *free = by.is_none();
                *taken = by.map(|mac| (mac, now + TAKEN_AGAIN));
                Vec::new()
            }
            V4::Dhcp(client) => client.checked(by, now),
        };
        self.act(actions, now, out);
    }

    /// Takes a frame that came in; the frames to send.
    pub fn frame(&mut self, frame: &[u8], now: Instant) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        if frame.get(6..12) == Some(&self.mac[..]) {
            if self.double_mac.is_none() {
                tracing::warn!(
                    "{}: a frame from its own MAC address {} came in: another device has it too, or the network has a loop",
                    self.spec.name,
                    mac_text(&self.mac)
                );
            }
            self.double_mac = Some(now);
            return out;
        }
        if let Some(arp) = Arp::parse(frame) {
            self.arp(&arp, now, &mut out);
        } else if let Some(reply) = Reply::parse(frame, self.mac) {
            let actions = match &mut self.v4 {
                V4::Dhcp(client) => client.answered(&reply, now),
                _ => Vec::new(),
            };
            self.act(actions, now, &mut out);
        } else if let Some(ad) = Advertisement::parse(frame)
            && let V6::Slaac(slaac) = &mut self.v6
        {
            slaac.advertised(&ad, now);
        }
        out
    }

    fn arp(&mut self, arp: &Arp, now: Instant, out: &mut Vec<Vec<u8>>) {
        if let Some(by) = self.check.as_ref().and_then(|c| c.taken(arp)) {
            self.checked(Some(by), now, out);
            return;
        }
        let Some(address) = self.applied.v4.map(|n| n.addr()) else {
            return;
        };
        let Some(by) = arp.claims(address, self.mac) else {
            return;
        };
        // The address stays in use: without it the box could not be
        // reached any more. The VLAN hears whose it is.
        let answered = self
            .double_ip
            .filter(|(_, _, at)| now.saturating_duration_since(*at) < DEFEND_GAP)
            .map(|(_, _, at)| at);
        if self.double_ip.is_none() {
            tracing::warn!(
                "{}: {address} is in use by {} too",
                self.spec.name,
                mac_text(&by)
            );
        }
        if answered.is_none() {
            out.push(arp::request(self.mac, address, address));
        }
        self.double_ip = Some((by, now, answered.unwrap_or(now)));
    }

    /// The DNS servers it has: entered, else those of DHCP.
    pub fn dns(&self) -> Vec<std::net::IpAddr> {
        if !self.spec.settings.dns.is_empty() {
            return self.spec.settings.dns.clone();
        }
        match &self.v4 {
            V4::Dhcp(client) => client
                .lease()
                .map(|l| l.dns.iter().copied().map(Into::into).collect())
                .unwrap_or_default(),
            _ => Vec::new(),
        }
    }

    /// Why it does not work, the worst first.
    fn error(&self, now: Instant) -> Option<String> {
        let recent = |at: Instant| now.saturating_duration_since(at) < SEEN;
        if let Some(why) = &self.failed {
            return Some(why.clone());
        }
        if let V4::Static {
            net,
            taken: Some((by, _)),
            ..
        } = &self.v4
        {
            return Some(format!("{} is in use by {}", net.addr(), mac_text(by)));
        }
        if let V4::Dhcp(client) = &self.v4
            && client.lease().is_none()
            && let Some(why) = client.problem()
        {
            return Some(why.into());
        }
        if let Some(net) = self.duplicate {
            return Some(format!("{} is in use by another device", net.addr()));
        }
        if self.double_mac.is_some_and(recent) {
            return Some(format!(
                "another device has its MAC address {} too (or the network has a loop)",
                mac_text(&self.mac)
            ));
        }
        if let Some((by, at, _)) = self.double_ip
            && recent(at)
            && let Some(net) = self.applied.v4
        {
            return Some(format!("{} is in use by {} too", net.addr(), mac_text(&by)));
        }
        if let Some(f) = self.foreign.as_ref().filter(|f| f.times > 1)
            && recent(f.last)
        {
            return Some(format!(
                "another program configures it again and again ({}); wanderlan takes that away",
                f.what
            ));
        }
        None
    }

    /// What it waits for.
    fn waits(&self, now: Instant) -> Option<String> {
        let down = if self.spec.carried {
            ""
        } else {
            ", and no tunnel with this VLAN is up"
        };
        match &self.v4 {
            V4::Off => {}
            V4::Static { net, free, .. } => {
                if !free {
                    return Some(format!("is {} free?", net.addr()));
                }
            }
            V4::Dhcp(client) => {
                if client.lease().is_none() {
                    let since = now.saturating_duration_since(client.since()).as_secs();
                    return Some(format!(
                        "no answer of a DHCP server for {}{down}",
                        super::status::duration(since)
                    ));
                }
            }
        }
        // (With an IPv4 address it works: a note is enough.)
        match &self.v6 {
            V6::Slaac(slaac) if slaac.address().is_none() && matches!(self.v4, V4::Off) => {
                Some(format!("no router advertisement with a prefix{down}"))
            }
            _ => None,
        }
    }

    /// It in the status.
    pub fn status(&self, now: Instant) -> BoxInterfaceStatus {
        let live = self.live();
        let mut out = BoxInterfaceStatus::of(&self.spec, &live);
        let left = |until: Instant| until.saturating_duration_since(now).as_secs();
        if let Some(net) = self.applied.v4 {
            let lease = match &self.v4 {
                V4::Dhcp(client) => client.lease(),
                _ => None,
            };
            out.addresses.push(BoxAddress {
                address: net.into(),
                from: out.ipv4.clone(),
                valid_secs: lease.map(|l| left(l.until)),
            });
            out.dhcp_server = lease.map(|l| l.server);
            out.renew_secs = lease.map(|l| left(l.renew));
        }
        if let Some(net) = self.applied.v6 {
            out.addresses.push(BoxAddress {
                address: net.into(),
                from: out.ipv6.clone(),
                valid_secs: match &self.v6 {
                    V6::Slaac(slaac) => slaac.valid_until().map(left),
                    _ => None,
                },
            });
        }
        out.dns = self.dns();
        (out.state, out.reason) = if let Some(why) = self.error(now) {
            (BoxHealth::Error, Some(why))
        } else if let Some(why) = self.waits(now) {
            (BoxHealth::Waiting, Some(why))
        } else {
            (BoxHealth::Ok, None)
        };
        out.notes = self.remarks(&live);
        out
    }

    fn remarks(&self, live: &Live) -> Vec<String> {
        let mut out = Vec::new();
        let s = &self.spec.settings;
        let has_address = live.v4.is_some() || live.v6.is_some();
        for (v6, there) in [(false, live.v4.is_some()), (true, live.v6.is_some())] {
            if !there || live.gateway(v6).is_some() {
                continue;
            }
            let configured = if v6 {
                s.gateway6.map(|g| g.to_string())
            } else {
                s.gateway.map(|g| g.to_string())
            };
            if let Some(g) = configured {
                out.push(format!("gateway {g} cannot be used with this address"));
            }
            let behind: Vec<String> = s
                .routes
                .iter()
                .filter(|n| matches!(n, IpNet::V6(_)) == v6)
                .map(ToString::to_string)
                .collect();
            if !behind.is_empty() {
                out.push(format!(
                    "no gateway is known: {} is not reached",
                    behind.join(", ")
                ));
            }
        }
        if s.default_route && has_address {
            if live.gateway(false).is_none() && live.gateway(true).is_none() {
                out.push("no gateway is known: the default route is not in use".into());
            } else if !self.spec.carried {
                out.push(
                    "no tunnel with this VLAN is up: new connections of the box leave by the uplink"
                        .into(),
                );
            }
        }
        if let V6::Slaac(slaac) = &self.v6 {
            if slaac.wants_dhcp() {
                out.push(
                    "the router gives IPv6 addresses by DHCPv6 only, which wanderlan does not ask"
                        .into(),
                );
            } else if slaac.address().is_none() && !matches!(self.v4, V4::Off) {
                out.push("no router advertises an IPv6 prefix".into());
            }
        }
        if let Some(f) = self.foreign.as_ref().filter(|f| f.times == 1) {
            out.push(format!(
                "another program configured it ({}); taken away",
                f.what
            ));
        }
        out.extend(self.notes.iter().cloned());
        out
    }
}

/// Tells `ifaces` which addresses the box has or needs elsewhere, as `state`
/// (just read) and `common` say: none of them stays on one that has it from
/// a DHCP server, or comes to it. Of two box interfaces that are given the
/// same one the first keeps it, and one that was entered goes before both.
/// The frames to send, by the interface.
pub fn reserve(
    ifaces: &mut [&mut Iface],
    state: &BoxState,
    common: &Common,
    now: Instant,
) -> Vec<(String, Vec<Vec<u8>>)> {
    let all = Reserved::of(state, common);
    let mut out = Vec::new();
    for i in 0..ifaces.len() {
        let waits = ifaces[i].holds().is_none();
        let mut reserved = all.clone();
        for (j, other) in ifaces.iter().enumerate() {
            if let Some((address, entered)) = other.holds()
                && j != i
                && (entered || j < i || waits)
            {
                reserved.add(
                    address,
                    format!("the address of {} on this box", other.spec.name),
                );
            }
        }
        let frames = ifaces[i].reserve(reserved, now);
        out.push((ifaces[i].spec.name.clone(), frames));
    }
    out
}

/// What to say of a route another program led out of an interface; `None`
/// for one of wanderlan's own.
pub fn foreign_route(route: &BoxRoute) -> Option<String> {
    (!super::is_table(route.table)).then(|| {
        let table = if route.table == MAIN {
            String::new()
        } else {
            format!(" in table {}", route.table)
        };
        format!("a route to {}{table}", route.to)
    })
}

#[cfg(test)]
mod tests {
    use super::super::route::tests::spec;
    use super::super::slaac::tests::frame as advertisement;
    use super::*;
    use crate::config::BoxInterface;

    const OTHER: [u8; 6] = [0, 0, 0x5e, 0, 0x53, 7];

    fn secs(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    fn fixed() -> BoxInterface {
        BoxInterface {
            ipv4: BoxIpv4::Static("192.0.2.57/24".parse().unwrap()),
            ..BoxInterface::default()
        }
    }

    /// An interface that is there and up.
    fn up(settings: BoxInterface, now: Instant) -> Iface {
        let spec = spec(settings);
        let mac = spec.mac.unwrap();
        let mut out = Iface::new(spec, mac, "box.example", None, 7, now);
        assert!(out.step(now).is_empty(), "nothing is sent before it is up");
        assert_eq!(out.wake(), None);
        assert!(
            out.placed(Live::default(), None, None, Vec::new(), true)
                .is_empty()
        );
        out
    }

    /// Runs it until nothing is due for a while.
    fn run(iface: &mut Iface, from: Instant, to: Instant) -> Vec<Vec<u8>> {
        let mut out = iface.step(from);
        while let Some(at) = iface.wake().filter(|at| *at <= to) {
            out.extend(iface.step(at.max(from)));
        }
        out
    }

    /// The ARP packet of `mac`, which has `from`.
    fn claim(mac: [u8; 6], from: &str) -> Vec<u8> {
        arp::request(mac, from.parse().unwrap(), "192.0.2.1".parse().unwrap())
    }

    #[test]
    fn a_static_address_is_used_once_it_is_free() {
        let now = Instant::now();
        let mut iface = up(fixed(), now);
        assert_eq!(iface.status(now).state, BoxHealth::Waiting);
        assert_eq!(iface.live(), Live::default());
        let sent = run(&mut iface, now, now + secs(2));
        assert_eq!(sent.len(), 3, "three questions");
        assert!(iface.changed());
        let live = iface.live();
        assert_eq!(live.v4, Some("192.0.2.57/24".parse().unwrap()));
        // In place: told to the VLAN, once.
        let told = iface.placed(live.clone(), None, None, Vec::new(), true);
        assert_eq!(told.len(), 1);
        assert!(iface.placed(live, None, None, Vec::new(), true).is_empty());
        let status = iface.status(now);
        assert_eq!(status.state, BoxHealth::Ok);
        assert_eq!(status.address_text(), "192.0.2.57/24");
        assert_eq!(iface.wake(), None, "nothing is due any more");
    }

    #[test]
    fn an_address_in_use_is_named_and_asked_for_again() {
        let now = Instant::now();
        let mut iface = up(fixed(), now);
        iface.step(now);
        iface.frame(&claim(OTHER, "192.0.2.57"), now);
        assert!(!iface.changed(), "it does not take the address");
        let status = iface.status(now);
        assert_eq!(status.state, BoxHealth::Error);
        assert_eq!(
            status.reason.as_deref(),
            Some("192.0.2.57 is in use by 00:00:5e:00:53:07")
        );
        run(&mut iface, now, now + TAKEN_AGAIN + secs(2));
        assert_eq!(iface.status(now).state, BoxHealth::Ok);
    }

    #[test]
    fn another_device_with_its_address_or_mac_turns_it_red_for_a_while() {
        let now = Instant::now();
        let mut iface = up(fixed(), now);
        run(&mut iface, now, now + secs(2));
        iface.placed(iface.live(), None, None, Vec::new(), true);
        // It says whose the address is, but not to every packet.
        let packet = claim(OTHER, "192.0.2.57");
        assert_eq!(iface.frame(&packet, now).len(), 1);
        assert_eq!(iface.frame(&packet, now + secs(1)).len(), 0);
        assert_eq!(iface.frame(&packet, now + secs(11)).len(), 1);
        let status = iface.status(now + secs(11));
        assert_eq!(status.state, BoxHealth::Error);
        assert_eq!(status.address_text(), "192.0.2.57/24", "it stays in use");
        assert_eq!(
            iface.status(now + secs(12) + SEEN).state,
            BoxHealth::Ok,
            "gone long ago"
        );
        let own = iface.mac();
        let later = now + secs(5) + SEEN * 2;
        iface.frame(&claim(own, "192.0.2.99"), later);
        let reason = iface.status(later).reason.unwrap();
        assert!(reason.contains("MAC address 0a:5e:21:9c:44:b7"), "{reason}");
    }

    #[test]
    fn new_settings_disturb_only_what_they_change() {
        let now = Instant::now();
        let mut iface = up(fixed(), now);
        run(&mut iface, now, now + secs(2));
        iface.placed(iface.live(), None, None, Vec::new(), true);
        // Another service: the address stays.
        let open = spec(BoxInterface {
            allow: [crate::config::BoxService::Https].into(),
            ..fixed()
        });
        iface.update(open, 8, now);
        assert!(!iface.changed());
        // Another address: the old one goes, the new one is asked for.
        let moved = spec(BoxInterface {
            ipv4: BoxIpv4::Static("192.0.2.58/24".parse().unwrap()),
            ..BoxInterface::default()
        });
        iface.update(moved, 9, now);
        assert!(iface.changed());
        assert_eq!(iface.live().v4, None);
        run(&mut iface, now, now + secs(2));
        assert_eq!(iface.live().v4, Some("192.0.2.58/24".parse().unwrap()));
    }

    #[test]
    fn without_a_server_it_waits_and_asks_when_a_tunnel_comes_up() {
        let now = Instant::now();
        let mut iface = up(BoxInterface::default(), now);
        let down = BoxSpec {
            carried: false,
            ..spec(BoxInterface::default())
        };
        iface.update(down, 8, now);
        run(&mut iface, now, now + secs(240));
        let later = now + secs(240);
        let status = iface.status(later);
        assert_eq!(status.state, BoxHealth::Waiting);
        assert_eq!(
            status.state_text(),
            "waiting: no answer of a DHCP server for 4m, and no tunnel with this VLAN is up"
        );
        assert!(iface.step(later).is_empty(), "the next question is later");
        iface.update(spec(BoxInterface::default()), 9, later);
        assert_eq!(iface.step(later).len(), 1, "a tunnel came up: at once");
    }

    #[test]
    fn the_ipv6_gateway_is_the_router_as_long_as_it_says_so() {
        let now = Instant::now();
        let router = "fe80::1".parse().unwrap();
        let day = 86400;
        let packet = advertisement("fe80::1", 1800, 0, &[("2001:db8:10::", day, day)]);
        let mut iface = up(
            BoxInterface {
                ipv4: BoxIpv4::Off,
                ipv6: BoxIpv6::Slaac,
                ..BoxInterface::default()
            },
            now,
        );
        iface.frame(&packet, now);
        let live = iface.live();
        assert!(iface.changed() && live.v6.is_some());
        assert_eq!(live.gateway6, Some(router));
        iface.placed(live.clone(), None, None, Vec::new(), true);
        // The router says nothing more: the address stays, without a way
        // beyond the subnet.
        iface.step(now + secs(1800));
        assert!(iface.changed());
        assert_eq!(
            iface.live(),
            Live {
                gateway6: None,
                ..live
            }
        );
        // With an address that is entered the gateway is too.
        let net = "2001:db8:10::57/64".parse().unwrap();
        let mut iface = up(
            BoxInterface {
                ipv4: BoxIpv4::Off,
                ipv6: BoxIpv6::Static(net),
                ..BoxInterface::default()
            },
            now,
        );
        iface.frame(&packet, now);
        let live = iface.live();
        assert_eq!((live.v6, live.gateway6), (Some(net), None));
    }

    #[test]
    fn a_program_that_meddles_once_is_a_note_twice_an_error() {
        let now = Instant::now();
        let mut iface = up(fixed(), now);
        run(&mut iface, now, now + secs(2));
        iface.placed(iface.live(), None, None, Vec::new(), true);
        let stray = BoxRoute {
            table: MAIN,
            to: "0.0.0.0/0".parse().unwrap(),
            dev: Some("wlh10".into()),
            gateway: None,
            src: None,
        };
        let what = foreign_route(&stray).unwrap();
        iface.meddled(what.clone(), now);
        let status = iface.status(now);
        assert_eq!(status.state, BoxHealth::Ok);
        assert!(
            status.notes[0].contains("a route to 0.0.0.0/0"),
            "{:?}",
            status.notes
        );
        // The rest of the same, a moment later.
        iface.meddled("the address 192.0.2.99/24".into(), now + secs(1));
        iface.meddled(what.clone(), now + secs(2));
        let status = iface.status(now + secs(2));
        assert_eq!(status.state, BoxHealth::Ok);
        assert!(
            status.notes[0].contains("a route to 0.0.0.0/0, the address 192.0.2.99/24)"),
            "{:?}",
            status.notes
        );
        // It goes on.
        iface.meddled(what, now + secs(5));
        assert_eq!(iface.status(now + secs(5)).state, BoxHealth::Error);
        let own = BoxRoute {
            table: super::super::TABLE_BASE + 10,
            ..stray
        };
        assert_eq!(foreign_route(&own), None);
    }

    /// An answer of the DHCP server 192.0.2.1 in the VLAN.
    fn answer(iface: &Iface, kind: u8, xid: u32, address: &str) -> Vec<u8> {
        let mut m = vec![0u8; 236];
        m[..3].copy_from_slice(&[2, 1, 6]);
        m[4..8].copy_from_slice(&xid.to_be_bytes());
        m[16..20].copy_from_slice(&address.parse::<Ipv4Addr>().unwrap().octets());
        m[28..34].copy_from_slice(&iface.mac());
        m.extend([99, 130, 83, 99, 53, 1, kind, 54, 4, 192, 0, 2, 1]);
        m.extend([1, 4, 255, 255, 255, 0, 255]);
        let mut out = iface.mac().to_vec();
        out.extend(OTHER);
        out.extend([8, 0, 0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 17, 0, 0]);
        out.extend([192, 0, 2, 1, 255, 255, 255, 255, 0, 67, 0, 68]);
        out.extend(u16::try_from(8 + m.len()).unwrap().to_be_bytes());
        out.extend([0, 0]);
        out.extend(m);
        out
    }

    /// One in VLAN `vid` that a DHCP server gave `address`.
    fn leased(vid: u16, address: &str, now: Instant) -> Iface {
        let mut iface = up(BoxInterface::default(), now);
        iface.spec.name = format!("wlh{vid}");
        iface.step(now);
        iface.frame(&answer(&iface, 2, 7, address), now);
        iface.frame(&answer(&iface, 5, 7, address), now);
        run(&mut iface, now, now + secs(2));
        assert_eq!(
            iface.live().v4.map(|n| n.addr().to_string()).as_deref(),
            Some(address)
        );
        iface
    }

    #[test]
    fn no_address_from_dhcp_is_one_the_box_has_elsewhere() {
        let now = Instant::now();
        let uplink = BoxState {
            others: [("192.0.2.57".parse().unwrap(), "eth0".to_string())].into(),
            ..BoxState::default()
        };
        let none = (BoxState::default(), Common::default());
        // The uplink gets its address after the VLAN.
        let mut iface = leased(10, "192.0.2.57", now);
        iface.placed(iface.live(), None, None, Vec::new(), true);
        let sent = reserve(&mut [&mut iface], &none.0, &none.1, now);
        assert_eq!(sent, [("wlh10".to_string(), Vec::new())]);
        let sent = reserve(&mut [&mut iface], &uplink, &none.1, now);
        assert_eq!(sent[0].1.len(), 1, "it is declined");
        assert!(iface.changed());
        assert_eq!(iface.live().v4, None);
        iface.placed(iface.live(), None, None, Vec::new(), true);
        let status = iface.status(now);
        assert_eq!(status.state, BoxHealth::Error);
        assert_eq!(
            status.reason.as_deref(),
            Some(
                "the DHCP server 192.0.2.1 gives 192.0.2.57: refused, it is the address of eth0 on this box"
            )
        );

        // Two box interfaces with the same one: the first keeps it.
        let (mut one, mut two) = (leased(10, "192.0.2.57", now), leased(20, "192.0.2.57", now));
        reserve(&mut [&mut one, &mut two], &none.0, &none.1, now);
        assert!(one.live().v4.is_some() && two.live().v4.is_none());
        assert!(
            two.status(now)
                .reason
                .unwrap()
                .ends_with("the address of wlh10 on this box")
        );
        // It stays so, whichever comes first in the list later.
        reserve(&mut [&mut two, &mut one], &none.0, &none.1, now);
        assert!(one.live().v4.is_some() && two.live().v4.is_none());
        // One that is entered goes before.
        let mut entered = up(fixed(), now);
        reserve(&mut [&mut one, &mut entered], &none.0, &none.1, now);
        assert!(one.live().v4.is_none());

        // The gateway that is entered.
        let mut iface = leased(10, "192.0.2.57", now);
        iface.spec.settings.gateway = Some("192.0.2.57".parse().unwrap());
        reserve(&mut [&mut iface], &none.0, &none.1, now);
        assert!(iface.live().v4.is_none());
        // An address that is entered is up to the user.
        let mut entered = up(fixed(), now);
        run(&mut entered, now, now + secs(2));
        reserve(&mut [&mut entered], &uplink, &none.1, now);
        assert!(entered.live().v4.is_some());
    }

    #[test]
    fn what_does_not_reach_its_goal_is_said() {
        let now = Instant::now();
        let mut iface = up(
            BoxInterface {
                routes: ["198.51.100.0/24".parse().unwrap()].into(),
                ..fixed()
            },
            now,
        );
        run(&mut iface, now, now + secs(2));
        iface.placed(iface.live(), None, None, vec!["more".into()], true);
        let status = iface.status(now);
        assert_eq!(
            status.notes,
            [
                "no gateway is known: 198.51.100.0/24 is not reached",
                "more"
            ]
        );
        // It could not be put in place.
        iface.placed(
            Live::default(),
            Some("cannot create wlh10: no".into()),
            None,
            Vec::new(),
            false,
        );
        assert_eq!(
            iface.status(now).state_text(),
            "error: cannot create wlh10: no"
        );
        assert_eq!(iface.wake(), None);
    }
}
