//! The DHCP client (RFC 2131, IPv4) of the box interfaces.
//!
//! Its own one, as a program of the system would set the address and a
//! default route itself, which must not happen here. It speaks through the
//! packet socket of the interface only (port 68 is closed to the daemon,
//! and to the VLAN), also where a renewal goes to the server alone.
//!
//! [`Client`] decides, the daemon sends, waits and sets: it gets the frames
//! that came in and the time, and says what is to be done ([`Action`]).
//! The server goes by the MAC address, so it is given no client identifier;
//! the lease is never given back (that would work against "always the same
//! address").
//!
//! Anyone in the VLAN can answer. So no address is taken that the box has or
//! needs elsewhere ([`Reserved`], also where that shows only later), and
//! what a lease in use says of itself comes only from an answer to a
//! question: from its own server, or from another one that renews the same
//! address once all are asked. A device that reads the questions along can
//! still answer as the server: DHCP has nothing against that.

use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use ipnet::Ipv4Net;

use super::reserved::Reserved;

/// The UDP ports of the server and the client.
pub const SERVER_PORT: u16 = 67;
/// See [`SERVER_PORT`].
pub const CLIENT_PORT: u16 = 68;
const COOKIE: [u8; 4] = [99, 130, 83, 99];
/// Bytes before the cookie.
const FIXED: usize = 236;
/// The shortest lease taken as said.
const LEASE_MIN: Duration = Duration::from_secs(60);
/// The longest one (the "infinite" ones too): renewed at the half.
const LEASE_MAX: Duration = Duration::from_secs(30 * 24 * 3600);
/// The wait for an answer: the first one, doubled each time up to the most.
const RETRY_FIRST: Duration = Duration::from_secs(4);
const RETRY_MAX: Duration = Duration::from_secs(60);
/// Requests for an offered address, or the one from before, until the
/// client looks for a server anew.
const REQUESTS: u32 = 3;
/// The wait after another device had the address the server gave.
const AFTER_CONFLICT: Duration = Duration::from_secs(10);
/// The shortest wait between two renewals.
const RENEW_MIN: Duration = Duration::from_secs(60);

/// The kinds of messages the client deals with (option 53).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Is there a server?
    Discover,
    /// A server offers an address.
    Offer,
    /// The client wants it, or wants to keep it.
    Request,
    /// Another device has it.
    Decline,
    /// The server gives it.
    Ack,
    /// It does not.
    Nak,
}

impl Kind {
    const ALL: [(Self, u8); 6] = [
        (Self::Discover, 1),
        (Self::Offer, 2),
        (Self::Request, 3),
        (Self::Decline, 4),
        (Self::Ack, 5),
        (Self::Nak, 6),
    ];

    fn code(self) -> u8 {
        Self::ALL
            .iter()
            .find(|(kind, _)| *kind == self)
            .map_or(0, |(_, code)| *code)
    }
}

/// An answer of a server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    kind: Kind,
    xid: u32,
    /// The address it gives.
    address: Ipv4Addr,
    server: Option<Ipv4Addr>,
    /// Who sent the frame (the server, or the router that passed it on).
    via: [u8; 6],
    mask: Option<Ipv4Addr>,
    routers: Vec<Ipv4Addr>,
    dns: Vec<Ipv4Addr>,
    domain: Option<String>,
    lease: Option<u32>,
    renew: Option<u32>,
    rebind: Option<u32>,
}

/// An address the server gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    /// The address with the prefix of its subnet.
    pub address: Ipv4Net,
    /// The gateway of the VLAN.
    pub gateway: Option<Ipv4Addr>,
    /// The DNS servers.
    pub dns: Vec<Ipv4Addr>,
    /// The domain of the network.
    pub domain: Option<String>,
    /// The server.
    pub server: Ipv4Addr,
    via: [u8; 6],
    /// When the client asks to keep it: the server alone, then everyone.
    pub renew: Instant,
    rebind: Instant,
    /// Until when it is the box's.
    pub until: Instant,
}

fn ipv4(bytes: &[u8]) -> Option<Ipv4Addr> {
    <[u8; 4]>::try_from(bytes).ok().map(Ipv4Addr::from)
}

impl Reply {
    /// The answer to `mac` in a frame; `None`: none, or a broken one.
    pub fn parse(frame: &[u8], mac: [u8; 6]) -> Option<Self> {
        let ip = frame.get(14..)?;
        let head = ip.get(..20)?;
        let words = usize::from(head[0] & 0x0f) * 4;
        // IPv4 and UDP, no later fragment, none to follow.
        if frame[12..14] != [0x08, 0x00]
            || head[0] >> 4 != 4
            || words < 20
            || head[9] != 17
            || u16::from_be_bytes([head[6], head[7]]) & 0x3fff != 0
        {
            return None;
        }
        let udp = ip.get(words..)?;
        let ports = udp.get(..8)?;
        let len = usize::from(u16::from_be_bytes([ports[4], ports[5]]));
        if ports[..4] != [0, 67, 0, 68] {
            return None;
        }
        let m = udp.get(8..len)?;
        // An answer over Ethernet to this interface.
        if m.len() < FIXED + 4
            || m[..3] != [2, 1, 6]
            || m[28..34] != mac
            || m[FIXED..FIXED + 4] != COOKIE
        {
            return None;
        }
        let mut via = [0; 6];
        via.copy_from_slice(&frame[6..12]);
        let mut out = Self {
            kind: Kind::Nak,
            xid: u32::from_be_bytes([m[4], m[5], m[6], m[7]]),
            address: ipv4(&m[16..20])?,
            server: None,
            via,
            mask: None,
            routers: Vec::new(),
            dns: Vec::new(),
            domain: None,
            lease: None,
            renew: None,
            rebind: None,
        };
        let mut kind = None;
        let mut overload = 0;
        out.options(&m[FIXED + 4..], &mut kind, &mut overload)?;
        // The fields for a boot file and a name may hold more options.
        for (bit, area) in [(1, 108..FIXED), (2, 44..108)] {
            if overload & bit != 0 {
                out.options(&m[area], &mut kind, &mut 0)?;
            }
        }
        out.kind = kind?;
        Some(out)
    }

    fn options(
        &mut self,
        mut rest: &[u8],
        kind: &mut Option<Kind>,
        overload: &mut u8,
    ) -> Option<()> {
        let seconds = |value: &[u8]| <[u8; 4]>::try_from(value).ok().map(u32::from_be_bytes);
        let addresses = |value: &[u8]| {
            value
                .as_chunks::<4>()
                .0
                .iter()
                .map(|a| Ipv4Addr::from(*a))
                .collect()
        };
        loop {
            match *rest {
                [] | [255, ..] => return Some(()),
                [0, ..] => rest = &rest[1..],
                [code, len, ..] => {
                    let value = rest.get(2..2 + usize::from(len))?;
                    match code {
                        1 => self.mask = ipv4(value),
                        3 => self.routers = addresses(value),
                        6 => self.dns = addresses(value),
                        15 => {
                            let text = String::from_utf8_lossy(value);
                            let text = text.trim_end_matches('\0');
                            self.domain = crate::config::parse_domain(text).ok();
                        }
                        51 => self.lease = seconds(value),
                        52 => *overload = value.first().copied().unwrap_or(0),
                        53 => {
                            *kind = Kind::ALL
                                .iter()
                                .find(|(_, code)| value == [*code])
                                .map(|(kind, _)| *kind);
                        }
                        54 => self.server = ipv4(value),
                        58 => self.renew = seconds(value),
                        59 => self.rebind = seconds(value),
                        _ => {}
                    }
                    rest = &rest[2 + usize::from(len)..];
                }
                [_] => return None,
            }
        }
    }

    /// The lease it gives from `now` on, or why it cannot be used.
    fn lease(&self, now: Instant) -> Result<Lease, String> {
        let server = self
            .server
            .ok_or("the DHCP server does not say who it is")?;
        let mask = self.mask.ok_or("the DHCP server names no subnet mask")?;
        let a = self.address;
        let address = Ipv4Net::with_netmask(a, mask)
            .ok()
            .filter(|net| {
                let whole = net.prefix_len() >= 31;
                net.prefix_len() >= 8 && (whole || (a != net.network() && a != net.broadcast()))
            })
            .filter(|_| !(a.is_unspecified() || a.is_loopback() || a.is_multicast()))
            .ok_or_else(|| format!("the DHCP server gives {a} with the subnet mask {mask}"))?;
        let secs = |s: u32| Duration::from_secs(u64::from(s));
        let lasts = secs(self.lease.unwrap_or(3600)).clamp(LEASE_MIN, LEASE_MAX);
        // (Whoever routes or gives addresses there has one already.)
        for (is, what) in [
            (a == server, "its own address"),
            (self.routers.contains(&a), "the address of the router"),
        ] {
            if is {
                return Err(refusal(server, a, what));
            }
        }
        let rebind = self
            .rebind
            .map(secs)
            .filter(|t| *t < lasts)
            .unwrap_or(lasts * 7 / 8);
        let renew = self
            .renew
            .map(secs)
            .filter(|t| *t < rebind && !t.is_zero())
            .unwrap_or((lasts / 2).min(rebind));
        Ok(Lease {
            address,
            gateway: self
                .routers
                .iter()
                .copied()
                .find(|r| super::route::gateway4(address, *r)),
            dns: self.dns.clone(),
            domain: self.domain.clone(),
            server,
            via: self.via,
            renew: now + renew,
            rebind: now + rebind,
            until: now + lasts,
        })
    }
}

/// Why `address`, which `server` gives, is not taken: it is `what`.
fn refusal(server: Ipv4Addr, address: Ipv4Addr, what: &str) -> String {
    format!("the DHCP server {server} gives {address}: refused, it is {what}")
}

/// What a message of the client says besides its kind.
struct Message<'a> {
    kind: Kind,
    xid: u32,
    mac: [u8; 6],
    /// Seconds since it began to look.
    secs: u16,
    /// The address it has (a renewal).
    has: Option<Ipv4Addr>,
    /// The address it wants (option 50).
    wants: Option<Ipv4Addr>,
    /// The server it speaks to (option 54).
    server: Option<Ipv4Addr>,
    hostname: &'a str,
    /// To the server alone, by this MAC address.
    to: Option<([u8; 6], Ipv4Addr)>,
}

/// The sum over IPv4 and UDP headers and data.
fn checksum(parts: &[&[u8]]) -> u16 {
    let mut s: u32 = parts
        .iter()
        .flat_map(|p| p.chunks(2))
        .map(|w| u32::from(u16::from_be_bytes([w[0], w.get(1).copied().unwrap_or(0)])))
        .sum();
    while s > 0xffff {
        s = (s & 0xffff) + (s >> 16);
    }
    !u16::try_from(s).unwrap_or_default()
}

impl Message<'_> {
    fn frame(&self) -> Vec<u8> {
        let mut m = vec![0u8; FIXED];
        m[..3].copy_from_slice(&[1, 1, 6]);
        m[4..8].copy_from_slice(&self.xid.to_be_bytes());
        m[8..10].copy_from_slice(&self.secs.to_be_bytes());
        if let Some(has) = self.has {
            m[12..16].copy_from_slice(&has.octets());
        }
        m[28..34].copy_from_slice(&self.mac);
        m.extend(COOKIE);
        m.extend([53, 1, self.kind.code()]);
        for (code, address) in [(50, self.wants), (54, self.server)] {
            if let Some(address) = address {
                m.extend([code, 4]);
                m.extend(address.octets());
            }
        }
        if self.kind != Kind::Decline {
            let name = self.hostname.as_bytes();
            if let Ok(len @ 1..=63) = u8::try_from(name.len()) {
                m.extend([12, len]);
                m.extend(name);
            }
            // The largest message it takes, and what it wants to know.
            m.extend([57, 2, 0x05, 0xdc]);
            m.extend([55, 9, 1, 3, 6, 15, 51, 54, 58, 59, 28]);
        }
        m.push(255);
        // (The smallest message old servers take.)
        m.resize(m.len().max(300), 0);

        let from = self.has.unwrap_or(Ipv4Addr::UNSPECIFIED);
        let (mac, to) = self.to.unwrap_or(([0xff; 6], Ipv4Addr::BROADCAST));
        let len = |n: usize| u16::try_from(n).unwrap_or_default().to_be_bytes();
        let udp_len = len(8 + m.len());
        let mut udp = vec![0, 68, 0, 67];
        udp.extend(udp_len);
        udp.extend([0, 0]);
        let sum = checksum(&[&from.octets(), &to.octets(), &[0, 17], &udp_len, &udp, &m]);
        udp[6..8].copy_from_slice(&if sum == 0 { 0xffff } else { sum }.to_be_bytes());
        let mut ip = vec![0x45, 0];
        ip.extend(len(28 + m.len()));
        ip.extend([0, 0, 0, 0, 64, 17, 0, 0]);
        ip.extend(from.octets());
        ip.extend(to.octets());
        let sum = checksum(&[&ip]);
        ip[10..12].copy_from_slice(&sum.to_be_bytes());
        let mut out = Vec::with_capacity(42 + m.len());
        out.extend(mac);
        out.extend(self.mac);
        out.extend([0x08, 0x00]);
        out.extend(ip);
        out.extend(udp);
        out.extend(m);
        out
    }
}

/// What the daemon does for the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Sends this frame.
    Send(Vec<u8>),
    /// Asks whether another device has this address, and tells the client
    /// ([`Client::checked`]).
    Check(Ipv4Addr),
    /// The interface has this lease now (a new one, or renewed).
    Bound(Lease),
    /// The interface has no address any more, and why.
    Lost(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum State {
    /// Looks for a server; `sent` questions so far.
    Discover { sent: u32 },
    /// Wants the address a server offers, or (without `server`) the one it
    /// had before.
    Request {
        address: Ipv4Addr,
        server: Option<Ipv4Addr>,
        sent: u32,
    },
    /// Whether another device has the address is asked.
    Check(Lease),
    /// Has it.
    Bound(Lease),
}

/// The client of one interface.
#[derive(Debug, Clone)]
pub struct Client {
    mac: [u8; 6],
    hostname: String,
    state: State,
    /// The number of the exchange: answers have to name it.
    xid: u32,
    /// Since when it looks for an address.
    since: Instant,
    /// When it sends next.
    next: Instant,
    /// The address it had last, which it asks for.
    last: Option<Ipv4Addr>,
    /// What was wrong with the last answer.
    problem: Option<String>,
    /// It asked to keep the address it has, and nobody answered yet.
    asked: bool,
    /// The addresses it takes from nobody.
    reserved: Reserved,
}

impl Client {
    /// A client for the interface with `mac`, from `now` on; `last`: the
    /// address it had before. `random` numbers the exchange.
    pub fn new(
        mac: [u8; 6],
        hostname: &str,
        last: Option<Ipv4Addr>,
        random: u32,
        now: Instant,
    ) -> Self {
        // (Only the name of the host, not its domain.)
        let hostname = hostname.split('.').next().unwrap_or_default().to_string();
        Self {
            mac,
            hostname,
            state: match last {
                Some(address) => State::Request {
                    address,
                    server: None,
                    sent: 0,
                },
                None => State::Discover { sent: 0 },
            },
            xid: random,
            since: now,
            next: now,
            last,
            problem: None,
            asked: false,
            reserved: Reserved::default(),
        }
    }

    /// The lease it has.
    pub fn lease(&self) -> Option<&Lease> {
        match &self.state {
            State::Bound(lease) => Some(lease),
            _ => None,
        }
    }

    /// Since when it has been without an address.
    pub fn since(&self) -> Instant {
        self.since
    }

    /// What is wrong, if the server answers but to no avail.
    pub fn problem(&self) -> Option<&str> {
        self.problem.as_deref()
    }

    /// When [`Self::step`] is due.
    pub fn wake(&self) -> Option<Instant> {
        match &self.state {
            State::Check(_) => None,
            State::Bound(lease) => Some(self.next.min(lease.until)),
            _ => Some(self.next),
        }
    }

    fn message(&self, kind: Kind, now: Instant) -> Message<'_> {
        let secs = now.saturating_duration_since(self.since).as_secs();
        Message {
            kind,
            xid: self.xid,
            mac: self.mac,
            secs: u16::try_from(secs).unwrap_or(u16::MAX),
            has: None,
            wants: None,
            server: None,
            hostname: &self.hostname,
            to: None,
        }
    }

    /// What the box has and needs elsewhere now. An address among them that
    /// the client asks for or has goes: it is declined, so that the server
    /// gives another one.
    pub fn reserve(&mut self, reserved: Reserved, now: Instant) -> Vec<Action> {
        self.reserved = reserved;
        self.last = self.last.filter(|a| self.reserved.what(*a).is_none());
        let (address, server) = match &self.state {
            State::Discover { .. } => return Vec::new(),
            State::Request {
                address, server, ..
            } => (*address, *server),
            State::Check(lease) | State::Bound(lease) => (lease.address.addr(), Some(lease.server)),
        };
        if self.reserved.what(address).is_none() {
            return Vec::new();
        }
        let Some(server) = server else {
            // (Its own from before: nobody gave it yet.)
            self.discover(now);
            return Vec::new();
        };
        let had = self.lease().is_some();
        let mut out = self.refuse(address, server, now);
        if had {
            self.since = now;
            out.insert(0, Action::Lost(self.problem.clone().unwrap_or_default()));
        }
        out
    }

    /// Refuses `address`, one of the reserved ones, which `server` gave, and
    /// looks for another later.
    fn refuse(&mut self, address: Ipv4Addr, server: Ipv4Addr, now: Instant) -> Vec<Action> {
        let out = vec![self.decline(address, server, now)];
        self.last = None;
        self.discover(now + AFTER_CONFLICT);
        out
    }

    /// Tells `server` that the box does not take `address` (it is to give it
    /// to nobody for now); where it is a reserved one, that is the problem.
    fn decline(&mut self, address: Ipv4Addr, server: Ipv4Addr, now: Instant) -> Action {
        if let Some(what) = self.reserved.what(address) {
            self.problem = Some(refusal(server, address, what));
        }
        let decline = Message {
            wants: Some(address),
            server: Some(server),
            ..self.message(Kind::Decline, now)
        };
        Action::Send(decline.frame())
    }

    /// Looks for a server from `at` on.
    fn discover(&mut self, at: Instant) {
        self.asked = false;
        self.state = State::Discover { sent: 0 };
        self.xid = self.xid.wrapping_add(1);
        self.next = at;
    }

    /// What is due at `now`.
    pub fn step(&mut self, now: Instant) -> Vec<Action> {
        if self.wake().is_none_or(|at| now < at) {
            return Vec::new();
        }
        let wait = |sent: u32| (RETRY_FIRST * 2u32.pow(sent.min(4))).min(RETRY_MAX);
        match self.state.clone() {
            State::Discover { sent } => {
                self.state = State::Discover {
                    sent: sent.saturating_add(1),
                };
                self.next = now + wait(sent);
                let m = Message {
                    wants: self.last,
                    ..self.message(Kind::Discover, now)
                };
                vec![Action::Send(m.frame())]
            }
            State::Request {
                address,
                server,
                sent,
            } => {
                if sent == REQUESTS {
                    self.discover(now);
                    return self.step(now);
                }
                self.next = now + wait(sent);
                self.state = State::Request {
                    address,
                    server,
                    sent: sent + 1,
                };
                let m = Message {
                    wants: Some(address),
                    server,
                    ..self.message(Kind::Request, now)
                };
                vec![Action::Send(m.frame())]
            }
            State::Check(_) => Vec::new(),
            State::Bound(lease) if now >= lease.until => {
                self.since = now;
                self.discover(now);
                let mut out = vec![Action::Lost(
                    "the DHCP server did not renew the lease".into(),
                )];
                out.extend(self.step(now));
                out
            }
            State::Bound(lease) => {
                // The server alone, then whichever there is; again at the
                // half of what is left.
                let alone = now < lease.rebind;
                let end = if alone { lease.rebind } else { lease.until };
                self.next = now + (end.saturating_duration_since(now) / 2).max(RENEW_MIN);
                if alone {
                    self.next = self.next.min(lease.rebind);
                }
                self.asked = true;
                let m = Message {
                    has: Some(lease.address.addr()),
                    to: alone.then_some((lease.via, lease.server)),
                    ..self.message(Kind::Request, now)
                };
                vec![Action::Send(m.frame())]
            }
        }
    }

    /// Takes the answer of a server.
    pub fn answered(&mut self, reply: &Reply, now: Instant) -> Vec<Action> {
        if reply.xid != self.xid {
            return Vec::new();
        }
        match (self.state.clone(), reply.kind) {
            (State::Discover { .. }, Kind::Offer) => match reply.lease(now) {
                // (The offers of other servers to this question still count.)
                Ok(lease) if self.reserved.what(lease.address.addr()).is_some() => {
                    vec![self.decline(lease.address.addr(), lease.server, now)]
                }
                Ok(lease) => {
                    self.problem = None;
                    self.state = State::Request {
                        address: lease.address.addr(),
                        server: Some(lease.server),
                        sent: 0,
                    };
                    self.next = now;
                    self.step(now)
                }
                Err(why) => {
                    self.problem = Some(why);
                    Vec::new()
                }
            },
            (State::Request { server, .. }, Kind::Ack)
                if server.is_none() || server == reply.server =>
            {
                match reply.lease(now) {
                    Ok(lease) if self.reserved.what(lease.address.addr()).is_some() => {
                        self.refuse(lease.address.addr(), lease.server, now)
                    }
                    Ok(lease) => {
                        let address = lease.address.addr();
                        self.state = State::Check(lease);
                        vec![Action::Check(address)]
                    }
                    Err(why) => {
                        self.problem = Some(why);
                        Vec::new()
                    }
                }
            }
            // (Without a server it asked all of them for the address from
            // before, and has none: whichever says no, it looks anew.)
            (State::Request { server, .. }, Kind::Nak)
                if server.is_none() || server == reply.server =>
            {
                self.last = None;
                // (Not at once: a server that refuses everything.)
                self.discover(now + Duration::from_secs(u64::from(server.is_some()) * 10));
                self.step(now)
            }
            (State::Bound(has), kind) if self.asked => {
                let own = reply.server == Some(has.server);
                match (kind, reply.lease(now)) {
                    // (Another server only where all were asked.)
                    (Kind::Ack, Ok(lease))
                        if lease.address == has.address && (own || now >= has.rebind) =>
                    {
                        self.asked = false;
                        self.next = lease.renew;
                        self.state = State::Bound(lease.clone());
                        vec![Action::Bound(lease)]
                    }
                    // Another address, or one that cannot be used.
                    (Kind::Ack, _) if own => {
                        self.lost("the DHCP server gives another address", now)
                    }
                    (Kind::Nak, _) if own => {
                        self.last = None;
                        self.lost("the DHCP server took the address back", now)
                    }
                    _ => Vec::new(),
                }
            }
            _ => Vec::new(),
        }
    }

    fn lost(&mut self, why: &str, now: Instant) -> Vec<Action> {
        self.since = now;
        self.discover(now);
        let mut out = vec![Action::Lost(why.into())];
        out.extend(self.step(now));
        out
    }

    /// The answer to [`Action::Check`]: the MAC address of the device that
    /// has the address, if one has.
    pub fn checked(&mut self, taken: Option<[u8; 6]>, now: Instant) -> Vec<Action> {
        let State::Check(lease) = self.state.clone() else {
            return Vec::new();
        };
        let address = lease.address.addr();
        match taken {
            None => {
                self.problem = None;
                self.last = Some(address);
                self.asked = false;
                self.next = lease.renew;
                self.state = State::Bound(lease.clone());
                vec![Action::Bound(lease)]
            }
            Some(mac) => {
                self.problem = Some(format!(
                    "{address}, which the DHCP server gives, is in use by {}",
                    crate::breakout::mac_text(&mac)
                ));
                self.refuse(address, lease.server, now)
            }
        }
    }

    /// Asks the server now: the network is there again (a tunnel came up),
    /// or the user wants it. An address it has stays meanwhile.
    pub fn ask(&mut self, now: Instant) {
        match &mut self.state {
            State::Discover { sent } | State::Request { sent, .. } => *sent = 0,
            State::Check(_) => return,
            // (Whichever server there is, not only the one from before.)
            State::Bound(lease) => lease.rebind = now,
        }
        self.next = now;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC: [u8; 6] = [0x0a, 0x5e, 0x21, 0x9c, 0x44, 0xb7];
    const ROUTER: [u8; 6] = [2, 0, 0x5e, 0, 0x53, 1];
    const SERVER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 57);

    fn secs(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    /// The frame of a message as the server sees it: its fields by a reader
    /// of the test's own.
    #[derive(Debug, PartialEq, Eq)]
    struct Seen {
        kind: u8,
        xid: u32,
        to: Ipv4Addr,
        has: Ipv4Addr,
        wants: Option<Ipv4Addr>,
        server: Option<Ipv4Addr>,
        hostname: Option<String>,
    }

    fn seen(frame: &[u8]) -> Seen {
        assert_eq!(checksum(&[&frame[14..34]]), 0, "the IPv4 header");
        let udp_len = &frame[38..40];
        assert_eq!(
            checksum(&[&frame[26..34], &[0, 17], udp_len, &frame[34..]]),
            0,
            "UDP"
        );
        let m = &frame[42..];
        assert_eq!(m[28..34], MAC);
        let mut options = &m[240..];
        let mut out = Seen {
            kind: 0,
            xid: u32::from_be_bytes(m[4..8].try_into().unwrap()),
            to: ipv4(&frame[30..34]).unwrap(),
            has: ipv4(&m[12..16]).unwrap(),
            wants: None,
            server: None,
            hostname: None,
        };
        while options[0] != 255 {
            let len = usize::from(options[1]);
            let value = &options[2..2 + len];
            match options[0] {
                53 => out.kind = value[0],
                50 => out.wants = ipv4(value),
                54 => out.server = ipv4(value),
                12 => out.hostname = Some(String::from_utf8(value.to_vec()).unwrap()),
                61 => panic!("a client identifier"),
                _ => {}
            }
            options = &options[2 + len..];
        }
        out
    }

    /// An answer of the server to `xid`.
    fn reply(kind: Kind, xid: u32, address: Ipv4Addr, lease: u32) -> Vec<u8> {
        reply_with(kind, xid, address, lease, &[SERVER])
    }

    /// The same with these routers.
    fn reply_with(
        kind: Kind,
        xid: u32,
        address: Ipv4Addr,
        lease: u32,
        routers: &[Ipv4Addr],
    ) -> Vec<u8> {
        reply_from(SERVER, kind, xid, address, lease, routers)
    }

    /// The same from another server.
    fn reply_from(
        server: Ipv4Addr,
        kind: Kind,
        xid: u32,
        address: Ipv4Addr,
        lease: u32,
        routers: &[Ipv4Addr],
    ) -> Vec<u8> {
        let mut m = vec![0u8; FIXED];
        m[..3].copy_from_slice(&[2, 1, 6]);
        m[4..8].copy_from_slice(&xid.to_be_bytes());
        m[16..20].copy_from_slice(&address.octets());
        m[28..34].copy_from_slice(&MAC);
        m.extend(COOKIE);
        m.extend([53, 1, kind.code(), 54, 4]);
        m.extend(server.octets());
        if kind != Kind::Nak {
            m.extend([1, 4, 255, 255, 255, 0]);
            if !routers.is_empty() {
                m.extend([3, u8::try_from(routers.len() * 4).unwrap()]);
                m.extend(routers.iter().flat_map(Ipv4Addr::octets));
            }
            m.extend([6, 8, 192, 0, 2, 53, 198, 51, 100, 53]);
            m.extend([0, 15, 12]);
            m.extend(b"corp.example");
            m.extend([51, 4]);
            m.extend(lease.to_be_bytes());
        }
        m.push(255);
        let mut out = MAC.to_vec();
        out.extend(ROUTER);
        out.extend([8, 0, 0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 17, 0, 0]);
        out.extend(SERVER.octets());
        out.extend(ADDRESS.octets());
        out.extend([0, 67, 0, 68]);
        out.extend(u16::try_from(8 + m.len()).unwrap().to_be_bytes());
        out.extend([0, 0]);
        out.extend(m);
        out
    }

    fn sent(actions: &[Action]) -> Seen {
        match actions {
            [Action::Send(frame)] | [Action::Lost(_), Action::Send(frame)] => seen(frame),
            other => panic!("{other:?}"),
        }
    }

    fn give(c: &mut Client, kind: Kind, address: Ipv4Addr, now: Instant) -> Vec<Action> {
        let frame = reply(kind, c.xid, address, 3600);
        c.answered(&Reply::parse(&frame, MAC).unwrap(), now)
    }

    /// A client with the address, since the time it returns.
    fn bound() -> (Client, Instant) {
        let t = Instant::now();
        let mut c = Client::new(MAC, "box1.corp.example", None, 7, t);
        let discover = sent(&c.step(t));
        assert_eq!((discover.kind, discover.to), (1, Ipv4Addr::BROADCAST));
        assert_eq!(discover.hostname.as_deref(), Some("box1"));
        let request = sent(&give(&mut c, Kind::Offer, ADDRESS, t));
        assert_eq!(
            (request.kind, request.wants, request.server),
            (3, Some(ADDRESS), Some(SERVER))
        );
        assert_eq!(
            give(&mut c, Kind::Ack, ADDRESS, t),
            [Action::Check(ADDRESS)]
        );
        assert_eq!(c.wake(), None, "the check tells it");
        let [Action::Bound(lease)] = &c.checked(None, t)[..] else {
            panic!()
        };
        assert_eq!(lease.address, "192.0.2.57/24".parse().unwrap());
        assert_eq!(lease.gateway, Some(SERVER));
        assert_eq!(lease.dns.len(), 2);
        assert_eq!(lease.domain.as_deref(), Some("corp.example"));
        assert_eq!(c.wake(), Some(t + secs(1800)));
        (c, t)
    }

    #[test]
    fn it_gets_an_address_and_keeps_it() {
        let (mut c, t) = bound();
        assert_eq!(c.step(t + secs(1799)), []);
        // The server alone, with the address it has.
        let renew = sent(&c.step(t + secs(1800)));
        assert_eq!(
            (renew.kind, renew.to, renew.has, renew.wants, renew.server),
            (3, SERVER, ADDRESS, None, None)
        );
        let now = t + secs(1801);
        assert!(matches!(
            &give(&mut c, Kind::Ack, ADDRESS, now)[..],
            [Action::Bound(_)]
        ));
        assert_eq!(c.wake(), Some(now + secs(1800)));
    }

    #[test]
    fn a_renewed_lease_can_name_another_gateway_or_none() {
        let (mut c, t) = bound();
        let mut now = t;
        let other = Ipv4Addr::new(192, 0, 2, 2);
        let far = Ipv4Addr::new(198, 51, 100, 1);
        let cases: [(&[Ipv4Addr], Option<Ipv4Addr>); 4] = [
            (&[other, SERVER], Some(other)),
            (&[], None),
            // (Only one in the subnet can be used.)
            (&[far], None),
            (&[far, SERVER], Some(SERVER)),
        ];
        for (routers, gateway) in cases {
            now += secs(1800);
            assert_eq!(sent(&c.step(now)).kind, 3);
            let frame = reply_with(Kind::Ack, c.xid, ADDRESS, 3600, routers);
            let actions = c.answered(&Reply::parse(&frame, MAC).unwrap(), now);
            assert!(matches!(&actions[..], [Action::Bound(_)]), "{actions:?}");
            let lease = c.lease().unwrap();
            assert_eq!(lease.address.addr(), ADDRESS, "the address stays");
            assert_eq!(lease.gateway, gateway, "{routers:?}");
        }
    }

    #[test]
    fn without_an_answer_it_asks_everyone_then_the_address_goes() {
        let (mut c, t) = bound();
        let mut to_everyone = 0;
        let end = loop {
            let at = c.wake().unwrap();
            match &c.step(at)[..] {
                [Action::Send(frame)] => {
                    let everyone = seen(frame).to == Ipv4Addr::BROADCAST;
                    assert_eq!(everyone, at >= t + secs(3150), "{:?}", at - t);
                    to_everyone += u32::from(everyone);
                }
                [Action::Lost(_), Action::Send(frame)] => {
                    assert_eq!(seen(frame).kind, 1, "it looks anew");
                    assert_eq!(seen(frame).wants, Some(ADDRESS), "for the same address");
                    break at;
                }
                other => panic!("{other:?}"),
            }
        };
        assert_eq!(end, t + secs(3600));
        assert!(to_everyone > 1);
        assert_eq!(c.since(), end);
    }

    #[test]
    fn after_a_restart_it_asks_for_the_same_address() {
        let t = Instant::now();
        let mut c = Client::new(MAC, "", Some(ADDRESS), 7, t);
        let request = sent(&c.step(t));
        assert_eq!(
            (request.kind, request.wants, request.server),
            (3, Some(ADDRESS), None)
        );
        assert_eq!(request.hostname, None);
        assert_eq!(
            give(&mut c, Kind::Ack, ADDRESS, t),
            [Action::Check(ADDRESS)]
        );

        // The server knows it no more: a new one at once.
        let mut c = Client::new(MAC, "", Some(ADDRESS), 7, t);
        c.step(t);
        let discover = sent(&give(&mut c, Kind::Nak, ADDRESS, t));
        assert_eq!((discover.kind, discover.wants), (1, None));

        // Nobody answers: it looks for any server, for hours.
        let mut c = Client::new(MAC, "", Some(ADDRESS), 7, t);
        let mut kinds = Vec::new();
        let mut gaps = Vec::new();
        let mut now = t;
        while kinds.len() < 12 {
            kinds.push(sent(&c.step(now)).kind);
            let next = c.wake().unwrap();
            gaps.push((next - now).as_secs());
            now = next;
        }
        assert_eq!(kinds, [3, 3, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1]);
        assert_eq!(gaps, [4, 8, 16, 4, 8, 16, 32, 60, 60, 60, 60, 60]);
        // A tunnel came up: at once.
        c.ask(t + secs(500));
        assert_eq!(c.wake(), Some(t + secs(500)));
    }

    #[test]
    fn an_address_in_use_is_declined() {
        let t = Instant::now();
        let mut c = Client::new(MAC, "", None, 7, t);
        c.step(t);
        give(&mut c, Kind::Offer, ADDRESS, t);
        give(&mut c, Kind::Ack, ADDRESS, t);
        let decline = sent(&c.checked(Some(ROUTER), t));
        assert_eq!(
            (decline.kind, decline.wants, decline.server),
            (4, Some(ADDRESS), Some(SERVER))
        );
        assert!(c.problem().unwrap().contains("02:00:5e:00:53:01"));
        assert_eq!(c.wake(), Some(t + AFTER_CONFLICT));
        assert_eq!(sent(&c.step(t + AFTER_CONFLICT)).wants, None);
    }

    #[test]
    fn a_refused_or_changed_address_goes() {
        for (kind, address) in [
            (Kind::Nak, ADDRESS),
            (Kind::Ack, Ipv4Addr::new(192, 0, 2, 58)),
        ] {
            let (mut c, t) = bound();
            c.step(t + secs(1800));
            let actions = give(&mut c, kind, address, t + secs(1800));
            assert!(
                matches!(&actions[..], [Action::Lost(_), Action::Send(_)]),
                "{actions:?}"
            );
            assert!(c.lease().is_none());
        }
    }

    /// What the box has elsewhere: its uplink's address.
    fn reserved(address: Ipv4Addr) -> Reserved {
        let mut out = Reserved::default();
        out.add(address, "the address of eth0 on this box".into());
        out
    }

    /// Why the client has no address.
    const WHY: &str = "the DHCP server 192.0.2.1 gives 192.0.2.57: refused, it is the address of eth0 on this box";

    #[test]
    fn an_address_the_box_has_elsewhere_is_never_taken() {
        let t = Instant::now();
        // Offered: declined, and the next question comes when it is due.
        let mut c = Client::new(MAC, "", None, 7, t);
        assert_eq!(c.reserve(reserved(ADDRESS), t), []);
        c.step(t);
        let due = c.wake();
        let decline = sent(&give(&mut c, Kind::Offer, ADDRESS, t));
        assert_eq!(
            (decline.kind, decline.wants, decline.server),
            (4, Some(ADDRESS), Some(SERVER))
        );
        assert_eq!((c.problem(), c.wake()), (Some(WHY), due));
        // Another offer to the same question still counts.
        let other = Ipv4Addr::new(192, 0, 2, 58);
        assert_eq!(
            sent(&give(&mut c, Kind::Offer, other, t)).wants,
            Some(other)
        );
        assert_eq!(c.problem(), None);
        // Given, though another one was asked for: the same.
        assert_eq!(sent(&give(&mut c, Kind::Ack, ADDRESS, t)).kind, 4);
        assert_eq!(
            (c.problem(), c.wake()),
            (Some(WHY), Some(t + AFTER_CONFLICT))
        );
        assert_eq!(sent(&c.step(t + AFTER_CONFLICT)).wants, None);

        // The one from before the restart is asked for no more.
        let mut c = Client::new(MAC, "", Some(ADDRESS), 7, t);
        assert_eq!(c.reserve(reserved(ADDRESS), t), []);
        let discover = sent(&c.step(t));
        assert_eq!((discover.kind, discover.wants), (1, None));

        // That of the router, that of the server itself, one inside
        // WireGuard.
        for (address, router, what) in [
            (ADDRESS, ADDRESS, "the address of the router"),
            (SERVER, ADDRESS, "its own address"),
            (Ipv4Addr::new(241, 2, 3, 4), SERVER, "inside WireGuard"),
        ] {
            let mut c = Client::new(MAC, "", None, 7, t);
            c.step(t);
            let frame = reply_with(Kind::Offer, 7, address, 3600, &[router]);
            let out = c.answered(&Reply::parse(&frame, MAC).unwrap(), t);
            assert!(
                !out.iter()
                    .any(|a| matches!(a, Action::Send(f) if seen(f).kind == 3)),
                "{address} is asked for"
            );
            assert!(c.problem().unwrap().contains(what), "{:?}", c.problem());
        }
    }

    #[test]
    fn an_address_the_box_gets_elsewhere_later_goes() {
        // In use already.
        let (mut c, t) = bound();
        assert_eq!(
            c.reserve(reserved(SERVER), t),
            [],
            "another one: nothing changes"
        );
        assert!(c.lease().is_some());
        let now = t + secs(100);
        let actions = c.reserve(reserved(ADDRESS), now);
        assert_eq!(actions[0], Action::Lost(WHY.into()));
        assert_eq!(sent(&actions).kind, 4);
        assert!(c.lease().is_none());
        assert_eq!((c.problem(), c.since()), (Some(WHY), now));
        assert_eq!(c.reserve(reserved(ADDRESS), now), [], "said once");
        assert_eq!(c.step(now), []);
        assert_eq!(sent(&c.step(now + AFTER_CONFLICT)).wants, None);

        // Asked for, or not in use yet.
        for given in [false, true] {
            let mut c = Client::new(MAC, "", None, 7, t);
            c.step(t);
            give(&mut c, Kind::Offer, ADDRESS, t);
            if given {
                give(&mut c, Kind::Ack, ADDRESS, t);
            }
            assert_eq!(sent(&c.reserve(reserved(ADDRESS), t)).kind, 4);
            assert_eq!(c.problem(), Some(WHY));
            assert_eq!(c.checked(None, t), [], "that question is over");
            assert!(c.lease().is_none());
        }
    }

    #[test]
    fn only_its_own_server_takes_an_address_back_and_only_when_asked() {
        let rogue = Ipv4Addr::new(192, 0, 2, 66);
        let from = |c: &mut Client, server, kind, address, now| {
            let frame = reply_from(server, kind, c.xid, address, 3600, &[server]);
            c.answered(&Reply::parse(&frame, MAC).unwrap(), now)
        };
        let other = Ipv4Addr::new(192, 0, 2, 58);
        let (mut c, t) = bound();
        let had = c.lease().cloned();
        // Nobody asked: whoever it comes from.
        for server in [SERVER, rogue] {
            for (kind, address) in [
                (Kind::Nak, ADDRESS),
                (Kind::Ack, ADDRESS),
                (Kind::Ack, other),
            ] {
                assert_eq!(from(&mut c, server, kind, address, t + secs(9)), []);
            }
        }
        // It asked its own server, then everyone.
        for (at, everyone) in [(1800, false), (3150, true)] {
            let now = t + secs(at);
            c.step(now);
            for (kind, address) in [(Kind::Nak, ADDRESS), (Kind::Ack, other)] {
                assert_eq!(from(&mut c, rogue, kind, address, now), [], "{at}");
            }
            assert_eq!(c.lease(), had.as_ref(), "{at}");
            if !everyone {
                assert_eq!(from(&mut c, rogue, Kind::Ack, ADDRESS, now), []);
                continue;
            }
            // Another server that knows the address renews it, and is its
            // own from then on.
            let out = from(&mut c, rogue, Kind::Ack, ADDRESS, now);
            assert!(matches!(&out[..], [Action::Bound(l)] if l.server == rogue));
            let now = now + secs(1800);
            c.step(now);
            assert_eq!(from(&mut c, SERVER, Kind::Nak, ADDRESS, now), []);
            let out = from(&mut c, rogue, Kind::Nak, ADDRESS, now);
            assert!(matches!(&out[..], [Action::Lost(_), Action::Send(_)]));
        }
    }

    #[test]
    fn answers_to_others_do_not_count() {
        let t = Instant::now();
        let mut c = Client::new(MAC, "", None, 7, t);
        c.step(t);
        let other = reply(Kind::Offer, 8, ADDRESS, 3600);
        let other = Reply::parse(&other, MAC).unwrap();
        assert_eq!(c.answered(&other, t), []);
        assert_eq!(
            Reply::parse(&reply(Kind::Offer, 7, ADDRESS, 3600), ROUTER),
            None
        );
        // An offer that cannot be used says why.
        for address in [Ipv4Addr::UNSPECIFIED, Ipv4Addr::new(192, 0, 2, 255)] {
            assert_eq!(give(&mut c, Kind::Offer, address, t), []);
            assert!(c.problem().unwrap().contains("255.255.255.0"));
        }
    }

    #[test]
    fn broken_packets_are_harmless() {
        let good = reply(Kind::Ack, 7, ADDRESS, 3600);
        assert!(Reply::parse(&good, MAC).is_some());
        for len in 0..good.len() {
            assert_eq!(Reply::parse(&good[..len], MAC), None, "{len}");
        }
        // A pseudorandom walk over the bytes: whatever comes out, no panic.
        let mut x = 0x2545_f491u32;
        let t = Instant::now();
        for _ in 0..20_000 {
            let mut bad = good.clone();
            for _ in 0..4 {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                let at = usize::try_from(x >> 8).unwrap() % bad.len();
                bad[at] = u8::try_from(x & 0xff).unwrap();
            }
            if let Some(r) = Reply::parse(&bad, MAC) {
                let _ = r.lease(t);
            }
        }
    }

    #[test]
    fn a_lease_without_end_is_renewed_all_the_same() {
        let frame = reply(Kind::Ack, 7, ADDRESS, u32::MAX);
        let t = Instant::now();
        let lease = Reply::parse(&frame, MAC).unwrap().lease(t).unwrap();
        assert_eq!(lease.until, t + LEASE_MAX);
        assert_eq!(lease.renew, t + LEASE_MAX / 2);
    }
}
