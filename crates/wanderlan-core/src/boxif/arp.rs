//! ARP of the box interfaces: whether another device has an address
//! already (RFC 5227), before it is used and while it is.

use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

/// Ethertype of ARP.
pub const ETHERTYPE: u16 = 0x0806;
/// Length of an ARP packet for IPv4 over Ethernet, with the Ethernet
/// header.
const LEN: usize = 42;
/// Questions before an address is used, and the time between them.
const PROBES: u32 = 3;
const PROBE_GAP: Duration = Duration::from_millis(250);
/// How long an answer to the last one may take (also from the other end of
/// a slow tunnel).
const PROBE_WAIT: Duration = Duration::from_millis(500);

/// An ARP packet that came in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Arp {
    /// The MAC address of the sender.
    pub mac: [u8; 6],
    /// Its IPv4 address (0.0.0.0: it asks whether one is free).
    pub from: Ipv4Addr,
    /// The address it is about.
    pub about: Ipv4Addr,
}

impl Arp {
    /// The ARP packet in a frame; `None`: none, or a broken one.
    pub fn parse(frame: &[u8]) -> Option<Self> {
        let p = frame.get(..LEN)?;
        // Ethernet, IPv4, a request or an answer.
        if p[12..20] != [0x08, 0x06, 0, 1, 0x08, 0, 6, 4] || !matches!(p[20..22], [0, 1 | 2]) {
            return None;
        }
        let ip = |at: usize| Ipv4Addr::new(p[at], p[at + 1], p[at + 2], p[at + 3]);
        let mut mac = [0; 6];
        mac.copy_from_slice(&p[22..28]);
        Some(Self {
            mac,
            from: ip(28),
            about: ip(38),
        })
    }

    /// The MAC address of another device that uses `address`.
    pub fn claims(&self, address: Ipv4Addr, own: [u8; 6]) -> Option<[u8; 6]> {
        (self.mac != own && self.from == address).then_some(self.mac)
    }
}

/// A request of `mac` about `about`, to everyone; with `from` 0.0.0.0 the
/// question whether it is free, with `from` the same the announcement.
pub fn request(mac: [u8; 6], from: Ipv4Addr, about: Ipv4Addr) -> Vec<u8> {
    let mut out = Vec::with_capacity(LEN);
    out.extend([0xff; 6]);
    out.extend(mac);
    out.extend([0x08, 0x06, 0, 1, 0x08, 0, 6, 4, 0, 1]);
    out.extend(mac);
    out.extend(from.octets());
    out.extend([0; 6]);
    out.extend(about.octets());
    out
}

/// The question whether an address is free, about a second long.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    address: Ipv4Addr,
    mac: [u8; 6],
    sent: u32,
    next: Instant,
}

/// What a [`Check`] wants next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckStep {
    /// This frame is to be sent.
    Send(Vec<u8>),
    /// Nothing until then.
    Wait(Instant),
    /// Nobody has the address.
    Free,
}

impl Check {
    /// Asks for `address`, from `now` on.
    pub fn new(address: Ipv4Addr, mac: [u8; 6], now: Instant) -> Self {
        Self {
            address,
            mac,
            sent: 0,
            next: now,
        }
    }

    /// The address it asks for.
    pub fn address(&self) -> Ipv4Addr {
        self.address
    }

    /// When [`Self::step`] is due next.
    pub fn wake(&self) -> Instant {
        self.next
    }

    /// What to do at `now`.
    pub fn step(&mut self, now: Instant) -> CheckStep {
        if now < self.next {
            return CheckStep::Wait(self.next);
        }
        if self.sent == PROBES {
            return CheckStep::Free;
        }
        self.sent += 1;
        self.next = now
            + if self.sent == PROBES {
                PROBE_WAIT
            } else {
                PROBE_GAP
            };
        CheckStep::Send(request(self.mac, Ipv4Addr::UNSPECIFIED, self.address))
    }

    /// The device that has the address, or asks for it at the same time,
    /// by a packet that came in.
    pub fn taken(&self, arp: &Arp) -> Option<[u8; 6]> {
        let asks = arp.mac != self.mac && arp.from.is_unspecified() && arp.about == self.address;
        arp.claims(self.address, self.mac)
            .or_else(|| asks.then_some(arp.mac))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWN: [u8; 6] = [2, 0, 0x5e, 0, 0x53, 1];
    const OTHER: [u8; 6] = [2, 0, 0x5e, 0, 0x53, 2];
    const ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 57);

    #[test]
    fn what_is_built_is_read() {
        let frame = request(OWN, Ipv4Addr::UNSPECIFIED, ADDRESS);
        assert_eq!(frame.len(), LEN);
        assert_eq!(
            Arp::parse(&frame),
            Some(Arp {
                mac: OWN,
                from: Ipv4Addr::UNSPECIFIED,
                about: ADDRESS
            })
        );
        // Padded to the smallest frame, cut short, of another kind.
        let mut padded = frame.clone();
        padded.resize(60, 0);
        assert!(Arp::parse(&padded).is_some());
        for len in 0..LEN {
            assert_eq!(Arp::parse(&frame[..len]), None);
        }
        let mut other = frame;
        other[13] = 0;
        assert_eq!(Arp::parse(&other), None);
    }

    #[test]
    fn an_address_is_free_after_three_questions() {
        let t = Instant::now();
        let mut check = Check::new(ADDRESS, OWN, t);
        let mut now = t;
        let mut sent = 0;
        loop {
            match check.step(now) {
                CheckStep::Send(_) => sent += 1,
                CheckStep::Wait(until) => now = until,
                CheckStep::Free => break,
            }
        }
        assert_eq!(sent, 3);
        assert_eq!(now - t, Duration::from_secs(1));
    }

    #[test]
    fn another_device_with_it_is_named() {
        let check = Check::new(ADDRESS, OWN, Instant::now());
        let arp = |mac, from, about| Arp { mac, from, about };
        let gateway = Ipv4Addr::new(192, 0, 2, 1);
        let none = Ipv4Addr::UNSPECIFIED;
        assert_eq!(check.taken(&arp(OTHER, ADDRESS, gateway)), Some(OTHER));
        assert_eq!(check.taken(&arp(OTHER, none, ADDRESS)), Some(OTHER));
        // A device that looks for it has not got it; nor are its own.
        assert_eq!(check.taken(&arp(OTHER, gateway, ADDRESS)), None);
        assert_eq!(check.taken(&arp(OWN, none, ADDRESS)), None);
    }
}
