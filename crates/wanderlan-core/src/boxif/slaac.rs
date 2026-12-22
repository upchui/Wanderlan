//! IPv6 of the box interfaces by router advertisements (SLAAC, RFC 4862).
//!
//! The kernel would put the route of the prefix and the default route into
//! the main table, so it takes none on a box interface (`accept_ra 0`): the
//! daemon reads the advertisements from its packet socket, gives the
//! interface the address from its MAC address (the same every time), and
//! the router goes into the table of the interface.

use std::net::Ipv6Addr;
use std::time::{Duration, Instant};

use ipnet::Ipv6Net;

/// ICMPv6 type of a router advertisement.
pub const ADVERTISEMENT: u8 = 134;
/// The questions for a router after the interface came up, and the gap
/// between them; then [`SOLICIT_SLOW`] until one answers.
const SOLICITS: u32 = 3;
const SOLICIT_GAP: Duration = Duration::from_secs(4);
const SOLICIT_SLOW: Duration = Duration::from_secs(60);
/// A shorter rest of the lifetime of an address is not taken from an
/// advertisement that is not signed (RFC 4862, 5.5.3).
const LEAST: Duration = Duration::from_secs(2 * 3600);
/// Lifetimes are counted up to this (the kernel and `Instant` take it; the
/// next advertisement renews them).
const MOST: Duration = Duration::from_secs(30 * 24 * 3600);

/// The address of `prefix` (its first 64 bits) with the interface
/// identifier of `mac` (modified EUI-64).
pub fn eui64(prefix: Ipv6Addr, mac: [u8; 6]) -> Ipv6Addr {
    let mut out = prefix.octets();
    out[8..].copy_from_slice(&[
        mac[0] ^ 2,
        mac[1],
        mac[2],
        0xff,
        0xfe,
        mac[3],
        mac[4],
        mac[5],
    ]);
    out.into()
}

/// The sum of the 16 bit words of `data`.
fn sum(data: &[u8]) -> u32 {
    data.chunks(2)
        .map(|w| u32::from(u16::from_be_bytes([w[0], w.get(1).copied().unwrap_or(0)])))
        .sum()
}

/// The checksum of an upper-layer packet over IPv6.
fn checksum(src: Ipv6Addr, dst: Ipv6Addr, next: u8, payload: &[u8]) -> u16 {
    let len = u32::try_from(payload.len()).unwrap_or_default();
    let mut s = sum(&src.octets())
        + sum(&dst.octets())
        + (len >> 16)
        + (len & 0xffff)
        + u32::from(next)
        + sum(payload);
    while s > 0xffff {
        s = (s & 0xffff) + (s >> 16);
    }
    !u16::try_from(s).unwrap_or_default()
}

/// What an advertisement says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Advertisement {
    /// The router (its link-local address).
    pub router: Ipv6Addr,
    /// How long it is a default router (0: it is none).
    pub router_secs: u16,
    /// The prefix addresses are made from, with the seconds they are valid;
    /// the first one that is for that.
    pub prefix: Option<(Ipv6Net, u32)>,
    /// Addresses are given out by DHCPv6.
    pub managed: bool,
}

impl Advertisement {
    /// The advertisement in a frame; `None`: none, a broken one, or one
    /// that did not come from the link.
    pub fn parse(frame: &[u8]) -> Option<Self> {
        let ip = frame.get(14..)?;
        let header = ip.get(..40)?;
        if frame[12..14] != [0x86, 0xdd] || header[0] >> 4 != 6 || header[6] != 58 {
            return None;
        }
        // A router on the link: nobody passed it on.
        if header[7] != 255 {
            return None;
        }
        let address = |at: usize| {
            let mut a = [0u8; 16];
            a.copy_from_slice(&header[at..at + 16]);
            Ipv6Addr::from(a)
        };
        let (src, dst) = (address(8), address(24));
        let len = usize::from(u16::from_be_bytes([header[4], header[5]]));
        let icmp = ip.get(40..40 + len)?;
        if icmp.len() < 16
            || icmp[..2] != [ADVERTISEMENT, 0]
            || !src.is_unicast_link_local()
            || checksum(src, dst, 58, icmp) != 0
        {
            return None;
        }
        let mut out = Self {
            router: src,
            router_secs: u16::from_be_bytes([icmp[6], icmp[7]]),
            prefix: None,
            managed: icmp[5] & 0x80 != 0,
        };
        let mut options = &icmp[16..];
        while let [kind, units, ..] = *options {
            let len = usize::from(units) * 8;
            // (An option of length 0 makes the whole packet invalid.)
            let option = options.get(..len).filter(|o| !o.is_empty())?;
            if kind == 3 && len == 32 && option[3] & 0x40 != 0 && out.prefix.is_none() {
                let mut prefix = [0u8; 16];
                prefix.copy_from_slice(&option[16..32]);
                let prefix = Ipv6Addr::from(prefix);
                let secs = u32::from_be_bytes([option[4], option[5], option[6], option[7]]);
                if option[2] == 64 && !prefix.is_unicast_link_local() && !prefix.is_multicast() {
                    out.prefix = Ipv6Net::new(prefix, 64).ok().map(|n| (n.trunc(), secs));
                }
            }
            options = &options[len..];
        }
        Some(out)
    }
}

/// The question for a router, as a frame.
pub fn solicitation(mac: [u8; 6]) -> Vec<u8> {
    let src = super::filter::link_local(mac);
    let dst = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2);
    // With its own MAC address (option 1).
    let mut icmp = vec![133, 0, 0, 0, 0, 0, 0, 0, 1, 1];
    icmp.extend(mac);
    let sum = checksum(src, dst, 58, &icmp);
    icmp[2..4].copy_from_slice(&sum.to_be_bytes());
    let mut out = vec![0x33, 0x33, 0, 0, 0, 2];
    out.extend(mac);
    out.extend([0x86, 0xdd, 0x60, 0, 0, 0, 0, 16, 58, 255]);
    out.extend(src.octets());
    out.extend(dst.octets());
    out.extend(icmp);
    out
}

/// The address and the router of one interface, from the advertisements.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slaac {
    mac: [u8; 6],
    sent: u32,
    next: Instant,
    address: Option<(Ipv6Net, Instant)>,
    router: Option<(Ipv6Addr, Instant)>,
    /// A router answered that only DHCPv6 gives addresses.
    managed: bool,
}

impl Slaac {
    /// For an interface with `mac`, up since `now`.
    pub fn new(mac: [u8; 6], now: Instant) -> Self {
        Self {
            mac,
            sent: 0,
            next: now,
            address: None,
            router: None,
            managed: false,
        }
    }

    /// The address with its prefix.
    pub fn address(&self) -> Option<Ipv6Net> {
        self.address.map(|(net, _)| net)
    }

    /// Until when the address is valid.
    pub fn valid_until(&self) -> Option<Instant> {
        self.address.map(|(_, until)| until)
    }

    /// The router.
    pub fn router(&self) -> Option<Ipv6Addr> {
        self.router.map(|(router, _)| router)
    }

    /// The router names no prefix and says that DHCPv6 gives the addresses.
    pub fn wants_dhcp(&self) -> bool {
        self.managed && self.address.is_none()
    }

    /// Takes an advertisement. True if the address or the router changed.
    pub fn advertised(&mut self, ad: &Advertisement, now: Instant) -> bool {
        let before = (self.address(), self.router());
        self.managed = ad.managed && ad.prefix.is_none();
        let until = |secs: u64| now + Duration::from_secs(secs).min(MOST);
        if ad.router_secs > 0 {
            // The first router stays while it is one.
            if self.router.is_none_or(|(r, _)| r == ad.router) {
                self.router = Some((ad.router, until(u64::from(ad.router_secs))));
            }
        } else if self.router() == Some(ad.router) {
            self.router = None;
        }
        if let Some((prefix, secs)) = ad.prefix {
            let net = Ipv6Net::new(eui64(prefix.network(), self.mac), prefix.prefix_len())
                .unwrap_or(prefix);
            let said = until(u64::from(secs));
            match self.address {
                Some((has, old)) if has == net => {
                    // One packet must not take the address away at once.
                    let least = old.min(now + LEAST);
                    self.address = Some((net, said.max(least)));
                }
                // Another prefix (a new one of the provider): it follows.
                _ if secs > 0 => self.address = Some((net, said)),
                _ => {}
            }
        }
        before != (self.address(), self.router())
    }

    /// The network is there again (a tunnel came up): asks at once.
    pub fn ask(&mut self, now: Instant) {
        self.sent = 0;
        self.next = now;
    }

    /// What is due at `now`: a frame to send, and whether something ended.
    pub fn step(&mut self, now: Instant) -> (Option<Vec<u8>>, bool) {
        let before = (self.address(), self.router());
        self.address = self.address.filter(|(_, until)| *until > now);
        self.router = self.router.filter(|(_, until)| *until > now);
        let ended = before != (self.address(), self.router());
        if ended {
            self.ask(now);
        }
        if self.answered() || now < self.next {
            return (None, ended);
        }
        self.sent = self.sent.saturating_add(1);
        self.next = now
            + if self.sent < SOLICITS {
                SOLICIT_GAP
            } else {
                SOLICIT_SLOW
            };
        (Some(solicitation(self.mac)), ended)
    }

    /// When [`Self::step`] is due next.
    pub fn wake(&self) -> Option<Instant> {
        [
            (!self.answered()).then_some(self.next),
            self.address.map(|(_, until)| until),
            self.router.map(|(_, until)| until),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// Nothing to ask for (any more until something ends): routers tell
    /// what changes by themselves.
    fn answered(&self) -> bool {
        self.address.is_some() && (self.router.is_some() || self.sent >= SOLICITS)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC: [u8; 6] = [0x0a, 0x5e, 0x21, 0x9c, 0x44, 0xb7];
    const ADDRESS: &str = "2001:db8:10:0:85e:21ff:fe9c:44b7/64";

    /// An advertisement of fe80::1 for a prefix, with its checksum.
    fn frame(router_secs: u16, flags: u8, prefix: Option<(&str, u32)>) -> Vec<u8> {
        let src: Ipv6Addr = "fe80::1".parse().unwrap();
        let dst: Ipv6Addr = "ff02::1".parse().unwrap();
        let mut icmp = vec![134, 0, 0, 0, 64, flags];
        icmp.extend(router_secs.to_be_bytes());
        icmp.extend([0; 8]);
        // An option it does not know (MTU), then the prefix.
        icmp.extend([5, 1, 0, 0, 0, 0, 5, 220]);
        if let Some((prefix, secs)) = prefix {
            icmp.extend([3, 4, 64, 0xc0]);
            icmp.extend(secs.to_be_bytes());
            icmp.extend([0; 8]);
            icmp.extend(prefix.parse::<Ipv6Addr>().unwrap().octets());
        }
        let sum = checksum(src, dst, 58, &icmp);
        icmp[2..4].copy_from_slice(&sum.to_be_bytes());
        let mut out = vec![0x33, 0x33, 0, 0, 0, 1, 2, 0, 0x5e, 0, 0x53, 1, 0x86, 0xdd];
        out.extend([0x60, 0, 0, 0]);
        out.extend(u16::try_from(icmp.len()).unwrap().to_be_bytes());
        out.extend([58, 255]);
        out.extend(src.octets());
        out.extend(dst.octets());
        out.extend(icmp);
        out
    }

    fn ad(router_secs: u16, prefix: Option<(&str, u32)>) -> Advertisement {
        Advertisement::parse(&frame(router_secs, 0, prefix)).unwrap()
    }

    #[test]
    fn an_advertisement_is_read() {
        let ad = ad(1800, Some(("2001:db8:10::", 86400)));
        assert_eq!(ad.router, "fe80::1".parse::<Ipv6Addr>().unwrap());
        assert_eq!(
            ad.prefix,
            Some(("2001:db8:10::/64".parse().unwrap(), 86400))
        );
        assert_eq!((ad.router_secs, ad.managed), (1800, false));
    }

    #[test]
    fn a_broken_or_foreign_one_is_not() {
        let good = frame(1800, 0, Some(("2001:db8:10::", 86400)));
        for len in 0..good.len() {
            assert_eq!(Advertisement::parse(&good[..len]), None, "{len}");
        }
        // Every bit matters: the checksum, or the fields that are checked
        // (but for the MAC addresses, the traffic class and flow label).
        for at in (12..good.len()).filter(|at| !(15..18).contains(at)) {
            let mut bad = good.clone();
            bad[at] ^= 0x41;
            assert_eq!(Advertisement::parse(&bad), None, "byte {at}");
        }
        let mut routed = good;
        routed[21] = 64;
        assert_eq!(Advertisement::parse(&routed), None, "not from the link");
    }

    #[test]
    fn the_address_comes_from_the_mac_and_stays() {
        let t = Instant::now();
        let hours = |h: u64| t + Duration::from_secs(h * 3600);
        let mut s = Slaac::new(MAC, t);
        assert!(s.step(t).0.is_some(), "it asks at once");
        assert_eq!(s.step(t).0, None, "once");
        assert_eq!(s.wake(), Some(t + SOLICIT_GAP));
        assert!(s.advertised(&ad(1800, Some(("2001:db8:10::", 86400))), t));
        assert_eq!(s.address(), Some(ADDRESS.parse().unwrap()));
        assert_eq!(s.router(), Some("fe80::1".parse().unwrap()));
        // The same again changes nothing.
        assert!(!s.advertised(&ad(1800, Some(("2001:db8:10::", 86400))), t));
        // One that says 0 seconds leaves two hours.
        assert!(!s.advertised(&ad(1800, Some(("2001:db8:10::", 0))), t));
        assert_eq!(s.valid_until(), Some(hours(2)));
        // The router goes first, then the address; it asks again.
        let (asks, ended) = s.step(t + Duration::from_secs(1800));
        assert!(asks.is_some() && ended && s.router().is_none());
        let (_, ended) = s.step(hours(2));
        assert!(ended && s.address().is_none());
    }

    #[test]
    fn a_router_with_dhcpv6_only_is_named() {
        let t = Instant::now();
        let mut s = Slaac::new(MAC, t);
        let managed = Advertisement::parse(&frame(1800, 0x80, None)).unwrap();
        s.advertised(&managed, t);
        assert!(s.wants_dhcp());
        s.advertised(&ad(1800, Some(("2001:db8:10::", 86400))), t);
        assert!(!s.wants_dhcp());
    }

    #[test]
    fn the_question_is_well_formed() {
        let frame = solicitation(MAC);
        let (src, dst) = (super::super::filter::link_local(MAC), "ff02::2");
        assert_eq!(
            checksum(src, dst.parse().unwrap(), 58, &frame[54..]),
            0,
            "{frame:02x?}"
        );
        assert_eq!(frame.len(), 70);
    }
}
