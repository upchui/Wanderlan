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

/// A prefix addresses are made from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Prefix {
    /// Its network.
    pub net: Ipv6Net,
    /// The seconds an address of it is valid.
    pub valid: u32,
    /// The seconds it is to be used for something new, never more than
    /// `valid`; 0: another one takes its place.
    pub preferred: u32,
}

/// What an advertisement says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Advertisement {
    /// The router (its link-local address).
    pub router: Ipv6Addr,
    /// How long it is a default router (0: it is none).
    pub router_secs: u16,
    /// The prefixes addresses are made from, as the router has them.
    pub prefixes: Vec<Prefix>,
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
            prefixes: Vec::new(),
            managed: icmp[5] & 0x80 != 0,
        };
        let mut options = &icmp[16..];
        while let [kind, units, ..] = *options {
            let len = usize::from(units) * 8;
            // (An option of length 0 makes the whole packet invalid.)
            let option = options.get(..len).filter(|o| !o.is_empty())?;
            if kind == 3 && len == 32 && option[3] & 0x40 != 0 {
                let mut prefix = [0u8; 16];
                prefix.copy_from_slice(&option[16..32]);
                let prefix = Ipv6Addr::from(prefix);
                let secs = |at: usize| {
                    u32::from_be_bytes([option[at], option[at + 1], option[at + 2], option[at + 3]])
                };
                let (valid, preferred) = (secs(4), secs(8));
                // (One preferred for longer than it is valid does not count:
                // RFC 4862, 5.5.3.)
                if option[2] == 64
                    && preferred <= valid
                    && !prefix.is_unicast_link_local()
                    && !prefix.is_multicast()
                    && let Ok(net) = Ipv6Net::new(prefix, 64)
                {
                    out.prefixes.push(Prefix {
                        net: net.trunc(),
                        valid,
                        preferred,
                    });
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

/// The address made from a prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Address {
    /// With the prefix.
    net: Ipv6Net,
    /// Until when it is valid.
    until: Instant,
    /// The router that wanted the prefix used last.
    by: Ipv6Addr,
}

/// The address and the router of one interface, from the advertisements.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slaac {
    mac: [u8; 6],
    sent: u32,
    next: Instant,
    address: Option<Address>,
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
        self.address.map(|a| a.net)
    }

    /// Until when the address is valid.
    pub fn valid_until(&self) -> Option<Instant> {
        self.address.map(|a| a.until)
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
        self.managed = ad.managed && ad.prefixes.is_empty();
        let until = |secs: u64| now + Duration::from_secs(secs).min(MOST);
        if ad.router_secs > 0 {
            // The first router stays while it is one.
            if self.router.is_none_or(|(r, _)| r == ad.router) {
                self.router = Some((ad.router, until(u64::from(ad.router_secs))));
            }
        } else if self.router() == Some(ad.router) {
            self.router = None;
        }
        if let Some(prefix) = self.chosen(ad) {
            let net = Ipv6Net::new(
                eui64(prefix.net.network(), self.mac),
                prefix.net.prefix_len(),
            )
            .unwrap_or(prefix.net);
            let said = until(u64::from(prefix.valid));
            let has = self.address.filter(|a| a.net == net);
            // One packet must not take the address away at once.
            let least = has.map(|a| a.until.min(now + LEAST));
            self.address = Some(Address {
                net,
                until: least.map_or(said, |least| said.max(least)),
                by: has
                    .filter(|_| prefix.preferred == 0)
                    .map_or(ad.router, |a| a.by),
            });
        }
        before != (self.address(), self.router())
    }

    /// The prefix of `ad` the address is made from now; `None`: the
    /// advertisement changes nothing about it.
    ///
    /// The one it has stays while its router wants it used. Another takes
    /// its place where that router names one instead (a new one of the
    /// provider), or the router replies go to does. So two routers in the
    /// VLAN, each with a prefix of its own, do not take turns.
    fn chosen(&self, ad: &Advertisement) -> Option<Prefix> {
        let used = |p: &&Prefix| p.preferred > 0;
        let Some(has) = self.address else {
            let first = ad.prefixes.iter().find(used);
            return first
                .or_else(|| ad.prefixes.iter().find(|p| p.valid > 0))
                .copied();
        };
        let own = ad.prefixes.iter().find(|p| p.net == has.net.trunc());
        let may = has.by == ad.router || self.router() == Some(ad.router);
        own.filter(used)
            .or_else(|| ad.prefixes.iter().find(used).filter(|_| may))
            .or(own)
            .copied()
    }

    /// The network is there again (a tunnel came up): asks at once.
    pub fn ask(&mut self, now: Instant) {
        self.sent = 0;
        self.next = now;
    }

    /// What is due at `now`: a frame to send, and whether something ended.
    pub fn step(&mut self, now: Instant) -> (Option<Vec<u8>>, bool) {
        let before = (self.address(), self.router());
        self.address = self.address.filter(|a| a.until > now);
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
            self.valid_until(),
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
pub(super) mod tests {
    use super::*;

    const MAC: [u8; 6] = [0x0a, 0x5e, 0x21, 0x9c, 0x44, 0xb7];
    const ADDRESS: &str = "2001:db8:10:0:85e:21ff:fe9c:44b7/64";

    /// A day.
    const DAY: u32 = 86400;
    const TEN: &str = "2001:db8:10::";
    const TWENTY: &str = "2001:db8:20::";

    /// An advertisement of `router` for prefixes, each with the seconds it
    /// is valid and preferred, with its checksum.
    pub(in crate::boxif) fn frame(
        router: &str,
        router_secs: u16,
        flags: u8,
        prefixes: &[(&str, u32, u32)],
    ) -> Vec<u8> {
        let src: Ipv6Addr = router.parse().unwrap();
        let dst: Ipv6Addr = "ff02::1".parse().unwrap();
        let mut icmp = vec![134, 0, 0, 0, 64, flags];
        icmp.extend(router_secs.to_be_bytes());
        icmp.extend([0; 8]);
        // An option it does not know (MTU), then the prefixes.
        icmp.extend([5, 1, 0, 0, 0, 0, 5, 220]);
        for (prefix, valid, preferred) in prefixes {
            icmp.extend([3, 4, 64, 0xc0]);
            icmp.extend(valid.to_be_bytes());
            icmp.extend(preferred.to_be_bytes());
            icmp.extend([0; 4]);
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

    fn from(router: &str, router_secs: u16, prefixes: &[(&str, u32, u32)]) -> Advertisement {
        Advertisement::parse(&frame(router, router_secs, 0, prefixes)).unwrap()
    }

    fn ad(router_secs: u16, prefixes: &[(&str, u32, u32)]) -> Advertisement {
        from("fe80::1", router_secs, prefixes)
    }

    /// The address it makes in a prefix.
    fn made(prefix: &str) -> Option<Ipv6Net> {
        Ipv6Net::new(eui64(prefix.parse().unwrap(), MAC), 64).ok()
    }

    #[test]
    fn an_advertisement_is_read() {
        // (The third is preferred for longer than it is valid.)
        let wrong = ("2001:db8:30::", 60, 61);
        let ad = ad(1800, &[(TEN, DAY, 3600), (TWENTY, 60, 0), wrong]);
        assert_eq!(ad.router, "fe80::1".parse::<Ipv6Addr>().unwrap());
        let prefix = |net: &str, valid, preferred| Prefix {
            net: net.parse().unwrap(),
            valid,
            preferred,
        };
        assert_eq!(
            ad.prefixes,
            [
                prefix("2001:db8:10::/64", DAY, 3600),
                prefix("2001:db8:20::/64", 60, 0)
            ]
        );
        assert_eq!((ad.router_secs, ad.managed), (1800, false));
    }

    #[test]
    fn a_broken_or_foreign_one_is_not() {
        let good = frame("fe80::1", 1800, 0, &[(TEN, DAY, DAY)]);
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
        assert!(s.advertised(&ad(1800, &[(TEN, DAY, DAY)]), t));
        assert_eq!(s.address(), Some(ADDRESS.parse().unwrap()));
        assert_eq!(s.router(), Some("fe80::1".parse().unwrap()));
        // The same again changes nothing.
        assert!(!s.advertised(&ad(1800, &[(TEN, DAY, DAY)]), t));
        // One that says 0 seconds leaves two hours.
        assert!(!s.advertised(&ad(1800, &[(TEN, 0, 0)]), t));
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
        let managed = Advertisement::parse(&frame("fe80::1", 1800, 0x80, &[])).unwrap();
        s.advertised(&managed, t);
        assert!(s.wants_dhcp());
        s.advertised(&ad(1800, &[(TEN, DAY, DAY)]), t);
        assert!(!s.wants_dhcp());
    }

    #[test]
    fn a_prefix_that_is_replaced_makes_way_for_the_new_one() {
        let t = Instant::now();
        // The order in the packet says nothing.
        for flip in [false, true] {
            let list = |old: (&'static str, u32, u32)| {
                let mut out = [old, (TWENTY, DAY, DAY)];
                if flip {
                    out.reverse();
                }
                ad(1800, &out)
            };
            // Started after the change: the old one is over, or nearly.
            for old in [(TEN, 0, 0), (TEN, 7200, 0)] {
                let mut s = Slaac::new(MAC, t);
                assert!(s.advertised(&list(old), t));
                assert_eq!(s.address(), made(TWENTY), "{old:?}");
            }
            // Both are to be used: it keeps the one it has.
            let mut s = Slaac::new(MAC, t);
            s.advertised(&ad(1800, &[(TEN, DAY, DAY)]), t);
            assert!(!s.advertised(&list((TEN, DAY, DAY)), t));
            assert_eq!(s.address(), made(TEN));
            // The router is done with it.
            assert!(s.advertised(&list((TEN, 7200, 0)), t));
            assert_eq!(s.address(), made(TWENTY));
        }
        // Named no more, only the new one: it follows too.
        let mut s = Slaac::new(MAC, t);
        s.advertised(&ad(1800, &[(TEN, DAY, DAY)]), t);
        assert!(s.advertised(&ad(1800, &[(TWENTY, DAY, DAY)]), t));
        assert_eq!(s.address(), made(TWENTY));
        // Nothing takes its place: better one that ends than none.
        let mut s = Slaac::new(MAC, t);
        assert!(s.advertised(&ad(1800, &[(TEN, 7200, 0)]), t));
        assert_eq!(s.address(), made(TEN));
    }

    #[test]
    fn two_routers_with_a_prefix_each_do_not_take_turns() {
        let t = Instant::now();
        let at = |secs: u64| t + Duration::from_secs(secs);
        let one = |secs| from("fe80::1", secs, &[(TEN, DAY, DAY)]);
        let two = |secs| from("fe80::2", secs, &[(TWENTY, DAY, DAY)]);
        let router = |a: &str| Some(a.parse::<Ipv6Addr>().unwrap());
        let mut s = Slaac::new(MAC, t);
        assert!(s.advertised(&one(1800), t));
        for i in 0..5 {
            assert!(!s.advertised(&two(1800), at(i)));
            assert!(!s.advertised(&one(1800), at(i)));
        }
        assert_eq!((s.address(), s.router()), (made(TEN), router("fe80::1")));
        // The first is there no more: the other one with its prefix.
        let gone = at(4 + 1800);
        assert!(!s.advertised(&two(1800), at(1500)));
        let (asks, ended) = s.step(gone);
        assert!(asks.is_some() && ended);
        assert!(s.advertised(&two(1800), gone));
        assert_eq!((s.address(), s.router()), (made(TWENTY), router("fe80::2")));
        // It is back: nothing changes.
        assert!(!s.advertised(&one(1800), gone));
        // One that is no default router does not take the address of the one
        // that is, but the other way round.
        let mut s = Slaac::new(MAC, t);
        s.advertised(&two(0), t);
        assert_eq!((s.address(), s.router()), (made(TWENTY), None));
        assert!(s.advertised(&one(1800), t));
        assert!(!s.advertised(&two(0), t));
        assert_eq!((s.address(), s.router()), (made(TEN), router("fe80::1")));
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
