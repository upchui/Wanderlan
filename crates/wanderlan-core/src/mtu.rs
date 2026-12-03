//! Path MTU measurement and MSS calculation.
//!
//! The daemon measures the path MTU to every peer with UDP probes that have
//! the DF bit set, using a binary search over the probe size. The TCP MSS for
//! traffic through the tunnel is derived from it:
//!
//! `MSS = PMTU - 20 (outer IPv4) - 8 (UDP) - 8 (VXLAN) - 18 (Ethernet + VLAN tag) - 40 (inner IPv4 + TCP)`
//!
//! A network whose sites have IPv6 addresses sends its tunnel packets over
//! IPv6: the outer header takes 40 bytes instead of 20 ([`Family`]), and
//! the probes start at the IPv6 minimum MTU (1280).

use std::future::Future;
use std::net::IpAddr;

/// Outer IPv4 header.
pub const OUTER_IP: u16 = 20;
/// UDP header of the tunnel packets.
pub const UDP: u16 = 8;
/// VXLAN header.
pub const VXLAN: u16 = 8;
/// Inner Ethernet header plus one VLAN tag.
pub const ETHERNET_VLAN: u16 = 18;
/// Inner IPv4 and TCP headers.
pub const INNER_IP_TCP: u16 = 40;
/// Additional header size of IPv6 compared to IPv4.
pub const IPV6_EXTRA: u16 = 20;
/// Total overhead between path MTU and MSS (over IPv4).
pub const MSS_OVERHEAD: u16 = OUTER_IP + UDP + VXLAN + ETHERNET_VLAN + INNER_IP_TCP;

/// Smallest probe size (minimum IPv4 MTU).
pub const PROBE_MIN: u16 = 576;
/// Largest probe size worth testing: a full 1500-byte inner packet plus all
/// encapsulation headers. Paths at least this large never fragment (over
/// IPv4; see [`Family::probe_max`]).
pub const PROBE_MAX: u16 = 1500 + ETHERNET_VLAN + VXLAN + UDP + OUTER_IP;
/// Largest MSS that makes sense with the 1500-byte inner MTU.
pub const MSS_LIMIT: u16 = 1500 - INNER_IP_TCP;

/// The family of the outer packets of a tunnel: that of the addresses of
/// its two sites (one family per network). It sets the sizes of the outer
/// headers and of the probes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Family {
    /// IPv4 (every network of older versions).
    #[default]
    V4,
    /// IPv6.
    V6,
}

impl Family {
    /// The family of `address` (an IPv4-mapped IPv6 address is IPv4).
    pub fn of(address: IpAddr) -> Self {
        if address.to_canonical().is_ipv6() {
            Self::V6
        } else {
            Self::V4
        }
    }

    /// True for IPv6.
    pub const fn is_v6(self) -> bool {
        matches!(self, Self::V6)
    }

    /// The outer IP header: 20 or 40 bytes.
    pub const fn outer_ip(self) -> u16 {
        match self {
            Self::V4 => OUTER_IP,
            Self::V6 => OUTER_IP + IPV6_EXTRA,
        }
    }

    /// IP and UDP headers in front of a UDP payload: 28 or 48 bytes.
    pub const fn ip_udp(self) -> u16 {
        self.outer_ip() + UDP
    }

    /// Smallest probe: the minimum MTU of the family (576 or 1280); every
    /// path of the family carries it.
    pub const fn probe_min(self) -> u16 {
        match self {
            Self::V4 => PROBE_MIN,
            Self::V6 => 1280,
        }
    }

    /// Largest probe worth testing: a full 1500-byte inner packet in its
    /// tunnel packet (1554 or 1574). Paths at least this large never
    /// fragment.
    pub const fn probe_max(self) -> u16 {
        1500 + self.encap()
    }

    /// Bytes between the inner IP packet and the tunnel packet on the path:
    /// outer IP, UDP, VXLAN, inner Ethernet with a VLAN tag (54 or 74).
    pub const fn encap(self) -> u16 {
        self.outer_ip() + UDP + VXLAN + ETHERNET_VLAN
    }

    /// Overhead between path MTU and MSS: the encapsulation and the inner
    /// IPv4 and TCP headers (94 or 114).
    pub const fn mss_overhead(self) -> u16 {
        self.encap() + INNER_IP_TCP
    }

    /// IPv4 MSS for a path MTU through a tunnel of this family.
    pub fn mss_for_pmtu(self, pmtu: u16) -> u16 {
        pmtu.saturating_sub(self.mss_overhead()).min(MSS_LIMIT)
    }

    /// The size of the IPv4 packet with the UDP payload of a packet of
    /// `ip_size` bytes of this family: the probes ([`wire`], [`wire2`]) are
    /// encoded by the size of their packet over IPv4.
    pub const fn as_v4_size(self, ip_size: u16) -> u16 {
        ip_size.saturating_sub(self.outer_ip() - OUTER_IP)
    }

    /// `IPv4` or `IPv6`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::V4 => "IPv4",
            Self::V6 => "IPv6",
        }
    }
}

/// IPv4 MSS for a path MTU through a tunnel over IPv4.
pub fn mss_for_pmtu(pmtu: u16) -> u16 {
    Family::V4.mss_for_pmtu(pmtu)
}

/// IPv6 MSS corresponding to an IPv4 MSS.
pub fn mss_ipv6(mss: u16) -> u16 {
    mss.saturating_sub(IPV6_EXTRA)
}

/// Finds the largest size in `lo..=hi` for which `probe` succeeds, assuming
/// that sizes below a working size also work. Returns `None` if even `lo`
/// fails. `hi` is tried first, so an unconstrained path needs one probe.
pub async fn search<F, Fut>(lo: u16, hi: u16, mut probe: F) -> Option<u16>
where
    F: FnMut(u16) -> Fut,
    Fut: Future<Output = bool>,
{
    if lo > hi {
        return None;
    }
    if probe(hi).await {
        return Some(hi);
    }
    if !probe(lo).await {
        return None;
    }
    // Invariant: lo works, hi does not.
    let (mut good, mut bad) = (lo, hi);
    while bad - good > 1 {
        let mid = good + (bad - good) / 2;
        if probe(mid).await {
            good = mid;
        } else {
            bad = mid;
        }
    }
    Some(good)
}

/// Wire format of the control probes (UDP on the site address).
pub mod wire {
    /// Magic bytes at the start of every probe.
    pub const MAGIC: &[u8; 4] = b"WLP1";
    /// Header size of a request (magic, kind, seq, revision, fingerprint).
    pub const REQUEST_HEADER: usize = 4 + 1 + 4 + 8 + 32;
    /// Size of a reply.
    pub const REPLY_LEN: usize = 4 + 1 + 4 + 2 + 8 + 32;
    /// IPv4 + UDP header bytes in front of the probe payload.
    pub const IP_UDP: usize = 28;

    const KIND_REQUEST: u8 = 1;
    const KIND_REPLY: u8 = 2;

    /// Configuration state announced with every probe (used by the sync).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct Announce {
        /// Network revision of the sender.
        pub revision: u64,
        /// SHA-256 fingerprint of the sender's network.
        pub fingerprint: [u8; 32],
    }

    /// A decoded probe.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Probe {
        /// Echo request; `len` is the received payload length.
        Request {
            seq: u32,
            len: usize,
            announce: Announce,
        },
        /// Echo reply; `received` is the payload length the peer received.
        Reply {
            seq: u32,
            received: u16,
            announce: Announce,
        },
    }

    /// Encodes a request whose IP packet is `ip_size` bytes long.
    pub fn request(seq: u32, ip_size: u16, announce: &Announce) -> Vec<u8> {
        let len = usize::from(ip_size)
            .saturating_sub(IP_UDP)
            .max(REQUEST_HEADER);
        let mut buf = Vec::with_capacity(len);
        buf.extend_from_slice(MAGIC);
        buf.push(KIND_REQUEST);
        buf.extend_from_slice(&seq.to_be_bytes());
        buf.extend_from_slice(&announce.revision.to_be_bytes());
        buf.extend_from_slice(&announce.fingerprint);
        buf.resize(len, 0);
        buf
    }

    /// Encodes a reply.
    pub fn reply(seq: u32, received: usize, announce: &Announce) -> Vec<u8> {
        let mut buf = Vec::with_capacity(REPLY_LEN);
        buf.extend_from_slice(MAGIC);
        buf.push(KIND_REPLY);
        buf.extend_from_slice(&seq.to_be_bytes());
        buf.extend_from_slice(&u16::try_from(received).unwrap_or(u16::MAX).to_be_bytes());
        buf.extend_from_slice(&announce.revision.to_be_bytes());
        buf.extend_from_slice(&announce.fingerprint);
        buf
    }

    fn array<const N: usize>(buf: &[u8], at: usize) -> Option<[u8; N]> {
        buf.get(at..at + N)?.try_into().ok()
    }

    /// Decodes a probe; returns `None` for anything malformed.
    pub fn decode(buf: &[u8]) -> Option<Probe> {
        if buf.get(..4)? != MAGIC {
            return None;
        }
        let seq = u32::from_be_bytes(array(buf, 5)?);
        match *buf.get(4)? {
            KIND_REQUEST => Some(Probe::Request {
                seq,
                len: buf.len(),
                announce: Announce {
                    revision: u64::from_be_bytes(array(buf, 9)?),
                    fingerprint: array(buf, 17)?,
                },
            }),
            KIND_REPLY if buf.len() == REPLY_LEN => Some(Probe::Reply {
                seq,
                received: u16::from_be_bytes(array(buf, 9)?),
                announce: Announce {
                    revision: u64::from_be_bytes(array(buf, 11)?),
                    fingerprint: array(buf, 19)?,
                },
            }),
            _ => None,
        }
    }
}

/// Version 2 of the probes, between sites that know each other's identity:
/// every probe carries an HMAC tag with the probe key of the tunnel
/// ([`crate::identity::PairKeys`]). A request carries the sender's identity
/// and a nonce of its run; the tag of the reply covers that nonce and the
/// sequence number, so a valid reply proves that the peer holds its private
/// key now (no replayed answer). The padding of MTU probes is outside the
/// tags, so a large probe costs as much as a small one.
pub mod wire2 {
    use super::wire::{Announce, IP_UDP};
    use crate::identity::{KEY_LEN, PairKeys, SiteId, TAG_LEN};

    /// Magic bytes at the start of every probe of this version.
    pub const MAGIC: &[u8; 4] = b"WLP2";
    /// Bytes of the nonce of a request.
    pub const NONCE_LEN: usize = 16;
    /// The signed part of a request: magic, kind, flags, seq, revision,
    /// fingerprint, sender, nonce.
    const REQUEST_SIGNED: usize = 4 + 1 + 1 + 4 + 8 + 32 + KEY_LEN + NONCE_LEN;
    /// Header size of a request (the signed part and the tag).
    pub const REQUEST_HEADER: usize = REQUEST_SIGNED + TAG_LEN;
    /// The signed part of a reply: magic, kind, flags, seq, received,
    /// revision, fingerprint, responder.
    const REPLY_SIGNED: usize = 4 + 1 + 1 + 4 + 2 + 8 + 32 + KEY_LEN;
    /// Size of a reply.
    pub const REPLY_LEN: usize = REPLY_SIGNED + TAG_LEN;

    const KIND_REQUEST: u8 = 1;
    const KIND_REPLY: u8 = 2;
    const LABEL_REQUEST: &[u8] = b"wlp2 request";
    const LABEL_REPLY: &[u8] = b"wlp2 reply";

    /// Magic bytes of the ports a request may carry behind its tag.
    const PORTS_MAGIC: &[u8; 4] = b"WLPP";
    /// Size of the ports behind the tag of a request: magic, control port,
    /// tunnel port and their own tag (older versions take it for padding).
    pub const PORTS_LEN: usize = 4 + 2 + 2 + TAG_LEN;
    const LABEL_PORTS: &[u8] = b"wlp2 ports";

    /// The nonce of a request.
    pub type Nonce = [u8; NONCE_LEN];

    /// The ports a site uses now, carried by its requests: its peers follow
    /// a change at once, before they have the network with it.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Ports {
        /// The port of its daemon (probes, sync).
        pub control: u16,
        /// The port of its tunnels.
        pub tunnel: u16,
    }

    /// Flag of a reply: the request's tag was wrong for the responder (it
    /// answers anyway, so that the requester learns that another box sits
    /// at the address).
    pub const FLAG_UNVERIFIED: u8 = 1;
    /// Flag of a reply of a server to its client: the server runs their
    /// tunnel direct (see [`crate::nat`]).
    pub const FLAG_DIRECT: u8 = 2;
    /// Flag of a request of a client to its server: send me a test frame
    /// for this request (see [`crate::nat`]).
    pub const FLAG_TEST_ME: u8 = 1;
    /// Flag of a request of a client to its server: your last test frame
    /// reached me.
    pub const FLAG_REACHED: u8 = 2;
    /// Flag of every request of a version that knows sites with IPv6
    /// addresses (an older one could not read a network with one, and
    /// ignores the flag). A daemon takes a change that brings such an
    /// address only once every peer that would see it sent the flag.
    pub const FLAG_KNOWS_IPV6: u8 = 4;
    /// Flag of a request and of a reply: the sender signs its changes of the
    /// network (see [`crate::signed`]). Older versions ignore it.
    pub const FLAG_SIGNED: u8 = 8;

    /// A request, as decoded (its tag not checked yet).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Request {
        /// Sequence number.
        pub seq: u32,
        /// Received payload length.
        pub len: usize,
        /// Flags ([`FLAG_TEST_ME`], [`FLAG_REACHED`], [`FLAG_KNOWS_IPV6`]).
        pub flags: u8,
        /// The sender's configuration state.
        pub announce: Announce,
        /// The sender's identity.
        pub sender: SiteId,
        /// The sender's nonce.
        pub nonce: Nonce,
    }

    /// A reply, as decoded (its tag not checked yet).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Reply {
        /// Sequence number of the request.
        pub seq: u32,
        /// Flags ([`FLAG_UNVERIFIED`], [`FLAG_DIRECT`]).
        pub flags: u8,
        /// Payload length of the request as received.
        pub received: u16,
        /// The responder's configuration state.
        pub announce: Announce,
        /// The responder's identity.
        pub responder: SiteId,
    }

    /// A decoded probe of this version.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Probe {
        /// An echo request.
        Request(Request),
        /// An echo reply.
        Reply(Reply),
    }

    /// Encodes a request whose IP packet is `ip_size` bytes long (larger if
    /// the ports do not fit otherwise).
    #[allow(clippy::too_many_arguments)]
    pub fn request(
        seq: u32,
        ip_size: u16,
        flags: u8,
        announce: &Announce,
        sender: &SiteId,
        nonce: &Nonce,
        keys: &PairKeys,
        ports: Option<Ports>,
    ) -> Vec<u8> {
        let header = REQUEST_HEADER + if ports.is_some() { PORTS_LEN } else { 0 };
        let len = usize::from(ip_size).saturating_sub(IP_UDP).max(header);
        let mut buf = Vec::with_capacity(len);
        buf.extend_from_slice(MAGIC);
        buf.push(KIND_REQUEST);
        buf.push(flags);
        buf.extend_from_slice(&seq.to_be_bytes());
        buf.extend_from_slice(&announce.revision.to_be_bytes());
        buf.extend_from_slice(&announce.fingerprint);
        buf.extend_from_slice(sender.as_bytes());
        buf.extend_from_slice(nonce);
        let tag = keys.probe_tag(&[LABEL_REQUEST, &buf]);
        buf.extend_from_slice(&tag);
        if let Some(ports) = ports {
            let mut ext = Vec::with_capacity(PORTS_LEN);
            ext.extend_from_slice(PORTS_MAGIC);
            ext.extend_from_slice(&ports.control.to_be_bytes());
            ext.extend_from_slice(&ports.tunnel.to_be_bytes());
            let tag = keys.probe_tag(&[LABEL_PORTS, &buf, &ext]);
            buf.extend_from_slice(&ext);
            buf.extend_from_slice(&tag);
        }
        buf.resize(len, 0);
        buf
    }

    /// The ports the request in `buf` carries, if their tag is valid for
    /// `keys` (the request's own tag is checked with [`verify_request`]).
    pub fn ports(buf: &[u8], keys: &PairKeys) -> Option<Ports> {
        let signed = buf.get(..REQUEST_HEADER)?;
        let ext = buf.get(REQUEST_HEADER..REQUEST_HEADER + 8)?;
        let tag = buf.get(REQUEST_HEADER + 8..REQUEST_HEADER + PORTS_LEN)?;
        if ext.get(..4)? != PORTS_MAGIC || !keys.probe_verify(&[LABEL_PORTS, signed, ext], tag) {
            return None;
        }
        Some(Ports {
            control: u16::from_be_bytes(array(ext, 4)?),
            tunnel: u16::from_be_bytes(array(ext, 6)?),
        })
    }

    /// Encodes the reply to `request`.
    pub fn reply(
        request: &Request,
        flags: u8,
        announce: &Announce,
        responder: &SiteId,
        keys: &PairKeys,
    ) -> Vec<u8> {
        let mut buf = Vec::with_capacity(REPLY_LEN);
        buf.extend_from_slice(MAGIC);
        buf.push(KIND_REPLY);
        buf.push(flags);
        buf.extend_from_slice(&request.seq.to_be_bytes());
        buf.extend_from_slice(&u16::try_from(request.len).unwrap_or(u16::MAX).to_be_bytes());
        buf.extend_from_slice(&announce.revision.to_be_bytes());
        buf.extend_from_slice(&announce.fingerprint);
        buf.extend_from_slice(responder.as_bytes());
        let tag = keys.probe_tag(&[LABEL_REPLY, &request.nonce, &buf]);
        buf.extend_from_slice(&tag);
        buf
    }

    fn array<const N: usize>(buf: &[u8], at: usize) -> Option<[u8; N]> {
        buf.get(at..at + N)?.try_into().ok()
    }

    fn announce(buf: &[u8], at: usize) -> Option<Announce> {
        Some(Announce {
            revision: u64::from_be_bytes(array(buf, at)?),
            fingerprint: array(buf, at + 8)?,
        })
    }

    /// Decodes a probe of this version; `None` for anything malformed. The
    /// tag is checked with [`verify_request`] or [`verify_reply`].
    pub fn decode(buf: &[u8]) -> Option<Probe> {
        if buf.get(..4)? != MAGIC {
            return None;
        }
        let flags = *buf.get(5)?;
        let seq = u32::from_be_bytes(array(buf, 6)?);
        match *buf.get(4)? {
            KIND_REQUEST if buf.len() >= REQUEST_HEADER => Some(Probe::Request(Request {
                seq,
                len: buf.len(),
                flags,
                announce: announce(buf, 10)?,
                sender: SiteId::from_bytes(array(buf, 50)?),
                nonce: array(buf, 50 + KEY_LEN)?,
            })),
            KIND_REPLY if buf.len() == REPLY_LEN => Some(Probe::Reply(Reply {
                seq,
                flags,
                received: u16::from_be_bytes(array(buf, 10)?),
                announce: announce(buf, 12)?,
                responder: SiteId::from_bytes(array(buf, 52)?),
            })),
            _ => None,
        }
    }

    /// True if the request in `buf` carries a valid tag of `keys`.
    pub fn verify_request(buf: &[u8], keys: &PairKeys) -> bool {
        match (
            buf.get(..REQUEST_SIGNED),
            buf.get(REQUEST_SIGNED..REQUEST_HEADER),
        ) {
            (Some(signed), Some(tag)) => keys.probe_verify(&[LABEL_REQUEST, signed], tag),
            _ => false,
        }
    }

    /// True if the reply in `buf` answers the request with `nonce` and
    /// carries a valid tag of `keys`.
    pub fn verify_reply(buf: &[u8], nonce: &Nonce, keys: &PairKeys) -> bool {
        match (buf.get(..REPLY_SIGNED), buf.get(REPLY_SIGNED..REPLY_LEN)) {
            (Some(signed), Some(tag)) => keys.probe_verify(&[LABEL_REPLY, nonce, signed], tag),
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::wire::{Announce, Probe};
    use super::*;

    #[test]
    fn sizes_per_family() {
        use std::net::{Ipv4Addr, Ipv6Addr};
        let (v4, v6) = (Family::V4, Family::V6);
        assert_eq!((v4.outer_ip(), v6.outer_ip()), (20, 40));
        assert_eq!((v4.ip_udp(), v6.ip_udp()), (28, 48));
        assert_eq!((v4.probe_min(), v6.probe_min()), (576, 1280));
        assert_eq!((v4.probe_max(), v6.probe_max()), (1554, 1574));
        assert_eq!((v4.encap(), v6.encap()), (54, 74));
        assert_eq!((v4.mss_overhead(), v6.mss_overhead()), (94, 114));
        assert_eq!(v4.probe_max(), PROBE_MAX);
        assert_eq!(v4.mss_overhead(), MSS_OVERHEAD);
        assert_eq!(v6.mss_for_pmtu(1500), 1386);
        assert_eq!(v6.mss_for_pmtu(v6.probe_max()), MSS_LIMIT);
        assert_eq!(v6.as_v4_size(1500), 1480);
        assert_eq!(v4.as_v4_size(1500), 1500);
        assert_eq!(Family::of(Ipv4Addr::new(10, 0, 0, 1).into()), v4);
        assert_eq!(Family::of(Ipv6Addr::LOCALHOST.into()), v6);
        let mapped = Ipv4Addr::new(10, 0, 0, 1).to_ipv6_mapped();
        assert_eq!(Family::of(mapped.into()), v4);
    }

    #[test]
    fn mss_formula() {
        assert_eq!(MSS_OVERHEAD, 94);
        assert_eq!(mss_for_pmtu(1500), 1406);
        assert_eq!(mss_for_pmtu(1400), 1306);
        assert_eq!(mss_ipv6(1306), 1286);
        assert_eq!(PROBE_MAX, 1554);
        // Full-size inner frames fit through a path this large.
        assert_eq!(mss_for_pmtu(PROBE_MAX), MSS_LIMIT);
        assert_eq!(mss_for_pmtu(9000), MSS_LIMIT);
    }

    #[test]
    fn wire2_roundtrip_and_tags() {
        use crate::identity::Identity;
        let a = Identity::from_secret([1; 32]);
        let b = Identity::from_secret([2; 32]);
        let ab = a.pair(&b.id()).unwrap();
        let ba = b.pair(&a.id()).unwrap();
        let announce = Announce {
            revision: 7,
            fingerprint: [9; 32],
        };
        let nonce = [5u8; wire2::NONCE_LEN];
        let req = wire2::request(
            42,
            1400,
            wire2::FLAG_TEST_ME,
            &announce,
            &a.id(),
            &nonce,
            &ab,
            None,
        );
        assert_eq!(req.len(), 1400 - 28);
        let wire2::Probe::Request(decoded) = wire2::decode(&req).unwrap() else {
            panic!("a request");
        };
        assert_eq!(decoded.seq, 42);
        assert_eq!(decoded.flags, wire2::FLAG_TEST_ME);
        assert_eq!(decoded.len, 1372);
        assert_eq!(decoded.sender, a.id());
        assert_eq!(decoded.nonce, nonce);
        assert_eq!(decoded.announce, announce);
        assert!(wire2::verify_request(&req, &ba));
        // The padding is not signed; everything else is.
        let mut padded = req.clone();
        padded[1000] = 0xff;
        assert!(wire2::verify_request(&padded, &ba));
        let mut forged = req.clone();
        forged[12] ^= 1;
        assert!(!wire2::verify_request(&forged, &ba));
        // The flags are signed too.
        let mut flagged = req.clone();
        flagged[5] |= wire2::FLAG_REACHED;
        assert!(!wire2::verify_request(&flagged, &ba));
        let small = wire2::request(1, 10, 0, &announce, &a.id(), &nonce, &ab, None);
        assert_eq!(small.len(), wire2::REQUEST_HEADER);
        assert_eq!(wire2::REQUEST_HEADER, 114);

        let rep = wire2::reply(&decoded, 0, &announce, &b.id(), &ba);
        assert_eq!(rep.len(), wire2::REPLY_LEN);
        assert_eq!(wire2::REPLY_LEN, 100);
        let wire2::Probe::Reply(r) = wire2::decode(&rep).unwrap() else {
            panic!("a reply");
        };
        assert_eq!((r.seq, r.received, r.responder), (42, 1372, b.id()));
        assert!(wire2::verify_reply(&rep, &nonce, &ab));
        // An answer to another request (a replay) does not count.
        assert!(!wire2::verify_reply(&rep, &[6; wire2::NONCE_LEN], &ab));
        // A box with another key cannot answer.
        let c = Identity::from_secret([3; 32]);
        let ca = c.pair(&a.id()).unwrap();
        let fake = wire2::reply(&decoded, 0, &announce, &b.id(), &ca);
        assert!(!wire2::verify_reply(&fake, &nonce, &ab));
        // Without ports there are none; with them they need their tag.
        assert_eq!(wire2::ports(&req, &ba), None);
        let ports = wire2::Ports {
            control: 52821,
            tunnel: 52833,
        };
        let small = wire2::request(1, 160, 0, &announce, &a.id(), &nonce, &ab, Some(ports));
        assert_eq!(small.len(), wire2::REQUEST_HEADER + wire2::PORTS_LEN);
        assert!(wire2::verify_request(&small, &ba));
        assert_eq!(wire2::ports(&small, &ba), Some(ports));
        let mut moved = small.clone();
        moved[wire2::REQUEST_HEADER + 5] ^= 1;
        assert_eq!(wire2::ports(&moved, &ba), None);
        assert_eq!(wire2::ports(&small, &ca), None);
        let large = wire2::request(1, 1400, 0, &announce, &a.id(), &nonce, &ab, Some(ports));
        assert_eq!(
            (large.len(), wire2::ports(&large, &ba)),
            (1372, Some(ports))
        );
        // Version 1 does not read version 2 and the other way round.
        assert_eq!(wire::decode(&req), None);
        assert_eq!(wire2::decode(&wire::reply(1, 2, &announce)), None);
        assert_eq!(wire2::decode(&rep[..50]), None);
    }

    fn block_on<F: Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(f)
    }

    #[test]
    fn search_finds_the_limit() {
        for limit in [576, 577, 1000, 1400, 1499, 1541, 1542] {
            let calls = Cell::new(0);
            let found = block_on(search(PROBE_MIN, PROBE_MAX, |size| {
                calls.set(calls.get() + 1);
                async move { size <= limit }
            }));
            assert_eq!(found, Some(limit));
            assert!(calls.get() <= 12, "{} probes for {limit}", calls.get());
        }
        assert_eq!(block_on(search(576, 1542, |_| async { false })), None);
        assert_eq!(block_on(search(1542, 1542, |_| async { true })), Some(1542));
    }

    #[test]
    fn wire_roundtrip() {
        let announce = Announce {
            revision: 7,
            fingerprint: [9; 32],
        };
        let req = wire::request(42, 1400, &announce);
        assert_eq!(req.len(), 1400 - 28);
        assert_eq!(
            wire::decode(&req),
            Some(Probe::Request {
                seq: 42,
                len: 1372,
                announce
            })
        );
        let small = wire::request(1, 10, &announce);
        assert_eq!(small.len(), wire::REQUEST_HEADER);
        let rep = wire::reply(42, 1372, &announce);
        assert_eq!(
            wire::decode(&rep),
            Some(Probe::Reply {
                seq: 42,
                received: 1372,
                announce
            })
        );
        assert_eq!(wire::decode(b"WLP1"), None);
        assert_eq!(wire::decode(b"XXXX\x01\0\0\0\0"), None);
        assert_eq!(wire::decode(&rep[..20]), None);
    }
}
