//! The breakout check: the firewall of the server site decides about the
//! connections of a local breakout too.
//!
//! A local breakout sends what devices of a VLAN send to the internet out
//! through the client's own uplink, past the gateway of the VLAN at the
//! server site and its firewall. With `check` on (see
//! [`crate::config::BreakoutCheck`]), every new connection of the breakout
//! still passes at once, and the client tests in the same moment whether
//! that firewall would let it out:
//!
//! 1. the table `inet wanderlan-fwcheck` ([`nft_script`]) reports the first
//!    packet of each new connection that leaves through a router of a VLAN
//!    with the check (`iifname @checked`, only connections the breakout
//!    sends out; nothing of the tunnels, of other sites, of the box itself)
//!    to the daemon (NFLOG group [`NFLOG_GROUP`]), unless a verdict for the
//!    same device, protocol, destination and port holds;
//! 2. the daemon builds a test packet ([`probe_frame`]): the same device
//!    (its MAC and address) to the same destination, to the MAC of its
//!    gateway (which the BPF program of the trunk port learned where it
//!    sent the device's frames to the router, [`GW_MAP`]), tagged with the
//!    VLAN, with the TTL of the mode ([`crate::config::CheckMode::ttl`]),
//!    without payload, and sends it into the tunnel to the server (marked
//!    [`PROBE_MARK`]: the lane relay leaves it alone). At the server site it
//!    is a frame of that device like any other: the bridge takes it to the
//!    gateway, whose firewall decides. Nothing new at the server;
//! 3. the answer (time exceeded, a TCP reset, ICMP unreachable, SYN-ACK,
//!    echo reply) comes back through the tunnel; the BPF program of the
//!    trunk port catches it before the device sees it ([`PROBE_MAP`]) and
//!    leaves what came in the map for the daemon;
//! 4. the verdict ([`verdict`]) goes into the sets of the table: a passed
//!    connection's destination into `allow` (no test for new ones for
//!    `check_remember`), a refused one's into `block` and its connection
//!    tracking entry goes (also out of the flow table of the fast path):
//!    its next packet gets a TCP reset or ICMP admin-prohibited, and so does
//!    every new one to the same destination while the verdict holds (each
//!    packet renews it).
//!
//! One test per connection (connection tracking entry), never per packet:
//! a TCP connection, a UDP stream (as long as packets keep coming within
//! connection tracking's timeout), an ICMP echo ID.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The mark of the test packets (`SO_MARK` of the socket that sends them):
/// the divert of the lane relay on the tunnel (block B1, see
/// [`crate::sys::relay_hook`]) leaves frames with it alone, so a test SYN
/// is never split.
pub const PROBE_MARK: u32 = 0x5748_0001;

/// The NFLOG group the table reports new connections to.
pub const NFLOG_GROUP: u16 = 0x5748;

/// How many bytes of a reported packet NFLOG copies: the IPv4 or IPv6
/// header with the transport header behind it.
pub const NFLOG_SNAPLEN: u32 = 128;

/// The nftables table of the check (family `inet`): its own, so the
/// elements the daemon puts into its sets stay when the table of the
/// breakouts is written anew.
pub const TABLE: &str = "wanderlan-fwcheck";

/// Name of the map of the gateways of the devices of the breakouts with the
/// check (LRU hash, owned by the daemon, not pinned). The ingress program
/// of a trunk port writes it where it sends a frame of such a VLAN to its
/// router (`divert`): the destination MAC the frame had (the gateway of the
/// device), under the number of the VLAN, the family and the source MAC,
/// where it is not there or another one. Key [`GwKey`] (12 bytes), value
/// [`GwValue`] (8 bytes).
pub const GW_MAP: &str = "wl_bo_gw";
/// Entries of the map.
pub const GW_MAP_SIZE: u32 = 4096;
/// The size of a key of [`GW_MAP`].
pub const GW_KEY_SIZE: u32 = 12;
/// The size of a value of [`GW_MAP`].
pub const GW_VALUE_SIZE: u32 = 8;

/// Name of the map of the tests waiting for an answer (hash, owned by the
/// daemon, not pinned). The daemon puts a test in (value all zero) before
/// it sends it and takes it out when its verdict is made; the egress
/// program of a trunk port looks up every IPv4 and IPv6 frame the bridge
/// forwards there while [`PENDING_MAP`] counts any: an answer to a test
/// (its key, [`ProbeKey::of_answer`]) is dropped, and the first one is
/// written into the value ([`ProbeAnswer`]). Key 40 bytes, value 32.
pub const PROBE_MAP: &str = "wl_fwprobe";
/// Entries of the map (the most tests waiting at once on the box).
pub const PROBE_MAP_SIZE: u32 = 4096;
/// The size of a key of [`PROBE_MAP`].
pub const PROBE_KEY_SIZE: u32 = 40;
/// The size of a value of [`PROBE_MAP`].
pub const PROBE_VALUE_SIZE: u32 = 32;

/// Name of the map that says whether tests wait (array, one entry, u32 in
/// the byte order of the host, owned by the daemon, not pinned): 0, the
/// egress programs skip the lookup in [`PROBE_MAP`] (a frame costs one
/// lookup in this map then).
pub const PENDING_MAP: &str = "wl_fwpend";

/// The family in a key: IPv4.
pub const FAMILY_V4: u8 = 4;
/// The family in a key: IPv6.
pub const FAMILY_V6: u8 = 6;

/// IP protocol numbers.
pub const PROTO_ICMP: u8 = 1;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;
pub const PROTO_ICMPV6: u8 = 58;

/// A key of [`GW_MAP`]: the number of the VLAN
/// ([`crate::breakout::id`], u16 in the byte order of the host) at byte 0,
/// the family ([`FAMILY_V4`], [`FAMILY_V6`]) at byte 2, a zero, the source
/// MAC of the frame (as on the wire) at byte 4, two zeros.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GwKey {
    /// The number of the VLAN.
    pub id: u16,
    /// [`FAMILY_V4`] or [`FAMILY_V6`].
    pub family: u8,
    /// The device.
    pub device: [u8; 6],
}

impl GwKey {
    /// As the map holds it.
    pub fn to_bytes(&self) -> [u8; GW_KEY_SIZE as usize] {
        let mut b = [0u8; GW_KEY_SIZE as usize];
        b[0..2].copy_from_slice(&self.id.to_ne_bytes());
        b[2] = self.family;
        b[4..10].copy_from_slice(&self.device);
        b
    }
}

/// A value of [`GW_MAP`]: the destination MAC of the frame (the gateway of
/// the device) at byte 0, two zeros.
pub fn gw_value(mac: [u8; 6]) -> [u8; GW_VALUE_SIZE as usize] {
    let mut b = [0u8; GW_VALUE_SIZE as usize];
    b[0..6].copy_from_slice(&mac);
    b
}

/// The gateway MAC in a value of [`GW_MAP`].
pub fn gw_of(value: &[u8]) -> Option<[u8; 6]> {
    let mac: [u8; 6] = value.get(0..6)?.try_into().ok()?;
    (mac != [0; 6]).then_some(mac)
}

/// A key of [`PROBE_MAP`], the test as it left: the family at byte 0, the
/// IP protocol at byte 1, the device's port (TCP, UDP; for an ICMP echo its
/// identifier) at byte 2 and the destination's port (TCP, UDP; 0 for ICMP)
/// at byte 4, both in network byte order, two zeros, the device's address
/// at byte 8 and the destination's at byte 24 (16 bytes each, IPv4 as
/// `::ffff:a.b.c.d`).
///
/// The BPF program builds the same key from an answer:
/// * TCP and UDP: the source of the answer is the destination, its
///   destination the device (`dport` → byte 2, `sport` → byte 4);
/// * ICMP echo reply (type 0; ICMPv6 129): the source is the destination,
///   the identifier at byte 2, 0 at byte 4;
/// * ICMP errors (IPv4 type 3 unreachable, 11 time exceeded, 12 parameter
///   problem; ICMPv6 1, 2 packet too big, 3, 4): from the packet they
///   quote, which is the test itself: its source is the device, its
///   destination the destination, its protocol and ports (an ICMP echo
///   request quoted: its identifier, 0). IPv4 quoted with its header length
///   (IHL); IPv6 quoted without extension headers (the test has none).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ProbeKey {
    /// [`FAMILY_V4`] or [`FAMILY_V6`].
    pub family: u8,
    /// The IP protocol of the test.
    pub proto: u8,
    /// The device's port, or the echo identifier.
    pub device_port: u16,
    /// The destination's port; 0 for ICMP.
    pub remote_port: u16,
    /// The device.
    pub device: IpAddr,
    /// The destination.
    pub remote: IpAddr,
}

impl ProbeKey {
    /// As the map holds it.
    pub fn to_bytes(&self) -> [u8; PROBE_KEY_SIZE as usize] {
        let mut b = [0u8; PROBE_KEY_SIZE as usize];
        b[0] = self.family;
        b[1] = self.proto;
        b[2..4].copy_from_slice(&self.device_port.to_be_bytes());
        b[4..6].copy_from_slice(&self.remote_port.to_be_bytes());
        b[8..24].copy_from_slice(&mapped(self.device).octets());
        b[24..40].copy_from_slice(&mapped(self.remote).octets());
        b
    }

    /// From the bytes of the map.
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < PROBE_KEY_SIZE as usize {
            return None;
        }
        let addr = |s: &[u8]| -> Option<IpAddr> {
            let v6 = Ipv6Addr::from(<[u8; 16]>::try_from(s).ok()?);
            Some(v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4))
        };
        Some(Self {
            family: b[0],
            proto: b[1],
            device_port: u16::from_be_bytes([b[2], b[3]]),
            remote_port: u16::from_be_bytes([b[4], b[5]]),
            device: addr(&b[8..24])?,
            remote: addr(&b[24..40])?,
        })
    }
}

/// An address as 16 bytes: IPv4 as `::ffff:a.b.c.d`.
fn mapped(ip: IpAddr) -> Ipv6Addr {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        IpAddr::V6(v6) => v6,
    }
}

/// What kind of answer the BPF program caught (byte 8 of a value of
/// [`PROBE_MAP`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum AnswerKind {
    /// ICMP time exceeded (IPv4 type 11, ICMPv6 3).
    TimeExceeded = 1,
    /// ICMP destination unreachable (IPv4 type 3, ICMPv6 1).
    Unreachable = 2,
    /// A TCP segment with RST.
    TcpReset = 3,
    /// A TCP segment with SYN and ACK.
    SynAck = 4,
    /// An ICMP echo reply (IPv4 type 0, ICMPv6 129).
    EchoReply = 5,
    /// A UDP datagram.
    Udp = 6,
    /// Another ICMP error that quotes the test (parameter problem, packet
    /// too big), or a TCP segment with neither RST nor SYN-ACK.
    Other = 7,
}

impl AnswerKind {
    /// From byte 8 of a value.
    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            1 => Self::TimeExceeded,
            2 => Self::Unreachable,
            3 => Self::TcpReset,
            4 => Self::SynAck,
            5 => Self::EchoReply,
            6 => Self::Udp,
            7 => Self::Other,
            _ => return None,
        })
    }
}

/// A value of [`PROBE_MAP`]: what the first answer to a test was. The BPF
/// program writes it into the value the daemon put there (all zero) where
/// `at` is still 0: `at` (u64, nanoseconds of `CLOCK_MONOTONIC`, host
/// order) at byte 0, the kind ([`AnswerKind`]) at byte 8, the ICMP type at
/// 9 and code at 10 (0 for TCP and UDP), the TTL or hop limit of the answer
/// (its outer header) at 11, its source address at 12 (16 bytes, IPv4 as
/// `::ffff:a.b.c.d`), four zeros.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProbeAnswer {
    /// When it came (`CLOCK_MONOTONIC`, nanoseconds); 0: none yet.
    pub at: u64,
    /// What it was.
    pub kind: AnswerKind,
    /// ICMP type (0 for TCP and UDP).
    pub icmp_type: u8,
    /// ICMP code.
    pub icmp_code: u8,
    /// Its TTL or hop limit.
    pub ttl: u8,
    /// Who sent it.
    pub from: IpAddr,
}

impl ProbeAnswer {
    /// From a value of the map; `None`: no answer yet (or none the daemon
    /// understands).
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < PROBE_VALUE_SIZE as usize {
            return None;
        }
        let at = u64::from_ne_bytes(b[0..8].try_into().ok()?);
        if at == 0 {
            return None;
        }
        let v6 = Ipv6Addr::from(<[u8; 16]>::try_from(&b[12..28]).ok()?);
        Some(Self {
            at,
            kind: AnswerKind::from_u8(b[8])?,
            icmp_type: b[9],
            icmp_code: b[10],
            ttl: b[11],
            from: v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        })
    }

    /// As the BPF program writes it (for tests).
    pub fn to_bytes(&self) -> [u8; PROBE_VALUE_SIZE as usize] {
        let mut b = [0u8; PROBE_VALUE_SIZE as usize];
        b[0..8].copy_from_slice(&self.at.to_ne_bytes());
        b[8] = self.kind as u8;
        b[9] = self.icmp_type;
        b[10] = self.icmp_code;
        b[11] = self.ttl;
        b[12..28].copy_from_slice(&mapped(self.from).octets());
        b
    }
}

/// The address of an IPv4 or IPv6 packet, for keys.
pub fn family_of(ip: IpAddr) -> u8 {
    match ip {
        IpAddr::V4(_) => FAMILY_V4,
        IpAddr::V6(_) => FAMILY_V6,
    }
}

/// `0.0.0.0` / `::`, for addresses not known.
pub const fn unspecified(family: u8) -> IpAddr {
    if family == FAMILY_V6 {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    } else {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_keep_their_layout() {
        let key = ProbeKey {
            family: FAMILY_V4,
            proto: PROTO_TCP,
            device_port: 40000,
            remote_port: 25,
            device: "10.44.0.3".parse().unwrap(),
            remote: "203.0.113.1".parse().unwrap(),
        };
        let b = key.to_bytes();
        assert_eq!(&b[0..8], &[4, 6, 0x9c, 0x40, 0, 25, 0, 0]);
        assert_eq!(
            &b[8..24],
            &"::ffff:10.44.0.3".parse::<Ipv6Addr>().unwrap().octets()
        );
        assert_eq!(ProbeKey::from_bytes(&b), Some(key));
        let gw = GwKey {
            id: 44,
            family: FAMILY_V6,
            device: [2, 0, 0, 0, 0, 3],
        };
        let b = gw.to_bytes();
        assert_eq!(b.len(), 12);
        assert_eq!(&b[2..10], &[6, 0, 2, 0, 0, 0, 0, 3]);
        assert_eq!(
            gw_of(&gw_value([0, 1, 2, 3, 4, 5])),
            Some([0, 1, 2, 3, 4, 5])
        );
        assert_eq!(gw_of(&[0; 8]), None);
        let answer = ProbeAnswer {
            at: 7,
            kind: AnswerKind::TimeExceeded,
            icmp_type: 11,
            icmp_code: 0,
            ttl: 64,
            from: "10.44.0.1".parse().unwrap(),
        };
        assert_eq!(ProbeAnswer::from_bytes(&answer.to_bytes()), Some(answer));
        assert_eq!(ProbeAnswer::from_bytes(&[0; 32]), None);
    }
}
