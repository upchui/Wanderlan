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
//!    packet renews it);
//! 5. what keeps sending to a blocked destination stays blocked that way,
//!    so once in each `check_remember` one of its packets is reported too
//!    ([`AGAIN`]) and tested again: the block goes where the firewall lets
//!    it out now.
//!
//! 6. a TCP connection that ran already when it came to the breakout (it
//!    began in the tunnel, while the breakout was not in place) is tested
//!    like a new one, with a SYN. The firewall may know it, and drops a SYN
//!    in the middle of a connection without a word: no answer says nothing
//!    about the destination then. Only this connection is reset
//!    ([`reset_script`]), and what the device opens instead gets a test of
//!    its own.
//!
//! One test per connection (connection tracking entry), never per packet:
//! a TCP connection, a UDP stream (as long as packets keep coming within
//! connection tracking's timeout), an ICMP echo ID.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub mod ask;
pub mod strict;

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

/// The prefix of a report of a packet to a blocked destination (the sets
/// `asked…` of the table: one per destination in each `check_remember`).
pub const AGAIN: &str = "again";

/// The nftables table of the check (family `inet`): its own, so the
/// elements the daemon puts into its sets stay when the table of the
/// breakouts is written anew.
pub const TABLE: &str = "wanderlan-fwcheck";

/// The most verdicts of each kind and family the table holds at once, and
/// the most the daemon remembers: a device that goes through ports and
/// addresses makes a verdict per destination. Where a set is full, a verdict
/// is not remembered: the next connection there is tested again.
pub const VERDICTS_MAX: u32 = 65_536;

/// Name of the map of the gateways of the devices of the breakouts with the
/// check (LRU hash, owned by the daemon, not pinned). The ingress program
/// of a trunk port writes it where it sends a frame of such a VLAN to its
/// router (`divert`): the destination MAC the frame had (the gateway of the
/// device), under the number of the VLAN, the family and the source MAC.
/// A device has two places there, and a gateway takes the place of another
/// only once the device did not send through that one for
/// [`GW_HOLD_SECS`]: a frame of another device with its MAC does not turn
/// its tests elsewhere while it uses its gateway. Key [`GwKey`] (12 bytes),
/// value [`gw_value`] (32 bytes).
pub const GW_MAP: &str = "wl_bo_gw";
/// Entries of the map.
pub const GW_MAP_SIZE: u32 = 4096;
/// The size of a key of [`GW_MAP`].
pub const GW_KEY_SIZE: u32 = 12;
/// The size of a value of [`GW_MAP`].
pub const GW_VALUE_SIZE: u32 = 32;
/// How long a gateway of a device is held in [`GW_MAP`]: another one takes
/// its place only once the device sent no frame through it for this long.
pub const GW_HOLD_SECS: u64 = 30;

/// Name of the map of the tests waiting for an answer (hash, owned by the
/// daemon, not pinned). The daemon puts a test in (value all zero) before
/// it sends it and takes it out when its verdict is made; the egress
/// program of a trunk port looks up every IPv4 and IPv6 frame the bridge
/// forwards there while [`PENDING_MAP`] counts any: an answer to a test
/// (its key, [`ProbeKey::of_answer`]) is dropped, and the first one is
/// written into the value ([`ProbeAnswer`]). Key 40 bytes, value 48.
pub const PROBE_MAP: &str = "wl_fwprobe";
/// Entries of the map (the most tests waiting at once on the box).
pub const PROBE_MAP_SIZE: u32 = 4096;
/// The size of a key of [`PROBE_MAP`].
pub const PROBE_KEY_SIZE: u32 = 40;
/// The size of a value of [`PROBE_MAP`].
pub const PROBE_VALUE_SIZE: u32 = 48;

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

/// A value of [`GW_MAP`]: two places of 16 bytes, each a gateway of the
/// device (the destination MAC of its frames, two zeros) and when a frame
/// went through it last (`CLOCK_MONOTONIC` in nanoseconds, u64 in the byte
/// order of the host); the first the one learned first, the second all zero
/// where there is none.
pub fn gw_value(gateways: &[([u8; 6], u64)]) -> [u8; GW_VALUE_SIZE as usize] {
    let mut b = [0u8; GW_VALUE_SIZE as usize];
    for (place, (mac, seen)) in b.as_chunks_mut::<16>().0.iter_mut().zip(gateways) {
        place[0..6].copy_from_slice(mac);
        place[8..16].copy_from_slice(&seen.to_ne_bytes());
    }
    b
}

/// The gateway of a device in a value of [`GW_MAP`] at `now` (nanoseconds
/// of `CLOCK_MONOTONIC`): the first while the device uses it (it sent
/// through it within [`GW_HOLD_SECS`]), else the second while it uses that
/// one, else the one it used last.
pub fn gw_of(value: &[u8], now: u64) -> Option<[u8; 6]> {
    let hold = GW_HOLD_SECS.saturating_mul(1_000_000_000);
    let places: Vec<([u8; 6], u64)> = value
        .as_chunks::<16>()
        .0
        .iter()
        .filter_map(|place| {
            let mac: [u8; 6] = place.get(0..6)?.try_into().ok()?;
            let seen = u64::from_ne_bytes(place.get(8..16)?.try_into().ok()?);
            (mac != [0; 6]).then_some((mac, seen))
        })
        .collect();
    places
        .iter()
        .find(|(_, seen)| now.saturating_sub(*seen) < hold)
        .or_else(|| places.iter().max_by_key(|(_, seen)| *seen))
        .map(|(mac, _)| *mac)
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
/// `::ffff:a.b.c.d`), the index of the tunnel it came in on at 28 (u32, host
/// order), the source MAC of its frame at 32 and two zeros, its number at 40
/// ([`Self::number`], network byte order), four zeros.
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
    /// The index of the tunnel it came in on.
    pub tunnel: u32,
    /// The source MAC of its frame: who sent it into the VLAN.
    pub mac: [u8; 6],
    /// TCP: the number it acknowledges. An ICMP error: the second word of
    /// the transport header it quotes (TCP: the sequence number). Else 0.
    pub number: u32,
}

impl ProbeAnswer {
    /// Whether it answers the test of `key` that left with the sequence
    /// number `isn`: a TCP segment acknowledges it, an ICMP error about a
    /// TCP test quotes it. (UDP and an echo have none.)
    pub fn is_about(&self, key: &ProbeKey, isn: u32) -> bool {
        if key.proto != PROTO_TCP {
            return true;
        }
        // (No ICMP error has the type 0.)
        let segment = self.icmp_type == 0;
        self.number == if segment { isn.wrapping_add(1) } else { isn }
    }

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
            tunnel: u32::from_ne_bytes(b[28..32].try_into().ok()?),
            mac: b[32..38].try_into().ok()?,
            number: u32::from_be_bytes(b[40..44].try_into().ok()?),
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
        b[28..32].copy_from_slice(&self.tunnel.to_ne_bytes());
        b[32..38].copy_from_slice(&self.mac);
        b[40..44].copy_from_slice(&self.number.to_be_bytes());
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

/// A new connection of a breakout as its first packet shows it (what NFLOG
/// reported): the test copies it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Flow {
    /// The test as it leaves, and the key of its answer.
    pub key: ProbeKey,
    /// The sequence number of an ICMP echo request (0 for TCP and UDP).
    pub seq: u16,
    /// TCP: it ran already, its first packet here is not its SYN.
    pub running: bool,
}

impl Flow {
    /// What a verdict holds for: the device, the protocol, the destination
    /// and its port (ICMP: the device and the destination).
    pub fn verdict_key(&self) -> VerdictKey {
        let k = &self.key;
        VerdictKey {
            device: k.device,
            proto: k.proto,
            remote: k.remote,
            port: if is_icmp(k.proto) { 0 } else { k.remote_port },
        }
    }
}

/// What a verdict holds for: new connections of `device` with `proto` to
/// `remote` and `port` (0 for ICMP) get it without a test while it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct VerdictKey {
    pub device: IpAddr,
    pub proto: u8,
    pub remote: IpAddr,
    pub port: u16,
}

impl VerdictKey {
    /// The element of the sets of the table: `<device> . <proto> . <remote>
    /// . <port>` (TCP, UDP), `<device> . <remote>` (ICMP).
    pub fn element(&self) -> String {
        if is_icmp(self.proto) {
            format!("{} . {}", self.device, self.remote)
        } else {
            format!(
                "{} . {} . {} . {}",
                self.device,
                proto_name(self.proto),
                self.remote,
                self.port
            )
        }
    }

    /// The set `kind` ("allow", "block", "asked") of the table for this
    /// key: `allow4`, `block6i`, ...
    pub fn set(&self, kind: &str) -> String {
        format!(
            "{kind}{}{}",
            if self.device.is_ipv4() { 4 } else { 6 },
            if is_icmp(self.proto) { "i" } else { "" }
        )
    }

    /// As a status shows it: `203.0.113.5:25`, `[2001:db8::5]:25`, an
    /// address alone for ICMP.
    pub fn destination(&self) -> String {
        if is_icmp(self.proto) {
            self.remote.to_string()
        } else {
            std::net::SocketAddr::new(self.remote, self.port).to_string()
        }
    }
}

/// True for ICMP and ICMPv6.
pub const fn is_icmp(proto: u8) -> bool {
    proto == PROTO_ICMP || proto == PROTO_ICMPV6
}

/// The name of a protocol in nftables and in the status.
pub fn proto_name(proto: u8) -> &'static str {
    match proto {
        PROTO_TCP => "tcp",
        PROTO_UDP => "udp",
        PROTO_ICMP => "icmp",
        PROTO_ICMPV6 => "icmpv6",
        _ => "other",
    }
}

/// Why a new connection gets no test (it passes as it is).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Untestable {
    /// Neither TCP, UDP nor an ICMP echo request.
    Protocol,
    /// A later fragment, or a packet too short to read.
    Packet,
}

/// The new connection that `packet` (an IPv4 or IPv6 packet from its
/// header on, as NFLOG copies it) opens.
pub fn parse_flow(packet: &[u8]) -> Result<Flow, Untestable> {
    let (family, proto, src, dst, l4) = match packet.first().map(|b| b >> 4) {
        Some(4) => {
            let ihl = usize::from(packet[0] & 0x0f) * 4;
            if ihl < 20 || packet.len() < ihl {
                return Err(Untestable::Packet);
            }
            // A later fragment has no transport header.
            if u16::from_be_bytes([packet[6], packet[7]]) & 0x1fff != 0 {
                return Err(Untestable::Packet);
            }
            let src = Ipv4Addr::from(
                <[u8; 4]>::try_from(&packet[12..16]).map_err(|_| Untestable::Packet)?,
            );
            let dst = Ipv4Addr::from(
                <[u8; 4]>::try_from(&packet[16..20]).map_err(|_| Untestable::Packet)?,
            );
            (
                FAMILY_V4,
                packet[9],
                IpAddr::V4(src),
                IpAddr::V4(dst),
                &packet[ihl..],
            )
        }
        Some(6) => {
            if packet.len() < 40 {
                return Err(Untestable::Packet);
            }
            let src = Ipv6Addr::from(
                <[u8; 16]>::try_from(&packet[8..24]).map_err(|_| Untestable::Packet)?,
            );
            let dst = Ipv6Addr::from(
                <[u8; 16]>::try_from(&packet[24..40]).map_err(|_| Untestable::Packet)?,
            );
            // (With extension headers in front it opens no connection, see
            // `nft_script`: none is reported.)
            (
                FAMILY_V6,
                packet[6],
                IpAddr::V6(src),
                IpAddr::V6(dst),
                &packet[40..],
            )
        }
        _ => return Err(Untestable::Packet),
    };
    let key = |device_port, remote_port| ProbeKey {
        family,
        proto,
        device_port,
        remote_port,
        device: src,
        remote: dst,
    };
    match proto {
        PROTO_TCP | PROTO_UDP => {
            let ports = l4.get(0..4).ok_or(Untestable::Packet)?;
            let flags = |f: &u8| f & (TCP_FIN | TCP_SYN | TCP_RST | TCP_ACK);
            let begins = proto != PROTO_TCP || l4.get(13).map(flags) == Some(TCP_SYN);
            Ok(Flow {
                key: key(
                    u16::from_be_bytes([ports[0], ports[1]]),
                    u16::from_be_bytes([ports[2], ports[3]]),
                ),
                seq: 0,
                running: !begins,
            })
        }
        PROTO_ICMP | PROTO_ICMPV6 => {
            let icmp = l4.get(0..8).ok_or(Untestable::Packet)?;
            let echo = if proto == PROTO_ICMP { 8 } else { 128 };
            if icmp[0] != echo {
                return Err(Untestable::Protocol);
            }
            Ok(Flow {
                key: key(u16::from_be_bytes([icmp[4], icmp[5]]), 0),
                seq: u16::from_be_bytes([icmp[6], icmp[7]]),
                running: false,
            })
        }
        _ => Err(Untestable::Protocol),
    }
}

/// The test of `flow` as a frame for the tunnel: from the device
/// (`device_mac`) to its gateway (`gateway`), tagged with VLAN `vid` (the
/// tunnel carries every VLAN tagged), the IP header with `ttl`, no payload:
/// a TCP SYN with sequence number `isn`, an empty UDP datagram, an ICMP echo
/// request with the identifier and sequence number of the device's.
pub fn probe_frame(
    flow: &Flow,
    device_mac: [u8; 6],
    gateway: [u8; 6],
    vid: u16,
    ttl: u8,
    isn: u32,
) -> Vec<u8> {
    let k = &flow.key;
    let l4 = match k.proto {
        PROTO_TCP => tcp_segment(k.device_port, k.remote_port, isn, 0, TCP_SYN),
        PROTO_UDP => {
            let mut u = Vec::with_capacity(8);
            u.extend_from_slice(&k.device_port.to_be_bytes());
            u.extend_from_slice(&k.remote_port.to_be_bytes());
            u.extend_from_slice(&8u16.to_be_bytes());
            u.extend_from_slice(&[0, 0]);
            u
        }
        _ => {
            let mut i = vec![if k.proto == PROTO_ICMP { 8 } else { 128 }, 0, 0, 0];
            i.extend_from_slice(&k.device_port.to_be_bytes());
            i.extend_from_slice(&flow.seq.to_be_bytes());
            i
        }
    };
    frame(k, device_mac, gateway, vid, ttl, l4)
}

/// After a test in `destination` mode: a TCP reset that closes what the SYN
/// `isn` opened at the destination and in the state table of the firewall.
pub fn reset_frame(
    flow: &Flow,
    device_mac: [u8; 6],
    gateway: [u8; 6],
    vid: u16,
    isn: u32,
) -> Vec<u8> {
    let k = &flow.key;
    let l4 = tcp_segment(
        k.device_port,
        k.remote_port,
        isn.wrapping_add(1),
        0,
        TCP_RST,
    );
    frame(k, device_mac, gateway, vid, 64, l4)
}

const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_ACK: u8 = 0x10;

/// A TCP header without options (`flags`, a window of 64240).
fn tcp_segment(sport: u16, dport: u16, seq: u32, ack: u32, flags: u8) -> Vec<u8> {
    let mut t = Vec::with_capacity(20);
    t.extend_from_slice(&sport.to_be_bytes());
    t.extend_from_slice(&dport.to_be_bytes());
    t.extend_from_slice(&seq.to_be_bytes());
    t.extend_from_slice(&ack.to_be_bytes());
    t.push(5 << 4);
    t.push(flags);
    t.extend_from_slice(&64240u16.to_be_bytes());
    t.extend_from_slice(&[0, 0, 0, 0]);
    t
}

/// The frame of a test: Ethernet with a tag, IP, `l4` with its checksum
/// filled in.
fn frame(
    k: &ProbeKey,
    device_mac: [u8; 6],
    gateway: [u8; 6],
    vid: u16,
    ttl: u8,
    mut l4: Vec<u8>,
) -> Vec<u8> {
    let mut f = Vec::with_capacity(18 + 40 + l4.len());
    f.extend_from_slice(&gateway);
    f.extend_from_slice(&device_mac);
    f.extend_from_slice(&0x8100u16.to_be_bytes());
    f.extend_from_slice(&(vid & 0x0fff).to_be_bytes());
    let len = u16::try_from(l4.len()).unwrap_or(u16::MAX);
    // Where the checksum of the transport header is.
    let at = match k.proto {
        PROTO_TCP => 16,
        PROTO_UDP => 6,
        _ => 2,
    };
    match (k.device, k.remote) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            f.extend_from_slice(&0x0800u16.to_be_bytes());
            let mut ip = [0u8; 20];
            ip[0] = 0x45;
            ip[2..4].copy_from_slice(&(20 + len).to_be_bytes());
            // Don't fragment.
            ip[6] = 0x40;
            ip[8] = ttl;
            ip[9] = k.proto;
            ip[12..16].copy_from_slice(&src.octets());
            ip[16..20].copy_from_slice(&dst.octets());
            let sum = checksum(&[&ip]);
            ip[10..12].copy_from_slice(&sum.to_be_bytes());
            if k.proto != PROTO_ICMP {
                let mut pseudo = Vec::with_capacity(12);
                pseudo.extend_from_slice(&src.octets());
                pseudo.extend_from_slice(&dst.octets());
                pseudo.extend_from_slice(&[0, k.proto]);
                pseudo.extend_from_slice(&len.to_be_bytes());
                let sum = transport(checksum(&[&pseudo, &l4]), k.proto);
                l4[at..at + 2].copy_from_slice(&sum.to_be_bytes());
            } else {
                let sum = checksum(&[&l4]);
                l4[at..at + 2].copy_from_slice(&sum.to_be_bytes());
            }
            f.extend_from_slice(&ip);
        }
        (src, dst) => {
            let src = mapped(src);
            let dst = mapped(dst);
            f.extend_from_slice(&0x86ddu16.to_be_bytes());
            let mut ip = [0u8; 40];
            ip[0] = 0x60;
            ip[4..6].copy_from_slice(&len.to_be_bytes());
            ip[6] = k.proto;
            ip[7] = ttl;
            ip[8..24].copy_from_slice(&src.octets());
            ip[24..40].copy_from_slice(&dst.octets());
            let mut pseudo = Vec::with_capacity(40);
            pseudo.extend_from_slice(&src.octets());
            pseudo.extend_from_slice(&dst.octets());
            pseudo.extend_from_slice(&u32::from(len).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, k.proto]);
            let sum = transport(checksum(&[&pseudo, &l4]), k.proto);
            l4[at..at + 2].copy_from_slice(&sum.to_be_bytes());
            f.extend_from_slice(&ip);
        }
    }
    f.extend_from_slice(&l4);
    f
}

/// The Internet checksum over the parts, in order.
fn checksum(parts: &[&[u8]]) -> u16 {
    let mut sum = 0u32;
    let mut odd: Option<u8> = None;
    for part in parts {
        for &b in *part {
            match odd.take() {
                Some(hi) => sum += u32::from(u16::from_be_bytes([hi, b])),
                None => odd = Some(b),
            }
        }
    }
    if let Some(hi) = odd {
        sum += u32::from(u16::from_be_bytes([hi, 0]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// A UDP checksum of 0 is sent as 0xffff (0 means none).
fn transport(sum: u16, proto: u8) -> u16 {
    if proto == PROTO_UDP && sum == 0 {
        0xffff
    } else {
        sum
    }
}

/// What a test found out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The firewall lets the connection out.
    Passed,
    /// It refused it: what it answered ("tcp reset", "icmp unreachable
    /// 3/13", ...).
    Refused(String),
    /// No answer within `check_wait`: `check_silent` decides.
    Unanswered,
}

/// The verdict of the answer to a test of `key`, sent in `mode`.
///
/// * time exceeded: the test got past the firewall (it ran out at the
///   gateway after its rules: pf filters before it looks at the TTL; or
///   behind it);
/// * a TCP reset: where the test could not reach the destination (`firewall`,
///   `behind`) the firewall sent it ("reject"); in `destination` mode the
///   destination's closed port, unless the reset was not routed (a TTL of
///   64, 128 or 255 as sent: the firewall on the segment itself);
/// * ICMP unreachable: refused where the test could not reach the
///   destination; in `destination` mode only administratively prohibited
///   (IPv4 codes 9, 10, 13; ICMPv6 codes 1, 5, 6) or from the firewall
///   itself (not routed); a port unreachable from the destination itself
///   passed;
/// * SYN-ACK, echo reply, UDP: the destination answered: passed;
/// * anything else that quotes the test: it got somewhere: passed.
pub fn verdict(mode: crate::config::CheckMode, key: &ProbeKey, answer: &ProbeAnswer) -> Verdict {
    use crate::config::CheckMode;
    let near = !matches!(mode, CheckMode::Destination);
    let unrouted = matches!(answer.ttl, 64 | 128 | 255);
    match answer.kind {
        AnswerKind::TimeExceeded => Verdict::Passed,
        AnswerKind::TcpReset if near || unrouted => Verdict::Refused("tcp reset".into()),
        AnswerKind::Unreachable => {
            let (name, prohibited) = if key.family == FAMILY_V4 {
                ("icmp", matches!(answer.icmp_code, 9 | 10 | 13))
            } else {
                ("icmpv6", matches!(answer.icmp_code, 1 | 5 | 6))
            };
            let refused = near || prohibited || (answer.from != key.remote && unrouted);
            if refused {
                Verdict::Refused(format!(
                    "{name} unreachable {}/{}",
                    answer.icmp_type, answer.icmp_code
                ))
            } else {
                Verdict::Passed
            }
        }
        _ => Verdict::Passed,
    }
}

/// [`verdict`] for strict mode: only an answer that says clearly that the
/// firewall lets the connection out passes it; `None`: one that says
/// nothing, the test waits on.
///
/// * at the gateway or behind it (`firewall`, `behind`) that is "time
///   exceeded" alone. An answer of the destination cannot come from there:
///   the firewall answered in its place (a redirect to itself, a proxy), so
///   it does not let the connection out;
/// * at the destination its own answers; every reset counts as refused (the
///   TTL tells only mostly who sent it), and so does what another than the
///   destination reports as unreachable.
pub fn strict_verdict(
    mode: crate::config::CheckMode,
    key: &ProbeKey,
    answer: &ProbeAnswer,
) -> Option<Verdict> {
    let near = !matches!(mode, crate::config::CheckMode::Destination);
    Some(match answer.kind {
        AnswerKind::TimeExceeded => Verdict::Passed,
        AnswerKind::TcpReset => Verdict::Refused("tcp reset".into()),
        AnswerKind::Unreachable => match verdict(mode, key, answer) {
            Verdict::Passed if answer.from != key.remote => Verdict::Refused(format!(
                "{} unreachable {}/{}",
                if key.family == FAMILY_V4 {
                    "icmp"
                } else {
                    "icmpv6"
                },
                answer.icmp_type,
                answer.icmp_code
            )),
            verdict => verdict,
        },
        AnswerKind::SynAck | AnswerKind::EchoReply | AnswerKind::Udp if near => {
            Verdict::Refused("answered by the firewall itself".into())
        }
        AnswerKind::SynAck | AnswerKind::EchoReply | AnswerKind::Udp => Verdict::Passed,
        AnswerKind::Other => return None,
    })
}

/// How long the packets of a connection in the sets `reset…` are refused
/// (seconds): a device sends what it waits an answer for several times in
/// it. One that is silent for longer is tested again.
const RESET_SECS: u32 = 60;

/// The table of the check for the routers of the breakouts with it
/// (`checked`: the router, how long a verdict holds in seconds): the sets
/// of the verdicts, a block in them refuses (and renews itself; one of its
/// packets in each `check_remember` is reported with [`AGAIN`]), a single
/// connection to reset ([`reset_script`]), a new connection without a
/// verdict is reported to the daemon. Applied with `nft -f`: written anew as
/// a whole (the sets come empty).
pub fn nft_script(checked: &[(String, u32)]) -> String {
    use std::fmt::Write as _;
    let mut s = String::new();
    let _ = writeln!(s, "table inet {TABLE}");
    let _ = writeln!(s, "delete table inet {TABLE}");
    let _ = writeln!(s, "table inet {TABLE} {{");
    let names: Vec<String> = checked.iter().map(|(r, _)| format!("\"{r}\"")).collect();
    let _ = writeln!(
        s,
        "  set checked {{ type ifname; elements = {{ {} }} }}",
        names.join(", ")
    );
    for v in ["4", "6"] {
        let addr = if v == "4" { "ipv4_addr" } else { "ipv6_addr" };
        for (verdict, flags) in [
            ("allow", "timeout"),
            ("block", "dynamic, timeout"),
            ("asked", "dynamic, timeout"),
        ] {
            let _ = writeln!(
                s,
                "  set {verdict}{v} {{ type {addr} . inet_proto . {addr} . inet_service; size {VERDICTS_MAX}; flags {flags}; }}"
            );
            let _ = writeln!(
                s,
                "  set {verdict}{v}i {{ type {addr} . {addr}; size {VERDICTS_MAX}; flags {flags}; }}"
            );
        }
        let _ = writeln!(
            s,
            "  set reset{v} {{ type {addr} . inet_service . {addr} . inet_service; size {VERDICTS_MAX}; flags timeout; }}"
        );
    }
    let _ = writeln!(s, "  chain forward {{");
    let _ = writeln!(
        s,
        "    type filter hook forward priority filter - 5; policy accept;"
    );
    let _ = writeln!(s, "    iifname != @checked accept");
    let ports = "meta l4proto . {d} daddr . th dport";
    for (router, remember) in checked {
        for (v, ip, icmp) in [("4", "ip", "icmp"), ("6", "ip6", "icmpv6")] {
            let tuple = format!("{ip} saddr . {}", ports.replace("{d}", ip));
            let pair = format!("{ip} saddr . {ip} daddr");
            for (proto, key, i) in [("{ tcp, udp }", &tuple, ""), (icmp, &pair, "i")] {
                let _ = writeln!(
                    s,
                    "    iifname \"{router}\" meta l4proto {proto} {key} @block{v}{i} {key} != @asked{v}{i} add @asked{v}{i} {{ {key} timeout {remember}s }} log prefix \"{AGAIN}\" group {NFLOG_GROUP} snaplen {NFLOG_SNAPLEN}"
                );
            }
            let _ = writeln!(
                s,
                "    iifname \"{router}\" meta l4proto {{ tcp, udp }} {tuple} @block{v} update @block{v} {{ {tuple} timeout {remember}s }} goto cut"
            );
            let _ = writeln!(
                s,
                "    iifname \"{router}\" meta l4proto {icmp} {pair} @block{v}i update @block{v}i {{ {pair} timeout {remember}s }} goto cut"
            );
        }
    }
    let _ = writeln!(s, "    ct state != new accept");
    // A test has no extension headers, so it says nothing about a packet
    // with them. (A fragment arrives here put together.)
    let _ = writeln!(
        s,
        "    meta nfproto ipv6 meta l4proto {{ tcp, udp, icmpv6 }} ip6 nexthdr != {{ tcp, udp, icmpv6 }} goto cut"
    );
    for (v, ip, icmp) in [("4", "ip", "icmp"), ("6", "ip6", "icmpv6")] {
        let tuple = format!("{ip} saddr . {}", ports.replace("{d}", ip));
        // (Not a SYN: the device opens a new one with the same ports.)
        let _ = writeln!(
            s,
            "    tcp flags & (fin | syn | rst | ack) != syn {ip} saddr . tcp sport . {ip} daddr . tcp dport @reset{v} goto cut"
        );
        let _ = writeln!(
            s,
            "    meta l4proto {{ tcp, udp }} {tuple} @allow{v} accept"
        );
        let _ = writeln!(
            s,
            "    {icmp} type echo-request {ip} saddr . {ip} daddr @allow{v}i accept"
        );
        let _ = writeln!(
            s,
            "    meta nfproto {} meta l4proto {{ tcp, udp }} log group {NFLOG_GROUP} snaplen {NFLOG_SNAPLEN}",
            if v == "4" { "ipv4" } else { "ipv6" }
        );
        let _ = writeln!(
            s,
            "    {icmp} type echo-request log group {NFLOG_GROUP} snaplen {NFLOG_SNAPLEN}"
        );
    }
    let _ = writeln!(s, "  }}");
    let _ = writeln!(s, "  chain cut {{");
    let _ = writeln!(s, "    meta l4proto tcp reject with tcp reset");
    let _ = writeln!(s, "    reject with icmpx admin-prohibited");
    let _ = writeln!(s, "  }}");
    let _ = writeln!(s, "}}");
    s
}

/// Removes the table (also when there is none).
pub fn delete_script() -> String {
    format!("table inet {TABLE}\ndelete table inet {TABLE}\n")
}

/// What to put into the sets for a verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Put {
    /// The firewall lets it out.
    Allow,
    /// It refuses it.
    Block,
    /// It lets out again what it refused before: the block goes.
    Release,
}

/// Puts verdicts into the sets: `(key, what, seconds)`.
pub fn verdict_script(verdicts: &[(VerdictKey, Put, u32)]) -> String {
    use std::fmt::Write as _;
    let mut s = String::new();
    for (key, put, secs) in verdicts {
        let mut add = |kind: &str| {
            let _ = writeln!(
                s,
                "add element inet {TABLE} {} {{ {} timeout {secs}s }}",
                key.set(kind),
                key.element()
            );
        };
        match put {
            Put::Allow => add("allow"),
            // (Reported again at the earliest when it would have ended.)
            Put::Block => {
                add("block");
                add("asked");
            }
            // (Added first, as deleting one that ran out meanwhile would
            // be an error.)
            Put::Release => {
                add("block");
                add("allow");
                let _ = writeln!(
                    s,
                    "delete element inet {TABLE} {} {{ {} }}",
                    key.set("block"),
                    key.element()
                );
            }
        }
    }
    s
}

/// Resets the TCP connections of the tests `keys`, each by itself: what
/// comes of them next (not a SYN) gets a TCP reset. Nothing is remembered
/// about where they go.
pub fn reset_script<'a>(keys: impl IntoIterator<Item = &'a ProbeKey>) -> String {
    use std::fmt::Write as _;
    let mut s = String::new();
    for k in keys {
        let _ = writeln!(
            s,
            "add element inet {TABLE} reset{} {{ {} . {} . {} . {} timeout {RESET_SECS}s }}",
            k.family, k.device, k.device_port, k.remote, k.remote_port
        );
    }
    s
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
        let one = gw_value(&[([0, 1, 2, 3, 4, 5], 7)]);
        assert_eq!(&one[..8], &[0, 1, 2, 3, 4, 5, 0, 0]);
        assert_eq!(&one[8..16], &7u64.to_ne_bytes());
        assert_eq!(&one[16..], &[0; 16]);
        assert_eq!(gw_of(&one, 7), Some([0, 1, 2, 3, 4, 5]));
        assert_eq!(gw_of(&[0; 32], 7), None);
        // The first while the device uses it, else the second while it uses
        // that one, else the one it used last.
        let hold = GW_HOLD_SECS * 1_000_000_000;
        let (first, second) = ([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2]);
        let both = gw_value(&[(first, 100), (second, 200)]);
        assert_eq!(gw_of(&both, 100 + hold - 1), Some(first));
        assert_eq!(gw_of(&both, 100 + hold), Some(second));
        assert_eq!(gw_of(&both, 200 + hold), Some(second));
        let later = gw_value(&[(first, 300), (second, 200)]);
        assert_eq!(gw_of(&later, 300 + hold), Some(first));
        let answer = ProbeAnswer {
            at: 7,
            kind: AnswerKind::TimeExceeded,
            icmp_type: 11,
            icmp_code: 0,
            ttl: 64,
            from: "10.44.0.1".parse().unwrap(),
            tunnel: 12,
            mac: [2, 0, 0, 0, 0, 1],
            number: 0x0102_0304,
        };
        let b = answer.to_bytes();
        assert_eq!(&b[28..32], &12u32.to_ne_bytes());
        assert_eq!(&b[32..44], &[2, 0, 0, 0, 0, 1, 0, 0, 1, 2, 3, 4]);
        assert_eq!(ProbeAnswer::from_bytes(&b), Some(answer));
        assert_eq!(ProbeAnswer::from_bytes(&[0; 48]), None);
    }

    /// An answer to a TCP test has its number: an ICMP error quotes it, a
    /// segment acknowledges the one after it (around the end of the numbers
    /// too). Any other is about an earlier test, or about none.
    #[test]
    fn an_answer_is_about_the_test_with_its_number() {
        let answer = |kind, icmp_type, number| ProbeAnswer {
            at: 1,
            kind,
            icmp_type,
            icmp_code: 0,
            ttl: 64,
            from: "10.44.0.1".parse().unwrap(),
            tunnel: 12,
            mac: [2, 0, 0, 0, 0, 1],
            number,
        };
        let tcp = flow4(PROTO_TCP).key;
        for isn in [7, u32::MAX] {
            for (kind, icmp_type, number) in [
                (AnswerKind::TimeExceeded, 11, isn),
                (AnswerKind::Unreachable, 3, isn),
                (AnswerKind::TcpReset, 0, isn.wrapping_add(1)),
                (AnswerKind::SynAck, 0, isn.wrapping_add(1)),
                (AnswerKind::Other, 0, isn.wrapping_add(1)),
            ] {
                let right = answer(kind, icmp_type, number);
                assert!(right.is_about(&tcp, isn), "{right:?}");
                for wrong in [0, number.wrapping_sub(1), number.wrapping_add(1)] {
                    let wrong = answer(kind, icmp_type, wrong);
                    assert!(
                        wrong.number == number || !wrong.is_about(&tcp, isn),
                        "{wrong:?}"
                    );
                }
            }
        }
        // UDP and an echo have no number of the test.
        let udp = flow4(PROTO_UDP).key;
        assert!(answer(AnswerKind::TimeExceeded, 11, 0x000c_0000).is_about(&udp, 7));
        let echo = flow4(PROTO_ICMP).key;
        assert!(answer(AnswerKind::EchoReply, 0, 0).is_about(&echo, 7));
    }

    fn flow4(proto: u8) -> Flow {
        Flow {
            key: ProbeKey {
                family: FAMILY_V4,
                proto,
                device_port: if proto == PROTO_ICMP { 77 } else { 40000 },
                remote_port: if proto == PROTO_ICMP { 0 } else { 25 },
                device: "10.44.0.3".parse().unwrap(),
                remote: "203.0.113.1".parse().unwrap(),
            },
            seq: if proto == PROTO_ICMP { 3 } else { 0 },
            running: false,
        }
    }

    #[test]
    fn a_test_is_the_first_packet_again_without_payload() {
        let dev = [2, 0, 0, 0, 0, 3];
        let gw = [2, 0, 0, 0, 0, 1];
        // TCP: tagged, TTL 1, a SYN, checksums that verify.
        let f = probe_frame(&flow4(PROTO_TCP), dev, gw, 44, 1, 0x1234_5678);
        assert_eq!(&f[0..12], &[2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 3]);
        assert_eq!(&f[12..18], &[0x81, 0x00, 0, 44, 0x08, 0x00]);
        let ip = &f[18..38];
        assert_eq!(ip[8], 1);
        assert_eq!(checksum(&[ip]), 0);
        let tcp = &f[38..];
        assert_eq!(tcp.len(), 20);
        assert_eq!(tcp[13], TCP_SYN);
        let mut pseudo = ip[12..20].to_vec();
        pseudo.extend_from_slice(&[0, 6, 0, 20]);
        assert_eq!(checksum(&[&pseudo, tcp]), 0);
        // The parsed first packet of the device gives the same flow.
        assert_eq!(parse_flow(&f[18..]), Ok(flow4(PROTO_TCP)));
        // Any other packet of it: it ran already (also a SYN-ACK, or one of
        // which the ports are all that is there).
        let running = Ok(Flow {
            running: true,
            ..flow4(PROTO_TCP)
        });
        for flags in [
            TCP_ACK,
            TCP_ACK | 0x08,
            TCP_FIN | TCP_ACK,
            TCP_SYN | TCP_ACK,
        ] {
            let mut later = f[18..].to_vec();
            later[20 + 13] = flags;
            assert_eq!(parse_flow(&later), running, "{flags:#x}");
        }
        assert_eq!(parse_flow(&f[18..18 + 24]), running);
        // (ECN and CWR are asked for with a SYN.)
        let mut ecn = f[18..].to_vec();
        ecn[20 + 13] = TCP_SYN | 0xc0;
        assert_eq!(parse_flow(&ecn), Ok(flow4(PROTO_TCP)));
        // ICMP: identifier and sequence of the device's echo.
        let f = probe_frame(&flow4(PROTO_ICMP), dev, gw, 44, 2, 0);
        assert_eq!(f[18 + 8], 2);
        assert_eq!(&f[38..46], &{
            let mut e = [8, 0, 0, 0, 0, 77, 0, 3];
            let sum = checksum(&[&e]);
            e[2..4].copy_from_slice(&sum.to_be_bytes());
            e
        });
        // IPv6 UDP: hop limit, checksum over the pseudo header.
        let mut flow = flow4(PROTO_UDP);
        flow.key.family = FAMILY_V6;
        flow.key.device = "2001:db8:44::3".parse().unwrap();
        flow.key.remote = "2001:db8:ffff::1".parse().unwrap();
        let f = probe_frame(&flow, dev, gw, 44, 1, 0);
        assert_eq!(&f[16..18], &[0x86, 0xdd]);
        let ip = &f[18..58];
        assert_eq!(ip[7], 1);
        let udp = &f[58..];
        let mut pseudo = ip[8..40].to_vec();
        pseudo.extend_from_slice(&[0, 0, 0, 8, 0, 0, 0, 17]);
        assert_eq!(checksum(&[&pseudo, udp]), 0);
        assert_eq!(parse_flow(&f[18..]), Ok(flow));
    }

    /// Strict mode lets pass only what says so clearly.
    #[test]
    fn a_strict_verdict_needs_a_clear_answer() {
        use crate::config::CheckMode::{Behind, Destination, Firewall};
        let key = flow4(PROTO_TCP).key;
        let answer = |kind, icmp_code, ttl, from: &str| ProbeAnswer {
            at: 1,
            kind,
            icmp_type: 3,
            icmp_code,
            ttl,
            from: from.parse().unwrap(),
            tunnel: 12,
            mac: [2, 0, 0, 0, 0, 1],
            number: 0,
        };
        let (fw, dst) = ("10.44.0.1", "203.0.113.1");
        let refused = |v: Option<Verdict>| matches!(v, Some(Verdict::Refused(_)));
        for mode in [Firewall, Behind] {
            let of = |kind| strict_verdict(mode, &key, &answer(kind, 0, 64, fw));
            assert_eq!(of(AnswerKind::TimeExceeded), Some(Verdict::Passed));
            // Nothing of the destination comes from there.
            for kind in [
                AnswerKind::TcpReset,
                AnswerKind::Unreachable,
                AnswerKind::SynAck,
                AnswerKind::EchoReply,
                AnswerKind::Udp,
            ] {
                assert!(refused(of(kind)), "{mode:?} {kind:?}");
            }
            assert_eq!(of(AnswerKind::Other), None, "it waits on");
        }
        let of = |kind, code, ttl, from| {
            strict_verdict(Destination, &key, &answer(kind, code, ttl, from))
        };
        for kind in [AnswerKind::SynAck, AnswerKind::EchoReply, AnswerKind::Udp] {
            assert_eq!(of(kind, 0, 51, dst), Some(Verdict::Passed));
        }
        // A reset with any TTL: who sent it is not known for sure.
        for ttl in [51, 64] {
            assert!(refused(of(AnswerKind::TcpReset, 0, ttl, dst)));
        }
        // The port of the destination is closed: it got there.
        assert_eq!(
            of(AnswerKind::Unreachable, 3, 52, dst),
            Some(Verdict::Passed)
        );
        assert_eq!(
            of(AnswerKind::Unreachable, 1, 52, "198.51.100.1"),
            Some(Verdict::Refused("icmp unreachable 3/1".into()))
        );
    }

    #[test]
    fn verdicts_follow_where_the_test_ends() {
        use crate::config::CheckMode::{Destination, Firewall};
        let key = flow4(PROTO_TCP).key;
        let answer = |kind, icmp_type, icmp_code, ttl, from: &str| ProbeAnswer {
            at: 1,
            kind,
            icmp_type,
            icmp_code,
            ttl,
            from: from.parse().unwrap(),
            tunnel: 12,
            mac: [2, 0, 0, 0, 0, 1],
            number: 0,
        };
        let fw = "10.44.0.1";
        let dst = "203.0.113.1";
        assert_eq!(
            verdict(
                Firewall,
                &key,
                &answer(AnswerKind::TimeExceeded, 11, 0, 64, fw)
            ),
            Verdict::Passed
        );
        assert_eq!(
            verdict(Firewall, &key, &answer(AnswerKind::TcpReset, 0, 0, 64, dst)),
            Verdict::Refused("tcp reset".into())
        );
        // At the destination: a routed reset is its closed port.
        assert_eq!(
            verdict(
                Destination,
                &key,
                &answer(AnswerKind::TcpReset, 0, 0, 51, dst)
            ),
            Verdict::Passed
        );
        assert_eq!(
            verdict(
                Destination,
                &key,
                &answer(AnswerKind::TcpReset, 0, 0, 64, dst)
            ),
            Verdict::Refused("tcp reset".into())
        );
        assert_eq!(
            verdict(
                Destination,
                &key,
                &answer(AnswerKind::Unreachable, 3, 3, 52, dst)
            ),
            Verdict::Passed
        );
        assert_eq!(
            verdict(
                Destination,
                &key,
                &answer(AnswerKind::Unreachable, 3, 3, 64, fw)
            ),
            Verdict::Refused("icmp unreachable 3/3".into())
        );
        assert_eq!(
            verdict(
                Destination,
                &key,
                &answer(AnswerKind::Unreachable, 3, 13, 50, "198.51.100.1")
            ),
            Verdict::Refused("icmp unreachable 3/13".into())
        );
        assert_eq!(
            verdict(
                Firewall,
                &key,
                &answer(AnswerKind::Unreachable, 3, 3, 64, fw)
            ),
            Verdict::Refused("icmp unreachable 3/3".into())
        );
        assert_eq!(
            verdict(
                Destination,
                &key,
                &answer(AnswerKind::SynAck, 0, 0, 50, dst)
            ),
            Verdict::Passed
        );
    }

    #[test]
    fn the_table_reports_new_connections_and_cuts_blocked_ones() {
        let script = nft_script(&[("wlbo44".into(), 60)]);
        for needle in [
            "table inet wanderlan-fwcheck {",
            "set checked { type ifname; elements = { \"wlbo44\" } }",
            "set allow4 { type ipv4_addr . inet_proto . ipv4_addr . inet_service; size 65536; flags timeout; }",
            "set block4 { type ipv4_addr . inet_proto . ipv4_addr . inet_service; size 65536; flags dynamic, timeout; }",
            "type filter hook forward priority filter - 5; policy accept;",
            "iifname != @checked accept",
            "iifname \"wlbo44\" meta l4proto { tcp, udp } ip saddr . meta l4proto . ip daddr . th dport @block4 update @block4 { ip saddr . meta l4proto . ip daddr . th dport timeout 60s } goto cut",
            "set asked6i { type ipv6_addr . ipv6_addr; size 65536; flags dynamic, timeout; }",
            "iifname \"wlbo44\" meta l4proto { tcp, udp } ip saddr . meta l4proto . ip daddr . th dport @block4 ip saddr . meta l4proto . ip daddr . th dport != @asked4 add @asked4 { ip saddr . meta l4proto . ip daddr . th dport timeout 60s } log prefix \"again\" group 22344 snaplen 128\n",
            "ct state != new accept\n    meta nfproto ipv6 meta l4proto { tcp, udp, icmpv6 } ip6 nexthdr != { tcp, udp, icmpv6 } goto cut\n",
            "meta nfproto ipv4 meta l4proto { tcp, udp } log group 22344 snaplen 128",
            "icmpv6 type echo-request log group 22344 snaplen 128",
            "meta l4proto tcp reject with tcp reset",
            "set reset6 { type ipv6_addr . inet_service . ipv6_addr . inet_service; size 65536; flags timeout; }",
        ] {
            assert!(script.contains(needle), "{needle}\n{script}");
        }
        // A single connection is reset before anything lets it pass, and
        // its next SYN is not it any more.
        let at = |needle: &str| {
            script
                .find(needle)
                .unwrap_or_else(|| panic!("{needle}\n{script}"))
        };
        let reset = at(
            "tcp flags & (fin | syn | rst | ack) != syn ip saddr . tcp sport . ip daddr . tcp dport @reset4 goto cut",
        );
        assert!(at("ct state != new accept") < reset && reset < at("@allow4 accept"));
        let v6 = ProbeKey {
            family: FAMILY_V6,
            device: "2001:db8:44::3".parse().unwrap(),
            remote: "2001:db8:ffff::1".parse().unwrap(),
            ..flow4(PROTO_TCP).key
        };
        assert_eq!(
            reset_script(&[flow4(PROTO_TCP).key, v6]),
            "add element inet wanderlan-fwcheck reset4 { 10.44.0.3 . 40000 . 203.0.113.1 . 25 timeout 60s }\n\
             add element inet wanderlan-fwcheck reset6 { 2001:db8:44::3 . 40000 . 2001:db8:ffff::1 . 25 timeout 60s }\n"
        );
        let key = flow4(PROTO_TCP).verdict_key();
        assert_eq!(
            verdict_script(&[(key, Put::Block, 60)]),
            "add element inet wanderlan-fwcheck block4 { 10.44.0.3 . tcp . 203.0.113.1 . 25 timeout 60s }\n\
             add element inet wanderlan-fwcheck asked4 { 10.44.0.3 . tcp . 203.0.113.1 . 25 timeout 60s }\n"
        );
        // A report of a blocked one comes before what refuses it.
        assert!(script.find("log prefix") < script.find("goto cut"));
        assert_eq!(
            verdict_script(&[(key, Put::Release, 60)]),
            "add element inet wanderlan-fwcheck block4 { 10.44.0.3 . tcp . 203.0.113.1 . 25 timeout 60s }\n\
             add element inet wanderlan-fwcheck allow4 { 10.44.0.3 . tcp . 203.0.113.1 . 25 timeout 60s }\n\
             delete element inet wanderlan-fwcheck block4 { 10.44.0.3 . tcp . 203.0.113.1 . 25 }\n"
        );
        let key = flow4(PROTO_ICMP).verdict_key();
        assert_eq!(key.set("allow"), "allow4i");
        assert_eq!(key.element(), "10.44.0.3 . 203.0.113.1");
    }
}
