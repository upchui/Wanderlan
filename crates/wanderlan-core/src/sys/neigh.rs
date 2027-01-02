//! Learning the devices of the VLANs, in eBPF: their IP addresses and the
//! names they give in DHCP, for the MAC table of the status.
//!
//! The box has no address in the VLANs, so it learns them by reading the
//! frames of the devices as they come in: a block ([`emit`]) of the program
//! of every trunk port and tunnel ([`super::hook`]), last (after the VLAN
//! rules: the VLAN of the network).
//!
//! * ARP (requests and replies): the source MAC and the sender's address
//!   (not 0.0.0.0, a probe, and not that of a box that asks without one,
//!   [`crate::fwcheck::ask::NOBODY`], or in the name of a device,
//!   [`crate::fwcheck::ask::IN_ITS_NAME`]). That the sender names another
//!   MAC than the source is no reason to learn nothing: a pair with a shared
//!   address, a bridge of a wireless network do so for good, and the source
//!   is what the FDB knows;
//! * neighbour discovery to a group (router and neighbour solicitations and
//!   advertisements, ICMPv6 133 to 136): the source MAC and the source
//!   address (not `::`, the duplicate address detection);
//! * DHCP requests to everyone (UDP to port 67, a BOOTREQUEST of Ethernet,
//!   not relayed, in IPv4 without options): the options as they are, from
//!   the magic cookie on (at most [`super::hook::DHCP_OPTIONS_MAX`] bytes),
//!   under the client's MAC; the daemon reads the name there
//!   ([`dhcp_name`]).
//!
//! The VLAN of a frame is that of its tag of 802.1Q (in its metadata: the
//! receive path takes it out of the frame, the VLAN rules translate it), or
//! the PVID of a trunk port where it has none or VLAN 0 (only priority
//! bits); a frame with a tag of another protocol, and an untagged one of a
//! tunnel or of a trunk port without a PVID, is not looked at. The
//! addresses go into [`super::hook::NEIGH_MAP`] under the address, the VLAN
//! and the interface (the daemon finds a device there by the port of its
//! MAC in the FDB): written where the entry is not there, has another MAC,
//! or is older than [`super::hook::NEIGH_REFRESH_SECS`]. A request goes into
//! [`super::hook::DHCP_MAP`] each time, put together first in a value of
//! [`super::hook::DHCP_SCRATCH_MAP`] (the stack is too small for it): the
//! options loaded straight into it (as many bytes as the frame has, up to
//! the most).
//!
//! On the way it hands the frames of 802.2 to the block of the spanning
//! tree ([`super::spantree`]), where the port has one ([`Neigh::claims`]).
//!
//! What it costs: a frame of another protocol, a unicast IPv4 or IPv6
//! frame, an IPv4 multicast frame leave after 4 to 6 instructions, from the
//! metadata. Only ARP, IPv6 to a group and IPv4 broadcasts read the frame
//! (one `bpf_skb_load_bytes`, or directly where the variant does, see
//! [`super::hookgen`]); one that teaches something costs a lookup of the
//! map, and an update where it is new or old. Unicast neighbour discovery
//! (the checks of a neighbour that is reachable) and DHCP requests to a
//! server (renewing a lease) are not looked at: a device sends to a group
//! and to everyone too, when it comes and now and then.
//!
//! The block also counts the broadcast and multicast frames that come in,
//! per interface ([`Count::Flood`], where the program counts): the loop
//! guard of the daemon shuts a port down only while a storm of them comes
//! in there. A unicast frame passes the count after 2 instructions, from
//! the metadata; a broadcast costs a lookup of the map and an add.

use std::net::{IpAddr, Ipv6Addr};
use std::time::Duration;

use super::bpf::*;
use super::hook::{Count, DHCP_OPTIONS_MAX, NEIGH_REFRESH_SECS, Neigh};
use super::spantree;
use crate::fwcheck::ask::{IN_ITS_NAME, NOBODY};

const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86dd;
const ETH_P_ARP: u16 = 0x0806;
const ETH_P_8021Q: u16 = 0x8100;
const PROTO_ICMPV6: i32 = 58;
/// Neighbour discovery: router solicitation to neighbour advertisement.
const ND_FIRST: i32 = 133;
const ND_LAST: i32 = 136;
/// The port of a DHCP server.
const DHCP_SERVER: u16 = 67;
/// Where BOOTP starts (behind IPv4 without options and UDP), and its
/// options with the magic cookie.
const BOOTP: i32 = ETH + 20 + 8;
const OPTIONS: i32 = BOOTP + 236;
/// The magic cookie of DHCP.
const COOKIE: [u8; 4] = [99, 130, 83, 99];
/// What each kind reads of the frame: ARP to the target's MAC, IPv6 to
/// the type of ICMPv6, IPv4 to the client's MAC in BOOTP.
const ARP_LEN: i32 = 38;
const ND_LEN: i32 = 56;
const DHCP_LEN: i32 = BOOTP + 34;
/// An entry is written again once it is this old, in nanoseconds.
const REFRESH_NS: u64 = NEIGH_REFRESH_SECS * 1_000_000_000;

// The stack, below what the other blocks of incoming frames use (down to
// -144, the counters of `hookgen`). The headers at an offset of 2 modulo
// 8: the source address of IPv6 (22) aligned for loads of 8 bytes, the
// source MAC (6, 10), the relay and the client's MAC of BOOTP (66, 70, 74) and
// the end of the target's MAC of ARP (34) for theirs, the rest for loads of
// 2 bytes. Only the helper writes there; the key and the value of the maps
// are written with stores of 8 bytes, then only read, by helpers (see `st8`
// in [`super::frag`]).
const S_HDR: i16 = -238;
const S_KEY: i16 = -264;
const S_VAL: i16 = -280;
const S_DKEY: i16 = -296;
const S_ZERO: i16 = -304;

/// The block, r6 the skb: on to `next` with the frame as it was, always.
/// (A spanning tree message that waits, on to `drop`.) With `count` the
/// broadcast and multicast frames are counted first. Nothing is left in the
/// registers.
pub(super) fn emit(
    a: &mut Asm,
    access: Access,
    neigh: &Neigh,
    count: bool,
    next: Label,
    drop: Label,
) {
    if count {
        let counted = a.label();
        a.ldx(Size::W, R2, R6, SKB_PKT_TYPE);
        a.jmpi(JEQ, R2, PACKET_HOST, counted);
        a.jmpi(JGT, R2, PACKET_MULTICAST, counted);
        super::hookgen::count(a, Count::Flood);
        a.bind(counted);
    }
    let untagged = neigh
        .untagged_vid
        .map(i32::from)
        .filter(|v| (1..=0x0fff).contains(v));
    let arp = a.label();
    let nd = a.label();
    let learn = a.label();
    a.ldx(Size::W, R2, R6, SKB_PROTOCOL);
    a.jmpi(JEQ, R2, be16(ETH_P_ARP), arp);
    a.jmpi(JEQ, R2, be16(ETH_P_IPV6), nd);
    let other = neigh.claims.map(|claims| (claims, a.label()));
    a.jmpi(
        JNE,
        R2,
        be16(ETH_P_IP),
        other.map_or(next, |(_, other)| other),
    );
    // IPv4: a DHCP request to everyone.
    a.ldx(Size::W, R2, R6, SKB_PKT_TYPE);
    a.jmpi(JNE, R2, PACKET_BROADCAST, next);
    vlan(a, untagged, next);
    let h = read(a, access, (0, DHCP_LEN), S_HDR, R8, next);
    dhcp(a, h, next);

    // IPv6: neighbour discovery to a group, from an address.
    a.bind(nd);
    a.ldx(Size::W, R2, R6, SKB_PKT_TYPE);
    a.jmpi(JNE, R2, PACKET_MULTICAST, next);
    vlan(a, untagged, next);
    let h = read(a, access, (0, ND_LEN), S_HDR, R8, next);
    h.ldx(a, Size::B, R2, 20);
    a.jmpi(JNE, R2, PROTO_ICMPV6, next);
    h.ldx(a, Size::B, R2, 54);
    a.jmpi(JLT, R2, ND_FIRST, next);
    a.jmpi(JGT, R2, ND_LAST, next);
    h.ldx(a, Size::DW, R2, 22);
    h.ldx(a, Size::DW, R3, 30);
    a.mov(R4, R2);
    a.alu(OR, R4, R3);
    a.jmpi(JEQ, R4, 0, next);
    a.stx(Size::DW, R10, S_KEY, R2);
    a.stx(Size::DW, R10, S_KEY + 8, R3);
    source_mac(a, h);
    a.ja(learn);

    // ARP of IPv4 over Ethernet, from an address.
    a.bind(arp);
    vlan(a, untagged, next);
    let h = read(a, access, (0, ARP_LEN), S_HDR, R8, next);
    h.ldx(a, Size::H, R2, 16);
    a.jmpi(JNE, R2, be16(ETH_P_IP), next);
    h.ldx(a, Size::H, R2, 18);
    a.jmpi(JNE, R2, i32::from(u16::from_ne_bytes([6, 4])), next);
    // The question of a box in the name of a device: from the box's MAC.
    let own = a.label();
    let [m0, m1, m2, m3, m4, m5] = IN_ITS_NAME;
    h.ldx(a, Size::H, R2, 32);
    a.jmpi(JNE, R2, i32::from(u16::from_ne_bytes([m0, m1])), own);
    h.ldx(a, Size::W, R2, 34);
    a.jmpi(JEQ, R2, i32::from_ne_bytes([m2, m3, m4, m5]), next);
    a.bind(own);
    h.ldx(a, Size::H, R2, 28);
    h.ldx(a, Size::H, R3, 30);
    a.alui(LSH, R3, 16);
    a.alu(OR, R2, R3);
    a.jmpi(JEQ, R2, 0, next);
    // (On all 64 bits: as an immediate it is negative, and no address equals
    // that.)
    let nobody = u32::from_ne_bytes(NOBODY.octets());
    a.jmp64(JEQ, R2, u64::from(nobody), R4, next);
    // As `::ffff:a.b.c.d`.
    a.alui(LSH, R2, 32);
    a.movi(R3, 0xffff);
    a.alui(LSH, R3, 16);
    a.alu(OR, R2, R3);
    a.movi(R3, 0);
    a.stx(Size::DW, R10, S_KEY, R3);
    a.stx(Size::DW, R10, S_KEY + 8, R2);
    source_mac(a, h);

    a.bind(learn);
    learn_address(a, next);

    // None of these: a message of the spanning tree?
    if let Some((claims, other)) = other {
        a.bind(other);
        a.jmpi(JNE, R2, be16(spantree::ETH_P_802_2), next);
        vlan(a, untagged, next);
        let h = read(a, access, (0, spantree::READ), S_HDR, R8, next);
        spantree::emit(a, h, claims, next, drop);
    }
}

/// r7 = the VLAN of the frame in the bridge (see the module doc), from its
/// metadata, `untagged` the PVID of the port; on to `none` where it is not
/// looked at. r2 used.
fn vlan(a: &mut Asm, untagged: Option<i32>, none: Label) {
    let plain = a.label();
    let done = a.label();
    a.ldx(Size::W, R7, R6, SKB_VLAN_PRESENT);
    a.jmpi(JEQ, R7, 0, plain);
    a.ldx(Size::W, R2, R6, SKB_VLAN_PROTO);
    a.jmpi(JNE, R2, be16(ETH_P_8021Q), none);
    a.ldx(Size::W, R7, R6, SKB_VLAN_TCI);
    a.alui(AND, R7, 0x0fff);
    a.jmpi(JNE, R7, 0, done);
    a.bind(plain);
    match untagged {
        Some(vid) => a.movi(R7, vid),
        None => a.ja(none),
    }
    a.bind(done);
}

/// r9 = the source MAC of the frame read (`h`): its 6 bytes in order, as
/// the host stores a u64 (the upper 2 bytes 0). r2 used.
fn source_mac(a: &mut Asm, h: Bytes) {
    h.ldx(a, Size::W, R9, 6);
    h.ldx(a, Size::H, R2, 10);
    a.alui(LSH, R2, 32);
    a.alu(OR, R9, R2);
}

/// The address in the first 16 bytes of the key on the stack, the VLAN in
/// r7, the MAC in r9: into the map of the addresses under the VLAN and the
/// interface (`__sk_buff.ifindex`: the program is the same on every
/// interface), unless the entry there has that MAC and is newer than
/// [`REFRESH_NS`]. On to `next`.
fn learn_address(a: &mut Asm, next: Label) {
    let put = a.label();
    a.ldx(Size::W, R2, R6, SKB_IFINDEX);
    a.alui(LSH, R2, 32);
    a.alu(OR, R2, R7);
    a.stx(Size::DW, R10, S_KEY + 16, R2);
    a.stx(Size::DW, R10, S_VAL, R9);
    a.call(KTIME_GET_NS);
    a.stx(Size::DW, R10, S_VAL + 8, R0);
    a.ld_map_fd(R1, MAP_NEIGH);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(S_KEY));
    a.call(MAP_LOOKUP_ELEM);
    a.jmpi(JEQ, R0, 0, put);
    a.ldx(Size::DW, R2, R0, 0);
    a.jmp(JNE, R2, R9, put);
    a.ldx(Size::DW, R2, R0, 8);
    a.ldx(Size::DW, R3, R10, S_VAL + 8);
    a.alu(SUB, R3, R2);
    a.jmp64(JLT, R3, REFRESH_NS, R4, next);
    a.bind(put);
    a.ld_map_fd(R1, MAP_NEIGH);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(S_KEY));
    a.mov(R3, R10);
    a.alui(ADD, R3, i32::from(S_VAL));
    a.movi(R4, 0);
    a.call(MAP_UPDATE_ELEM);
    a.ja(next);
}

/// A DHCP request in an IPv4 broadcast read (`h`), its VLAN in r7: into
/// the map of the requests. On to `next`.
fn dhcp(a: &mut Asm, h: Bytes, next: Label) {
    let fits = a.label();
    // IPv4 without options, no fragment, UDP to the server port.
    h.ldx(a, Size::B, R2, 14);
    a.jmpi(JNE, R2, 0x45, next);
    h.ldx(a, Size::H, R2, 20);
    a.alui(AND, R2, i32::from(u16::from_ne_bytes([0x3f, 0xff])));
    a.jmpi(JNE, R2, 0, next);
    h.ldx(a, Size::B, R2, 23);
    a.jmpi(JNE, R2, PROTO_UDP, next);
    h.ldx(a, Size::H, R2, 36);
    a.jmpi(JNE, R2, be16(DHCP_SERVER), next);
    // A BOOTREQUEST of a MAC address, not relayed.
    h.ldx(a, Size::B, R2, BOOTP as i16);
    a.jmpi(JNE, R2, 1, next);
    h.ldx(a, Size::B, R2, BOOTP as i16 + 1);
    a.jmpi(JNE, R2, 1, next);
    h.ldx(a, Size::B, R2, BOOTP as i16 + 2);
    a.jmpi(JNE, R2, 6, next);
    h.ldx(a, Size::W, R2, BOOTP as i16 + 24);
    a.jmpi(JNE, R2, 0, next);
    // The key: the client's MAC, the VLAN above it, the interface.
    h.ldx(a, Size::W, R9, BOOTP as i16 + 28);
    h.ldx(a, Size::H, R2, BOOTP as i16 + 32);
    a.alui(LSH, R2, 32);
    a.alu(OR, R9, R2);
    a.jmpi(JEQ, R9, 0, next);
    a.mov(R2, R7);
    a.alui(LSH, R2, 48);
    a.alu(OR, R2, R9);
    a.stx(Size::DW, R10, S_DKEY, R2);
    a.ldx(Size::W, R2, R6, SKB_IFINDEX);
    a.stx(Size::DW, R10, S_DKEY + 8, R2);
    // The value, in the one of this CPU in the scratch map: the time, how
    // many bytes of the options, the options.
    a.movi(R2, 0);
    a.stx(Size::DW, R10, S_ZERO, R2);
    a.ld_map_fd(R1, MAP_DHCP_SCRATCH);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(S_ZERO));
    a.call(MAP_LOOKUP_ELEM);
    a.jmpi(JEQ, R0, 0, next);
    a.mov(R9, R0);
    a.call(KTIME_GET_NS);
    a.stx(Size::DW, R9, 0, R0);
    a.ldx(Size::W, R4, R6, SKB_LEN);
    a.jmpi(JLT, R4, OPTIONS + 8, next);
    a.alui(SUB, R4, OPTIONS);
    a.jmpi(JLE, R4, DHCP_OPTIONS_MAX as i32, fits);
    a.movi(R4, DHCP_OPTIONS_MAX as i32);
    a.bind(fits);
    a.stx(Size::W, R9, 8, R4);
    a.mov(R1, R6);
    a.movi(R2, OPTIONS);
    a.mov(R3, R9);
    a.alui(ADD, R3, 16);
    a.call(SKB_LOAD_BYTES);
    a.jmpi(JNE, R0, 0, next);
    a.ld_map_fd(R1, MAP_DHCP_SEEN);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(S_DKEY));
    a.mov(R3, R9);
    a.movi(R4, 0);
    a.call(MAP_UPDATE_ELEM);
    a.ja(next);
}

/// An IP address of a device as a program saw it
/// ([`super::hook::NEIGH_MAP`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Neighbour {
    /// The interface its frame came in on.
    pub ifindex: u32,
    /// Its VLAN in the bridge.
    pub vid: u16,
    /// The address.
    pub ip: IpAddr,
    /// The MAC address it came from.
    pub mac: [u8; 6],
    /// How long ago it was written.
    pub age: Duration,
}

impl Neighbour {
    /// An entry of the map, `now` the time of `CLOCK_MONOTONIC` in
    /// nanoseconds; `None` for one of another size.
    pub fn from_entry(key: &[u8], value: &[u8], now: u64) -> Option<Self> {
        let key: &[u8; 24] = key.try_into().ok()?;
        let value: &[u8; 16] = value.try_into().ok()?;
        let ip: [u8; 16] = key[..16].try_into().ok()?;
        let at = u64::from_ne_bytes(value[8..].try_into().ok()?);
        Some(Self {
            ifindex: u32::from_ne_bytes(key[20..].try_into().ok()?),
            vid: u16::from_ne_bytes([key[16], key[17]]),
            ip: Ipv6Addr::from(ip).to_canonical(),
            mac: value[..6].try_into().ok()?,
            age: Duration::from_nanos(now.saturating_sub(at)),
        })
    }
}

/// A DHCP request of a device as a program saw it
/// ([`super::hook::DHCP_MAP`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhcpRequest {
    /// The interface it came in on.
    pub ifindex: u32,
    /// Its VLAN in the bridge.
    pub vid: u16,
    /// The client's MAC address.
    pub mac: [u8; 6],
    /// How long ago it came.
    pub age: Duration,
    /// The name the device gave ([`dhcp_name`]).
    pub name: Option<String>,
}

impl DhcpRequest {
    /// An entry of the map, `now` the time of `CLOCK_MONOTONIC` in
    /// nanoseconds; `None` for one of another size.
    pub fn from_entry(key: &[u8], value: &[u8], now: u64) -> Option<Self> {
        let key: &[u8; 16] = key.try_into().ok()?;
        let at = u64::from_ne_bytes(value.get(..8)?.try_into().ok()?);
        let len = u32::from_ne_bytes(value.get(8..12)?.try_into().ok()?);
        let len = usize::try_from(len.min(DHCP_OPTIONS_MAX)).ok()?;
        let options = value.get(16..16 + len)?;
        Some(Self {
            ifindex: u32::from_ne_bytes(key[8..12].try_into().ok()?),
            vid: u16::from_ne_bytes([key[6], key[7]]),
            mac: key[..6].try_into().ok()?,
            age: Duration::from_nanos(now.saturating_sub(at)),
            name: dhcp_name(options),
        })
    }
}

/// What the programs learned of the devices.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Devices {
    /// Their IP addresses.
    pub neighbours: Vec<Neighbour>,
    /// Their DHCP requests.
    pub requests: Vec<DhcpRequest>,
}

/// The name a device gives in a DHCP request: its host name (option 12),
/// else its FQDN (option 81), in `options` (from the magic cookie on, as
/// many bytes as the program took). `None` without one, or where it is no
/// printable text.
pub fn dhcp_name(options: &[u8]) -> Option<String> {
    let rest = options.strip_prefix(&COOKIE)?;
    let mut host = None;
    let mut fqdn = None;
    let mut at = 0;
    while let Some(&code) = rest.get(at) {
        match code {
            0 => {
                at += 1;
                continue;
            }
            255 => break,
            _ => {}
        }
        let Some(&len) = rest.get(at + 1) else {
            break;
        };
        let Some(data) = rest.get(at + 2..at + 2 + usize::from(len)) else {
            break;
        };
        match code {
            12 => host = host.or(Some(data)),
            // Flags and two codes, then the name.
            81 if data.len() > 3 => fqdn = fqdn.or(Some((data[0], &data[3..]))),
            _ => {}
        }
        at += 2 + usize::from(len);
    }
    host.and_then(printable).or_else(|| {
        let (flags, name) = fqdn?;
        // The flag E: in the encoding of DNS (labels with their lengths).
        if flags & 0x04 == 0 {
            return printable(name);
        }
        let mut labels = Vec::new();
        let mut at = 0;
        while let Some(&len) = name.get(at) {
            if len == 0 {
                break;
            }
            labels.push(name.get(at + 1..at + 1 + usize::from(len))?);
            at += 1 + usize::from(len);
        }
        printable(&labels.join(&b'.'))
    })
}

/// `bytes` as a name: without the characters a terminal does not show as
/// they are ([`crate::text::shown_as_is`]: control characters, bidi
/// controls, invisible ones) and the zeros and dots at its end, at most 63
/// characters; `None` where nothing is left.
fn printable(bytes: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(bytes);
    let name: String = text
        .trim_end_matches(['\0', '.'])
        .trim()
        .chars()
        .filter(|&c| crate::text::shown_as_is(c))
        .take(63)
        .collect();
    (!name.is_empty()).then_some(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Options of a request: the cookie, the type, `more`, the end.
    fn options(more: &[&[u8]]) -> Vec<u8> {
        let mut out = COOKIE.to_vec();
        out.extend_from_slice(&[53, 1, 1, 0, 0]);
        for o in more {
            out.extend_from_slice(o);
        }
        out.push(255);
        out
    }

    #[test]
    fn the_name_comes_from_the_host_name_else_the_fqdn() {
        let host: &[u8] = &[12, 9, b'p', b'r', b'i', b'n', b't', b'e', b'r', b'-', b'3'];
        let fqdn_text: &[u8] = &[81, 10, 0, 0, 0, b'p', b'c', b'.', b'l', b'a', b'n', b'.'];
        let fqdn_dns: &[u8] = &[81, 11, 0x04, 0, 0, 2, b'p', b'c', 3, b'l', b'a', b'n', 0];
        assert_eq!(dhcp_name(&options(&[host])).as_deref(), Some("printer-3"));
        // Option 12 wins, wherever it is.
        assert_eq!(
            dhcp_name(&options(&[fqdn_text, host])).as_deref(),
            Some("printer-3")
        );
        assert_eq!(dhcp_name(&options(&[fqdn_text])).as_deref(), Some("pc.lan"));
        assert_eq!(dhcp_name(&options(&[fqdn_dns])).as_deref(), Some("pc.lan"));
        // Zeros at its end, control characters: gone; nothing left: none.
        assert_eq!(
            dhcp_name(&options(&[&[12, 5, b'a', 7, b'b', 0, 0]])).as_deref(),
            Some("ab")
        );
        assert_eq!(dhcp_name(&options(&[&[12, 2, 0, 0]])), None);
        // Nor what reorders the line or hides (U+202E, U+200B).
        let name = "pc\u{202e}gpj.\u{200b}exe".as_bytes();
        let mut option = vec![12, u8::try_from(name.len()).unwrap()];
        option.extend_from_slice(name);
        assert_eq!(
            dhcp_name(&options(&[&option])).as_deref(),
            Some("pcgpj.exe")
        );
        assert_eq!(dhcp_name(&options(&[])), None);
        // What the program cut off: the options up to there.
        let mut cut = options(&[host, &[60, 40, b'x']]);
        cut.truncate(cut.len() - 3);
        assert_eq!(dhcp_name(&cut).as_deref(), Some("printer-3"));
        let mut cut = options(&[host]);
        cut.truncate(cut.len() - 4);
        assert_eq!(dhcp_name(&cut), None);
        // No cookie, no DHCP.
        assert_eq!(dhcp_name(&options(&[host])[4..]), None);
    }

    #[test]
    fn entries_of_the_maps_are_read_back() {
        let mut key = [0u8; 24];
        key[10..16].copy_from_slice(&[0xff, 0xff, 10, 20, 0, 7]);
        key[16..18].copy_from_slice(&20u16.to_ne_bytes());
        key[20..].copy_from_slice(&7u32.to_ne_bytes());
        let mut value = [0u8; 16];
        value[..6].copy_from_slice(&[2, 0, 0, 0, 0, 7]);
        value[8..].copy_from_slice(&1_000_000_000u64.to_ne_bytes());
        let n = Neighbour::from_entry(&key, &value, 3_000_000_000).unwrap();
        assert_eq!(
            n,
            Neighbour {
                ifindex: 7,
                vid: 20,
                ip: "10.20.0.7".parse().unwrap(),
                mac: [2, 0, 0, 0, 0, 7],
                age: Duration::from_secs(2),
            }
        );
        assert_eq!(Neighbour::from_entry(&key[..20], &value, 0), None);
        let mut key = [0u8; 16];
        key[..6].copy_from_slice(&[2, 0, 0, 0, 0, 7]);
        key[6..8].copy_from_slice(&30u16.to_ne_bytes());
        key[8..12].copy_from_slice(&9u32.to_ne_bytes());
        let opts = options(&[&[12, 3, b'c', b'a', b'm']]);
        let mut value = vec![0u8; 16 + DHCP_OPTIONS_MAX as usize];
        value[8..12].copy_from_slice(&u32::try_from(opts.len()).unwrap().to_ne_bytes());
        value[16..16 + opts.len()].copy_from_slice(&opts);
        let r = DhcpRequest::from_entry(&key, &value, 5).unwrap();
        assert_eq!(
            (r.ifindex, r.vid, r.mac, r.name.as_deref()),
            (9, 30, [2, 0, 0, 0, 0, 7], Some("cam"))
        );
    }

    /// The tests that need a real kernel (see the tests of
    /// [`crate::sys::frag`]).
    mod in_kernel {
        use std::collections::BTreeMap;
        use std::os::fd::{AsRawFd as _, OwnedFd};

        use super::*;
        use crate::fwcheck::ask;
        use crate::sys::bpf::{Map, SKB_CHANGE_TYPE, restricted, test_run_from};
        use crate::sys::hook::{
            DHCP_KEY_SIZE, DHCP_MAP, DHCP_MAP_SIZE, DHCP_SCRATCH_MAP, DHCP_VALUE_SIZE, HookSpec,
            NEIGH_KEY_SIZE, NEIGH_MAP, NEIGH_MAP_SIZE, NEIGH_VALUE_SIZE,
        };
        use crate::sys::hookgen;
        use crate::sys::tc::Direction;

        const PASS: u32 = TC_ACT_UNSPEC as u32;
        const DEVICE: [u8; 6] = [2, 0, 0, 0, 0x0d, 1];
        const OTHER: [u8; 6] = [2, 0, 0, 0, 0x0d, 2];
        const THIRD: [u8; 6] = [2, 0, 0, 0, 0x0d, 3];

        struct Maps {
            neigh: Map,
            dhcp: Map,
            scratch: Map,
        }

        impl Maps {
            fn new() -> Self {
                restricted(|| Self {
                    neigh: Map::lru_hash(
                        NEIGH_MAP,
                        NEIGH_KEY_SIZE,
                        NEIGH_VALUE_SIZE,
                        NEIGH_MAP_SIZE,
                    )
                    .unwrap(),
                    dhcp: Map::lru_hash(DHCP_MAP, DHCP_KEY_SIZE, DHCP_VALUE_SIZE, DHCP_MAP_SIZE)
                        .unwrap(),
                    scratch: Map::percpu_array(DHCP_SCRATCH_MAP, DHCP_VALUE_SIZE, 1).unwrap(),
                })
            }

            /// The addresses learned: (VLAN, address) → MAC.
            fn addresses(&self) -> BTreeMap<(u16, IpAddr), [u8; 6]> {
                self.neigh
                    .entries()
                    .unwrap()
                    .iter()
                    .filter_map(|(k, v)| Neighbour::from_entry(k, v, u64::MAX))
                    .map(|n| ((n.vid, n.ip), n.mac))
                    .collect()
            }

            /// The requests learned: (VLAN, MAC) → name.
            fn requests(&self) -> BTreeMap<(u16, [u8; 6]), Option<String>> {
                self.dhcp
                    .entries()
                    .unwrap()
                    .iter()
                    .filter_map(|(k, v)| DhcpRequest::from_entry(k, v, u64::MAX))
                    .map(|r| ((r.vid, r.mac), r.name))
                    .collect()
            }
        }

        /// The program of a trunk port with the PVID 30, the frame tagged
        /// first (`tag`: its TCI, in the metadata as the receive path
        /// leaves it; protocol 802.1Q, or 802.1ad where `ad`) and, where
        /// `broadcast`, a broadcast (as a device of Ethernet takes a frame
        /// to all ones; a test run takes the loopback, whose broadcast
        /// address is zeros: a multicast there), with only the capabilities
        /// of the service, in the variant `access`.
        fn load(maps: &Maps, tag: Option<(bool, u16)>, broadcast: bool, access: Access) -> OwnedFd {
            let spec = HookSpec {
                neigh: Some(Neigh {
                    untagged_vid: Some(30),
                    claims: None,
                }),
                access,
                ..HookSpec::new(Direction::Ingress)
            };
            let mut a = Asm::default();
            a.mov(R6, R1);
            if let Some((ad, tci)) = tag {
                a.movi(R2, be16(if ad { 0x88a8 } else { 0x8100 }));
                a.movi(R3, i32::from(tci));
                a.call(SKB_VLAN_PUSH);
                a.mov(R1, R6);
            }
            if broadcast {
                a.movi(R2, PACKET_BROADCAST);
                a.call(SKB_CHANGE_TYPE);
                a.mov(R1, R6);
            }
            let mut insns = a.finish().unwrap();
            insns.extend(hookgen::program(&spec));
            set_maps(
                &mut insns,
                &[
                    (MAP_NEIGH, maps.neigh.fd().as_raw_fd()),
                    (MAP_DHCP_SEEN, maps.dhcp.fd().as_raw_fd()),
                    (MAP_DHCP_SCRATCH, maps.scratch.fd().as_raw_fd()),
                ],
            )
            .unwrap();
            restricted(|| crate::sys::bpf::load(&insns, "test_neigh"))
                .unwrap_or_else(|e| panic!("{e}"))
        }

        fn eth(to: [u8; 6], from: [u8; 6], ethertype: u16) -> Vec<u8> {
            [&to[..], &from[..], &ethertype.to_be_bytes()].concat()
        }

        fn arp(from: [u8; 6], sender: [u8; 4], op: u8) -> Vec<u8> {
            let mut f = eth([0xff; 6], from, 0x0806);
            f.extend_from_slice(&[0, 1, 8, 0, 6, 4, 0, op]);
            f.extend_from_slice(&from);
            f.extend_from_slice(&sender);
            f.extend_from_slice(&[0; 6]);
            f.extend_from_slice(&[10, 20, 0, 254]);
            f
        }

        fn nd(to: [u8; 6], from: [u8; 6], saddr: Ipv6Addr, kind: u8) -> Vec<u8> {
            let mut f = eth(to, from, 0x86dd);
            f.extend_from_slice(&[0x60, 0, 0, 0, 0, 24, 58, 255]);
            f.extend_from_slice(&saddr.octets());
            f.extend_from_slice(&Ipv6Addr::new(0xff02, 0, 0, 0, 0, 1, 0xff00, 1).octets());
            f.extend_from_slice(&[kind, 0, 0, 0]);
            f.resize(f.len() + 20, 0);
            f
        }

        /// A DHCP discover from `mac` with the host name `name`, padded
        /// to `pad` bytes of BOOTP; to everyone (`to` all ones) or not.
        fn discover(to: [u8; 6], mac: [u8; 6], name: &str, pad: usize) -> Vec<u8> {
            let mut bootp = vec![1, 1, 6, 0, 1, 2, 3, 4];
            bootp.resize(28, 0);
            bootp.extend_from_slice(&mac);
            bootp.resize(236, 0);
            bootp.extend_from_slice(&COOKIE);
            bootp.extend_from_slice(&[53, 1, 1, 12, u8::try_from(name.len()).unwrap()]);
            bootp.extend_from_slice(name.as_bytes());
            bootp.push(255);
            if bootp.len() < pad {
                bootp.resize(pad, 0);
            }
            let udp_len = u16::try_from(8 + bootp.len()).unwrap();
            let mut f = eth(to, mac, 0x0800);
            f.extend_from_slice(&[0x45, 0]);
            f.extend_from_slice(&(20 + udp_len).to_be_bytes());
            f.extend_from_slice(&[0, 0, 0, 0, 64, 17, 0, 0, 0, 0, 0, 0, 255, 255, 255, 255]);
            f.extend_from_slice(&[0, 68, 0, 67]);
            f.extend_from_slice(&udp_len.to_be_bytes());
            f.extend_from_slice(&[0, 0]);
            f.extend(bootp);
            f
        }

        /// Frames of each kind into a trunk port (`BPF_PROG_TEST_RUN`, in
        /// both variants): every one passes as it was; ARP, neighbour discovery to a group and DHCP requests to
        /// everyone teach the address, the name, under the VLAN of the
        /// tag or the PVID; a probe, a question of a box without an address or
        /// in the name of a device,
        /// the duplicate address detection, a unicast advertisement, a request to a server, a tag of 802.1ad
        /// teach nothing. An address that counts is written again only for
        /// another MAC. A device whose frames come from another MAC than it
        /// names in ARP (a shared address) is learned under that of the frame.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn devices_are_learned_from_their_frames() {
            for access in Access::ALL {
                let maps = Maps::new();
                let send = |tag: Option<(bool, u16)>, frame: Vec<u8>| {
                    let prog = load(&maps, tag, frame[..6] == [0xff; 6], access);
                    assert_eq!(
                        test_run_from(&prog, &frame, 0).unwrap(),
                        (PASS, frame),
                        "{access:?}"
                    );
                };
                let q = |vid| Some((false, vid));
                let global: Ipv6Addr = "2001:db8:20::5".parse().unwrap();
                let solicited = [0x33, 0x33, 0xff, 0, 0, 5];
                send(None, arp(DEVICE, [10, 30, 0, 5], 1));
                send(q(20), arp(DEVICE, [10, 20, 0, 5], 2));
                send(q(20), arp(OTHER, [0, 0, 0, 0], 1));
                send(q(20), arp(OTHER, NOBODY.octets(), 1));
                let device = (DEVICE, [10, 20, 0, 5].into());
                let mut named = ask::question_for([10, 20, 0, 1].into(), THIRD, device, OTHER, 20);
                named.drain(12..16);
                assert_eq!(named[22..32], [&DEVICE[..], &[10, 20, 0, 5]].concat());
                send(q(20), named);
                for (address, op) in [(7, 1), (8, 2)] {
                    let mut shared = arp(DEVICE, [10, 20, 0, address], op);
                    shared[22..28].copy_from_slice(&[0, 0, 0x5e, 0, 1, 7]);
                    send(q(20), shared);
                }
                send(Some((true, 20)), arp(OTHER, [10, 20, 0, 9], 1));
                send(q(0x2000), arp(OTHER, [10, 30, 0, 9], 1));
                send(q(20), nd(solicited, DEVICE, global, 135));
                send(q(20), nd(solicited, OTHER, Ipv6Addr::UNSPECIFIED, 135));
                send(q(20), nd(DEVICE, OTHER, "fe80::9".parse().unwrap(), 136));
                send(q(20), nd(solicited, OTHER, "fe80::9".parse().unwrap(), 128));
                send(q(20), discover([0xff; 6], DEVICE, "printer-3", 300));
                send(None, discover([0xff; 6], OTHER, "a-very-long-name", 0));
                send(q(20), discover(DEVICE, OTHER, "unicast", 300));
                let v4 = |a, b, c, d| IpAddr::from([a, b, c, d]);
                assert_eq!(
                    maps.addresses(),
                    BTreeMap::from([
                        ((20, v4(10, 20, 0, 5)), DEVICE),
                        ((20, v4(10, 20, 0, 7)), DEVICE),
                        ((20, v4(10, 20, 0, 8)), DEVICE),
                        ((20, IpAddr::V6(global)), DEVICE),
                        ((30, v4(10, 30, 0, 5)), DEVICE),
                        ((30, v4(10, 30, 0, 9)), OTHER),
                    ]),
                    "{access:?}"
                );
                assert_eq!(
                    maps.requests(),
                    BTreeMap::from([
                        ((20, DEVICE), Some("printer-3".to_string())),
                        ((30, OTHER), Some("a-very-long-name".to_string())),
                    ]),
                    "{access:?}"
                );
                // Written again only for another MAC while it counts.
                let at = |maps: &Maps| -> Vec<u64> {
                    maps.neigh
                        .entries()
                        .unwrap()
                        .iter()
                        .map(|(_, v)| u64::from_ne_bytes(v[8..].try_into().unwrap()))
                        .collect()
                };
                let before = at(&maps);
                send(None, arp(DEVICE, [10, 30, 0, 5], 1));
                assert_eq!(at(&maps), before);
                send(None, arp(OTHER, [10, 30, 0, 5], 1));
                assert_eq!(maps.addresses()[&(30, v4(10, 30, 0, 5))], OTHER);
            }
        }

        /// The broadcast and multicast frames that come in are counted
        /// under the interface, of every kind, unicast ones (to this host
        /// or another) not (`BPF_PROG_TEST_RUN`, in both variants, with the
        /// capabilities of the service); without counting, none.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn broadcasts_and_multicasts_are_counted_as_they_come_in() {
            use crate::sys::hook::{COUNT_MAP, COUNT_MAP_SIZE, Count};
            for (access, count) in Access::ALL
                .into_iter()
                .flat_map(|a| [(a, true), (a, false)])
            {
                let maps = Maps::new();
                let counts =
                    restricted(|| Map::percpu_hash(COUNT_MAP, 8, 8, COUNT_MAP_SIZE)).unwrap();
                let spec = HookSpec {
                    neigh: Some(Neigh {
                        untagged_vid: Some(30),
                        claims: None,
                    }),
                    count,
                    access,
                    ..HookSpec::new(Direction::Ingress)
                };
                // As the loopback of a test run takes them: all ones is a
                // multicast there, zeros its own address; a broadcast as
                // an Ethernet device takes one.
                let run = |frame: Vec<u8>, kind: Option<i32>| {
                    let mut a = Asm::default();
                    a.mov(R6, R1);
                    if let Some(kind) = kind {
                        a.movi(R2, kind);
                        a.call(SKB_CHANGE_TYPE);
                        a.mov(R1, R6);
                    }
                    let mut insns = a.finish().unwrap();
                    insns.extend(hookgen::program(&spec));
                    set_maps(
                        &mut insns,
                        &[
                            (MAP_NEIGH, maps.neigh.fd().as_raw_fd()),
                            (MAP_DHCP_SEEN, maps.dhcp.fd().as_raw_fd()),
                            (MAP_DHCP_SCRATCH, maps.scratch.fd().as_raw_fd()),
                            (MAP_COUNTERS, counts.fd().as_raw_fd()),
                        ],
                    )
                    .unwrap();
                    let prog = restricted(|| crate::sys::bpf::load(&insns, "test_flood"))
                        .unwrap_or_else(|e| panic!("{e}"));
                    assert_eq!(
                        test_run_from(&prog, &frame, 0).unwrap(),
                        (PASS, frame),
                        "{access:?}"
                    );
                };
                let ip = |to: [u8; 6]| {
                    let mut f = eth(to, DEVICE, 0x0800);
                    f.resize(60, 0);
                    f
                };
                run(arp(DEVICE, [10, 30, 0, 5], 1), Some(PACKET_BROADCAST));
                run(ip([0xff; 6]), None);
                run(ip([1, 0, 0x5e, 0, 0, 0xfb]), None);
                run(ip([0x33, 0x33, 0, 0, 0, 1]), None);
                run(ip([2, 0, 0, 0, 0x0d, 9]), None);
                run(ip([0; 6]), None);
                run(ip([2, 0, 0, 0, 0x0d, 9]), Some(PACKET_HOST));
                let flood: u64 = counts
                    .entries()
                    .unwrap()
                    .into_iter()
                    .filter(|(key, _)| {
                        let key = u64::from_ne_bytes(key[..].try_into().unwrap());
                        Count::from_u32(u32::try_from(key >> 32).unwrap()) == Some(Count::Flood)
                    })
                    .flat_map(|(_, values)| {
                        values
                            .chunks(8)
                            .map(|v| u64::from_ne_bytes(v.try_into().unwrap()))
                            .collect::<Vec<_>>()
                    })
                    .sum();
                assert_eq!(
                    flood,
                    if count { 4 } else { 0 },
                    "{access:?}, count {count}"
                );
            }
        }
    }
}
