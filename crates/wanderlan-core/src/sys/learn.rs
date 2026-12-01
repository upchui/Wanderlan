//! Where the clients behind NAT are, learned in eBPF.
//!
//! A client behind NAT sends its tunnel packets from a port the NAT
//! chooses; to answer, its server needs that address and port. Every few
//! seconds the client sends a keepalive frame through its tunnel (untagged,
//! Ethernet type `0x88b5`, see [`crate::nat`]). This block ([`emit`]) of the
//! program on the incoming frames of every uplink ([`super::hook`]) puts
//! the source address and port of such a packet, with its tunnel port and
//! VNI, into the map of the daemon ([`super::hook::LEARN_MAP`], an LRU
//! hash: key [`super::hook::LearnKey`], value the time,
//! `bpf_ktime_get_ns`). The daemon reads the map and deletes what it no
//! longer needs.
//!
//! It does what the rules of older versions did (table `ip wanderlan`,
//! prerouting, priority -300): `udp dport P @th,224,16 0x88b5 jump
//! wl-learn`, then per client `udp dport P @th,64,8 0x08 @th,96,24 <VNI>
//! update @ep-<client> { ip saddr . udp sport }`, as the kernel evaluates
//! them (`nft_set_pktinfo_ipv4`, `nft_payload_eval`) on what `ip_rcv_core`
//! lets through to prerouting. A packet is learned where:
//!
//! * the frame is IPv4 (`__sk_buff.protocol`), not for another host
//!   (`pkt_type` not `PACKET_OTHERHOST`) and has no VLAN tag in its
//!   metadata other than one of VLAN 0 (the receive path hands a frame of
//!   another VLAN to a VLAN interface, whose own program sees it, or drops
//!   it as for another host);
//! * the header is valid as `ip_rcv_core` checks it: version 4, at least
//!   20 bytes, its checksum right, the length of the packet not below the
//!   header and within the frame (the frame is cut to it there);
//! * it is no later fragment, and UDP, to one of the tunnel ports;
//! * the packet holds the bytes the rules read (8 of UDP, 8 of VXLAN, 14 of
//!   the inner Ethernet header): the flags of VXLAN are `0x08`, the VNI (24
//!   bits; the byte after it does not count) is one of the clients of that
//!   port, the inner Ethernet type that of the keepalives.
//!
//! On an uplink of IP without Ethernet (`Learn::l3`: WireGuard, PPP) the
//! packet starts at offset 0, else at 14. The block never drops a frame,
//! nor writes one; where a helper fails, nothing is learned.
//!
//! Where it differs, harmless (no keepalive is large enough for fragments):
//! where connection tracking puts fragments together before prerouting, a
//! keepalive in fragments counted once whole (here its first fragment
//! counts); on 5.15 before a later stable release nftables read a later
//! fragment as if it began with UDP (no such fragment starts with the
//! headers of a keepalive); a frame longer than 150 bytes is not looked at
//! (a keepalive padded beyond that on the way would be missed; no NAT is
//! known to pad).
//!
//! It runs on every frame of the uplink, so it starts with what costs
//! least: a frame that is no IPv4 leaves after two instructions, one longer
//! than a keepalive can be (150 bytes: Ethernet, IPv4 with 40 bytes of
//! options, UDP, VXLAN and the keepalive frame of 60 bytes) after four; a
//! shorter IPv4 one costs one `bpf_skb_load_bytes` of its headers (IP, UDP,
//! VXLAN, the inner Ethernet header) and leaves after its destination port
//! (15 instructions in all for one tunnel port). Only a packet to a tunnel port
//! is looked at further, the header checksum and the map last. IP options
//! cost a second load (and a third for more than 28 bytes of them): their
//! words count for the checksum, and UDP starts after them. The direct
//! variant (see [`super::hookgen`]) reads the headers in the frame (r5
//! points to them); behind IP options it loads them onto the stack as the
//! helper variant does.
//!
//! The map is in the code as a placeholder: [`super::hookgen::load`] puts
//! the daemon's in. The program, and so its hash, is the same for every
//! daemon, which finds its program by that hash after a restart.

use std::collections::BTreeSet;

use super::bpf::*;
use super::hook::Learn;

/// The Ethernet header in front of the IP header (an uplink with one).
const ETH: i32 = 14;
/// The IPv4 header without options.
const IP: i32 = 20;
/// What the rules read after the IP header: UDP (8 bytes), VXLAN (8), the
/// inner Ethernet header (14).
const TAIL: i32 = 30;
const PROTO_UDP: i32 = 17;
/// The flags of a VXLAN header: the VNI is valid.
const VXLAN_FLAGS: i32 = 0x08;
/// The Ethernet type of the keepalives ([`crate::nat`]).
const KEEPALIVE: u16 = 0x88b5;
/// `skb->pkt_type` of a frame for another host.
const PACKET_OTHERHOST: i32 = 3;
/// The longest frame a keepalive comes in: Ethernet, IPv4 with the most
/// options (60 bytes), UDP and VXLAN, the keepalive frame. A longer one is
/// not looked at.
const LONGEST: i32 = ETH + 60 + 8 + 8 + crate::nat::KEEPALIVE_LEN as i32;

// The stack, at its bottom (every field aligned to its size). The key and
// the value are written with stores of 8 bytes (spills of a register, see
// `st8` in [`super::frag`]) and then only read, by the map's helper.
/// The key of the map (12 bytes in two slots).
const S_KEY: i16 = -512;
/// The value: the time.
const S_VAL: i16 = -496;
/// The IP header without options and what follows it (`IP + TAIL` bytes;
/// behind IP options the UDP header and the rest are loaded to `+ IP`).
const S_HDR: i16 = -488;
/// Bytes 48 to 60 of an IP header with more than 28 bytes of options.
const S_X: i16 = -432;
// Where the fields are in `S_HDR` (UDP at `IP`).
const TOT_LEN: i16 = 2;
const FRAG: i16 = 6;
const PROTOCOL: i16 = 9;
const SADDR: i16 = 12;
const SPORT: i16 = 20;
const DPORT: i16 = 22;
const VX_FLAGS: i16 = 28;
const VNI: i16 = 32;
const INNER_TYPE: i16 = 48;

/// A 16-bit value as `__sk_buff` and the frame hold it.
fn be16(v: u16) -> i32 {
    i32::from(v.to_be())
}

/// `vnis` as sorted ranges, consecutive ones joined (a VNI has 24 bits:
/// larger ones left out).
fn ranges(vnis: &BTreeSet<u32>) -> Vec<(i32, i32)> {
    let mut out: Vec<(i32, i32)> = Vec::new();
    for vni in vnis.iter().filter_map(|v| i32::try_from(*v).ok()) {
        if vni > 0x00ff_ffff {
            break;
        }
        match out.last_mut() {
            Some((_, last)) if vni == *last + 1 => *last = vni,
            _ => out.push((vni, vni)),
        }
    }
    out
}

/// Loads `len` bytes of the frame, at the offset in r2, onto the stack at
/// `to`; on to `failed` where the frame is shorter.
fn load(a: &mut Asm, to: i16, len: i32, failed: Label) {
    a.mov(R1, R6);
    a.mov(R3, R10);
    a.alui(ADD, R3, i32::from(to));
    a.movi(R4, len);
    a.call(SKB_LOAD_BYTES);
    a.jmpi(JNE, R0, 0, failed);
}

/// On to `hit` where the port in `reg` (as on the wire) is one of `ports`
/// (as on the wire, sorted), else to `miss`. `hit` follows right after.
fn port_of(a: &mut Asm, reg: u8, ports: &[i32], hit: Label, miss: Label) {
    if let [port] = ports {
        a.jmpi(JNE, reg, *port, miss);
    } else {
        let ranges: Vec<(i32, i32, Label)> = ports.iter().map(|&p| (p, p, hit)).collect();
        a.tree(reg, &ranges, miss);
    }
}

/// The block that learns the keepalives `learn` asks for, r6 the skb: on
/// to `next` with the frame as it was, learned or not. Nothing is left in
/// the registers.
pub(super) fn emit(a: &mut Asm, access: Access, learn: &Learn, next: Label) {
    // Per port (as on the wire, sorted) the ranges of its VNIs.
    let mut by_port: Vec<(i32, Vec<(i32, i32)>)> = learn
        .ports
        .iter()
        .map(|(port, vnis)| (be16(*port), ranges(vnis)))
        .filter(|(_, vnis)| !vnis.is_empty())
        .collect();
    if by_port.is_empty() {
        return;
    }
    by_port.sort_unstable();
    let ports: Vec<i32> = by_port.iter().map(|(port, _)| *port).collect();
    let off = if learn.l3 { 0 } else { ETH };
    let options = a.label();
    let fast = a.label();
    let words = a.label();
    let candidate = a.label();
    let untagged = a.label();
    let learned = a.label();

    // IPv4: its headers onto the stack (a frame shorter than that holds no
    // keepalive). Without options, on unless to a tunnel port.
    a.ldx(Size::W, R2, R6, SKB_PROTOCOL);
    a.jmpi(JNE, R2, be16(0x0800), next);
    a.ldx(Size::W, R2, R6, SKB_LEN);
    a.jmpi(JGT, R2, LONGEST, next);
    let h = read(a, access, (off, IP + TAIL), S_HDR, R5, next);
    h.ldx(a, Size::B, R2, 0);
    a.jmpi(JNE, R2, 0x45, options);
    h.ldx(a, Size::H, R2, DPORT);
    port_of(a, R2, &ports, fast, next);
    // r8: the length of the header; r9: the sum of its options.
    a.bind(fast);
    a.movi(R8, IP);
    a.movi(R9, 0);
    a.ja(candidate);

    // IP options (version 4, a header longer than 20 bytes, UDP): the
    // sum of their words for the checksum, then UDP and the rest where they
    // are.
    a.bind(options);
    if access == Access::Direct {
        // (The offsets vary: all of it from the stack, as with the helper.)
        load_bytes(a, off, IP + TAIL, S_HDR, next);
        a.ldx(Size::B, R2, R10, S_HDR);
    }
    a.mov(R8, R2);
    a.alui(RSH, R2, 4);
    a.jmpi(JNE, R2, 4, next);
    a.alui(AND, R8, 0x0f);
    a.jmpi(JLT, R8, 5, next);
    a.alui(LSH, R8, 2);
    a.ldx(Size::B, R2, R10, S_HDR + PROTOCOL);
    a.jmpi(JNE, R2, PROTO_UDP, next);
    a.movi(R9, 0);
    for word in 5..15i16 {
        if word > 5 {
            a.jmpi(JLE, R8, i32::from(4 * word), words);
        }
        let at = if word < 12 {
            S_HDR + 4 * word
        } else {
            if word == 12 {
                a.movi(R2, off + 48);
                load(a, S_X, 12, next);
            }
            S_X + 4 * (word - 12)
        };
        a.ldx(Size::W, R2, R10, at);
        a.alu(ADD, R9, R2);
    }
    a.bind(words);
    a.mov(R2, R8);
    a.alui(ADD, R2, off);
    load(a, S_HDR + SPORT, TAIL, next);
    h.now_on_stack(a, S_HDR);
    a.ldx(Size::H, R2, R10, S_HDR + DPORT);
    port_of(a, R2, &ports, candidate, next);

    // To a tunnel port: UDP, a keepalive's VXLAN header and inner Ethernet
    // type, no later fragment.
    a.bind(candidate);
    h.ldx(a, Size::B, R2, PROTOCOL);
    a.jmpi(JNE, R2, PROTO_UDP, next);
    h.ldx(a, Size::B, R2, VX_FLAGS);
    a.jmpi(JNE, R2, VXLAN_FLAGS, next);
    h.ldx(a, Size::H, R2, INNER_TYPE);
    a.jmpi(JNE, R2, be16(KEEPALIVE), next);
    // (The offset: the low 5 bits of the first byte, the second.)
    h.ldx(a, Size::H, R2, FRAG);
    a.alui(AND, R2, 0xff1f);
    a.jmpi(JNE, R2, 0, next);
    // What the receive path lets through to IP.
    a.ldx(Size::W, R2, R6, SKB_PKT_TYPE);
    a.jmpi(JEQ, R2, PACKET_OTHERHOST, next);
    a.ldx(Size::W, R2, R6, SKB_VLAN_PRESENT);
    a.jmpi(JEQ, R2, 0, untagged);
    a.ldx(Size::W, R2, R6, SKB_VLAN_TCI);
    a.alui(AND, R2, 0x0fff);
    a.jmpi(JNE, R2, 0, next);
    a.bind(untagged);
    // The length of the packet: what the rules read in it, within the
    // frame.
    h.ldx(a, Size::H, R3, TOT_LEN);
    a.swap16(R3);
    a.mov(R2, R8);
    a.alui(ADD, R2, TAIL);
    a.jmp(JGT, R2, R3, next);
    a.alui(ADD, R3, off);
    a.ldx(Size::W, R2, R6, SKB_LEN);
    a.jmp(JGT, R3, R2, next);
    // The header checksum: the words of 32 bits (of the frame's byte
    // order: the sum is that of the 16-bit words, folded, in that order),
    // folded to 16 bits; right if all ones.
    for word in 0..5i16 {
        h.ldx(a, Size::W, R2, 4 * word);
        a.alu(ADD, R9, R2);
    }
    for _ in 0..2 {
        a.mov(R2, R9);
        a.alui(RSH, R2, 32);
        a.zext32(R9);
        a.alu(ADD, R9, R2);
    }
    for _ in 0..2 {
        a.mov(R2, R9);
        a.alui(RSH, R2, 16);
        a.alui(AND, R9, 0xffff);
        a.alu(ADD, R9, R2);
    }
    a.jmpi(JNE, R9, 0xffff, next);
    // r7: the VNI; one of the clients of the port.
    h.ldx(a, Size::W, R7, VNI);
    a.swap32(R7);
    a.alui(RSH, R7, 8);
    let vnis = |a: &mut Asm, ranges: &[(i32, i32)]| {
        let ranges: Vec<(i32, i32, Label)> = ranges
            .iter()
            .map(|&(from, to)| (from, to, learned))
            .collect();
        a.tree(R7, &ranges, next);
    };
    if let [(_, only)] = by_port.as_slice() {
        vnis(a, only);
    } else {
        let leaves: Vec<(i32, i32, Label)> = ports.iter().map(|&p| (p, p, a.label())).collect();
        h.ldx(a, Size::H, R2, DPORT);
        a.tree(R2, &leaves, next);
        for ((_, _, leaf), (_, ranges)) in leaves.iter().zip(&by_port) {
            a.bind(*leaf);
            vnis(a, ranges);
        }
    }

    // The key (source address, source port, tunnel port as on the wire;
    // the VNI) and the time into the map.
    a.bind(learned);
    h.ldx(a, Size::W, R2, SADDR);
    h.ldx(a, Size::W, R3, SPORT);
    a.alui(LSH, R3, 32);
    a.alu(OR, R2, R3);
    a.stx(Size::DW, R10, S_KEY, R2);
    a.stx(Size::DW, R10, S_KEY + 8, R7);
    a.call(KTIME_GET_NS);
    a.stx(Size::DW, R10, S_VAL, R0);
    a.ld_map_fd(R1, 0);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(S_KEY));
    a.mov(R3, R10);
    a.alui(ADD, R3, i32::from(S_VAL));
    a.movi(R4, 0);
    a.call(MAP_UPDATE_ELEM);
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::sys::hook::{HookSpec, LearnKey};
    use crate::sys::hookgen;
    use crate::sys::tc::Direction;

    const PORT: u16 = 51822;
    const OTHER_PORT: u16 = 51900;
    const VNI_A: u32 = 0x12_3456;
    const SRC: [u8; 4] = [192, 0, 2, 7];
    const NAT_PORT: u16 = 40001;

    /// Learning on the tunnel ports PORT (VNI_A and three more) and
    /// OTHER_PORT (VNI_A and 1000 to 1100).
    fn learn(l3: bool) -> Learn {
        let mut ports = BTreeMap::new();
        ports.insert(PORT, [VNI_A, 7, 8, 9].into());
        ports.insert(OTHER_PORT, (1000..=1100).chain([VNI_A]).collect());
        Learn { l3, ports }
    }

    fn spec(l3: bool) -> HookSpec {
        HookSpec {
            learn: Some(learn(l3)),
            ..HookSpec::new(Direction::Ingress)
        }
    }

    /// The key of a keepalive from SRC and NAT_PORT.
    fn key(dport: u16, vni: u32) -> Vec<u8> {
        let key = LearnKey {
            saddr: SRC,
            sport: NAT_PORT.to_be_bytes(),
            dport: dport.to_be_bytes(),
            vni,
        };
        [
            &key.saddr[..],
            &key.sport,
            &key.dport,
            &key.vni.to_ne_bytes(),
        ]
        .concat()
    }

    /// The ones' complement of the ones' complement sum.
    fn checksum(data: &[u8]) -> u16 {
        let mut sum: u32 = data
            .chunks(2)
            .map(|c| u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)])))
            .sum();
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    /// A tunnel packet from SRC and NAT_PORT, as a client behind NAT sends
    /// it (and the NAT rewrites it).
    #[derive(Debug, Clone)]
    struct Packet {
        /// The destination MAC address (00…: this host in a test run).
        to: [u8; 6],
        /// The tunnel port, the VXLAN flags, the VNI and the byte after it,
        /// the inner Ethernet type.
        port: u16,
        flags: u8,
        vni: u32,
        reserved: u8,
        inner: u16,
        /// IP: options, flags and fragment offset, protocol; the checksum
        /// made wrong; the length of the packet changed by this much.
        options: Vec<u8>,
        frag: u16,
        protocol: u8,
        bad_checksum: bool,
        tot_len: i32,
        /// Bytes after the packet (padding of the frame).
        padding: usize,
    }

    impl Default for Packet {
        fn default() -> Self {
            Self {
                to: [0; 6],
                port: PORT,
                flags: 0x08,
                vni: VNI_A,
                reserved: 0,
                inner: KEEPALIVE,
                options: Vec::new(),
                frag: 0,
                protocol: 17,
                bad_checksum: false,
                tot_len: 0,
                padding: 0,
            }
        }
    }

    impl Packet {
        /// The IP packet (and its padding).
        fn ip(&self) -> Vec<u8> {
            let mut inner = vec![0x02, 0x77, 0x6c, 0, 0, 1, 2, 0, 0, 0, 0x0c, 1];
            inner.extend_from_slice(&self.inner.to_be_bytes());
            inner.extend_from_slice(b"WLKA");
            inner.resize(60, 0);
            let mut udp = Vec::new();
            udp.extend_from_slice(&NAT_PORT.to_be_bytes());
            udp.extend_from_slice(&self.port.to_be_bytes());
            udp.extend_from_slice(&u16::try_from(16 + inner.len()).unwrap().to_be_bytes());
            udp.extend_from_slice(&[0, 0, self.flags, 0, 0, 0]);
            udp.extend_from_slice(&(self.vni << 8 | u32::from(self.reserved)).to_be_bytes());
            udp.extend(inner);
            let header = 20 + self.options.len();
            let len = i32::try_from(header + udp.len()).unwrap() + self.tot_len;
            let mut ip = vec![0x40 | u8::try_from(header / 4).unwrap(), 0];
            ip.extend_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
            ip.extend_from_slice(&[0x12, 0x34]);
            ip.extend_from_slice(&self.frag.to_be_bytes());
            ip.extend_from_slice(&[64, self.protocol, 0, 0]);
            ip.extend_from_slice(&SRC);
            ip.extend_from_slice(&[198, 51, 100, 1]);
            ip.extend_from_slice(&self.options);
            let sum = checksum(&ip) ^ u16::from(self.bad_checksum);
            ip[10..12].copy_from_slice(&sum.to_be_bytes());
            ip.extend(udp);
            ip.resize(ip.len() + self.padding, 0);
            ip
        }

        /// The Ethernet frame.
        fn frame(&self) -> Vec<u8> {
            let mut f = self.to.to_vec();
            f.extend_from_slice(&[2, 0, 0, 0, 0x0c, 2, 8, 0]);
            f.extend(self.ip());
            f
        }
    }

    /// A frame, the VLAN ID of the tag in its metadata, and what is
    /// learned from it.
    struct Case {
        what: &'static str,
        frame: Vec<u8>,
        vid: Option<u16>,
        learned: Option<Vec<u8>>,
    }

    fn cases() -> Vec<Case> {
        let keepalive = Packet::default();
        let learned = Some(key(PORT, VNI_A));
        let case = |what, packet: Packet, learned: Option<Vec<u8>>| Case {
            what,
            frame: packet.frame(),
            vid: None,
            learned,
        };
        let mut arp = keepalive.frame();
        arp[12..14].copy_from_slice(&[8, 6]);
        let mut short = keepalive.frame();
        short[14] = 0x44;
        let mut v6 = keepalive.frame();
        v6[14] = 0x65;
        vec![
            case("a keepalive", keepalive.clone(), learned.clone()),
            case(
                "to the other port",
                Packet {
                    port: OTHER_PORT,
                    vni: 1050,
                    ..keepalive.clone()
                },
                Some(key(OTHER_PORT, 1050)),
            ),
            case(
                "a VNI of the other port",
                Packet {
                    vni: 1050,
                    ..keepalive.clone()
                },
                None,
            ),
            case(
                "another VNI",
                Packet {
                    vni: 10,
                    ..keepalive.clone()
                },
                None,
            ),
            case(
                "another port",
                Packet {
                    port: PORT + 1,
                    ..keepalive.clone()
                },
                None,
            ),
            case(
                "other VXLAN flags",
                Packet {
                    flags: 0x0c,
                    ..keepalive.clone()
                },
                None,
            ),
            case(
                "a data frame",
                Packet {
                    inner: 0x8100,
                    ..keepalive.clone()
                },
                None,
            ),
            case(
                "the byte after the VNI",
                Packet {
                    reserved: 0x5a,
                    ..keepalive.clone()
                },
                learned.clone(),
            ),
            case(
                "a wrong header checksum",
                Packet {
                    bad_checksum: true,
                    ..keepalive.clone()
                },
                None,
            ),
            case(
                "for another host",
                Packet {
                    to: [2, 0, 0, 0, 0x0c, 9],
                    ..keepalive.clone()
                },
                None,
            ),
            case(
                "broadcast",
                Packet {
                    to: [0xff; 6],
                    ..keepalive.clone()
                },
                learned.clone(),
            ),
            case(
                "a first fragment",
                Packet {
                    frag: 0x2000,
                    ..keepalive.clone()
                },
                learned.clone(),
            ),
            case(
                "a later fragment",
                Packet {
                    frag: 0x2000 | 185,
                    ..keepalive.clone()
                },
                None,
            ),
            case(
                "TCP",
                Packet {
                    protocol: 6,
                    ..keepalive.clone()
                },
                None,
            ),
            case(
                "IP options",
                Packet {
                    options: vec![1, 1, 1, 0],
                    ..keepalive.clone()
                },
                learned.clone(),
            ),
            case(
                "32 bytes of IP options",
                Packet {
                    options: [&[1u8; 31][..], &[0]].concat(),
                    ..keepalive.clone()
                },
                learned.clone(),
            ),
            case(
                "40 bytes of IP options",
                Packet {
                    options: [&[1u8; 39][..], &[0]].concat(),
                    ..keepalive.clone()
                },
                learned.clone(),
            ),
            case(
                "options and a wrong checksum",
                Packet {
                    options: [&[1u8; 39][..], &[0]].concat(),
                    bad_checksum: true,
                    ..keepalive.clone()
                },
                None,
            ),
            case(
                "the packet longer than the frame",
                Packet {
                    tot_len: 1,
                    ..keepalive.clone()
                },
                None,
            ),
            case(
                "the packet ends before the inner Ethernet type",
                Packet {
                    tot_len: -(60 - 13),
                    ..keepalive.clone()
                },
                None,
            ),
            case(
                "it ends with the inner Ethernet type",
                Packet {
                    tot_len: -(60 - 14),
                    ..keepalive.clone()
                },
                learned.clone(),
            ),
            case(
                "padding after the packet",
                Packet {
                    padding: 10,
                    ..keepalive.clone()
                },
                learned.clone(),
            ),
            case(
                "longer than a keepalive can be",
                Packet {
                    padding: 151 - 110,
                    ..keepalive.clone()
                },
                None,
            ),
            Case {
                what: "a header of 16 bytes",
                frame: short,
                vid: None,
                learned: None,
            },
            Case {
                what: "version 6 in the header",
                frame: v6,
                vid: None,
                learned: None,
            },
            Case {
                what: "ARP",
                frame: arp,
                vid: None,
                learned: None,
            },
            Case {
                what: "a tag of VLAN 30",
                frame: keepalive.frame(),
                vid: Some(30),
                learned: None,
            },
            Case {
                what: "a tag of VLAN 0",
                frame: keepalive.frame(),
                vid: Some(0),
                learned: learned.clone(),
            },
        ]
    }

    /// What a run of [`run`] took and did.
    #[derive(Debug, PartialEq, Eq)]
    struct Ran {
        insns: usize,
        loads: usize,
        /// The key put into the map.
        learned: Option<Vec<u8>>,
        ret: i32,
    }

    /// The `__sk_buff` of a frame: its protocol, whom it is for, the VLAN
    /// ID of a tag in its metadata.
    struct Skb {
        protocol: u16,
        pkt_type: u32,
        vid: Option<u16>,
    }

    /// The fields as the kernel sets them for an Ethernet frame (a test
    /// run: for this host if its destination is 00…).
    fn skb(frame: &[u8], vid: Option<u16>) -> Skb {
        let pkt_type = match frame[0] {
            _ if frame[..6] == [0; 6] => 0,
            first if first & 1 == 1 => 1,
            _ => 3,
        };
        Skb {
            protocol: u16::from_be_bytes([frame[12], frame[13]]),
            pkt_type,
            vid,
        }
    }

    /// Runs the program `insns` on `frame`: what it took, the key it put
    /// into the map. Helpers: `bpf_skb_load_bytes`, `bpf_ktime_get_ns` and
    /// `bpf_map_update_elem`; the frame cannot be read otherwise.
    fn run(insns: &[Insn], frame: &[u8], s: &Skb) -> Ran {
        const CTX: u64 = 1 << 40;
        const STACK: u64 = 3 << 40;
        const MAP: u64 = 5 << 40;
        let mut stack = [0u8; 512];
        let mut r = [0u64; 11];
        r[1] = CTX;
        r[10] = STACK;
        let (mut pc, mut n, mut loads, mut learned) = (0usize, 0usize, 0usize, None);
        let size = |code: u8| match code & 0x18 {
            0x10 => 1,
            0x08 => 2,
            0x00 => 4,
            _ => 8,
        };
        let slot = |a: u64| {
            assert!((STACK - 512..STACK).contains(&a), "not the stack");
            usize::try_from(a - (STACK - 512)).unwrap()
        };
        loop {
            let i = insns[pc];
            pc += 1;
            n += 1;
            let (dst, src) = (usize::from(i.regs & 0x0f), usize::from(i.regs >> 4));
            let imm = i64::from(i.imm) as u64;
            let at = |base: u64| base.wrapping_add(i64::from(i.off) as u64);
            match i.code & 0x07 {
                LD => {
                    assert_eq!(
                        (i.code, i.regs >> 4),
                        (LD | IMM | Size::DW as u8, PSEUDO_MAP_FD)
                    );
                    r[dst] = MAP;
                    pc += 1;
                }
                ALU | ALU64 if i.code & 0xf0 == END => {
                    r[dst] = match i.imm {
                        16 => u64::from((r[dst] as u16).swap_bytes()),
                        _ => u64::from((r[dst] as u32).swap_bytes()),
                    };
                }
                class @ (ALU | ALU64) => {
                    let v = if i.code & X != 0 { r[src] } else { imm };
                    let out = match i.code & 0xf0 {
                        ADD => r[dst].wrapping_add(v),
                        AND => r[dst] & v,
                        OR => r[dst] | v,
                        LSH => r[dst] << (v & 63),
                        RSH => r[dst] >> (v & 63),
                        MOV => v,
                        op => panic!("ALU {op:#x} at {}", pc - 1),
                    };
                    r[dst] = if class == ALU { out & 0xffff_ffff } else { out };
                }
                LDX => {
                    let a = at(r[src]);
                    r[dst] = if r[src] == STACK {
                        let k = slot(a);
                        let mut v = [0u8; 8];
                        v[..size(i.code)].copy_from_slice(&stack[k..k + size(i.code)]);
                        u64::from_le_bytes(v)
                    } else {
                        assert_eq!(r[src], CTX, "only the skb and the stack read");
                        u64::from(match i.off {
                            SKB_LEN => u32::try_from(frame.len()).unwrap(),
                            SKB_PROTOCOL => u32::from(s.protocol.to_be()),
                            SKB_PKT_TYPE => s.pkt_type,
                            SKB_VLAN_PRESENT => u32::from(s.vid.is_some()),
                            SKB_VLAN_TCI => u32::from(s.vid.unwrap_or(0)),
                            off => panic!("__sk_buff field {off} at {}", pc - 1),
                        })
                    };
                }
                class @ (ST | STX) => {
                    let k = slot(at(r[dst]));
                    let v = if class == ST { imm } else { r[src] };
                    let bytes = size(i.code);
                    stack[k..k + bytes].copy_from_slice(&v.to_le_bytes()[..bytes]);
                }
                class if class != JMP => panic!("class {class:#x} at {}", pc - 1),
                _ => {
                    let v = if i.code & X != 0 { r[src] } else { imm };
                    let taken = match i.code & 0xf0 {
                        CALL => {
                            match i.imm {
                                SKB_LOAD_BYTES => {
                                    loads += 1;
                                    let (from, len) = (r[2], usize::try_from(r[4]).unwrap());
                                    let to = slot(r[3]);
                                    let got = usize::try_from(from)
                                        .ok()
                                        .and_then(|from| frame.get(from..from + len));
                                    stack[to..to + len]
                                        .copy_from_slice(got.unwrap_or(&vec![0; len]));
                                    r[0] = if got.is_some() { 0 } else { (-14i64) as u64 };
                                }
                                KTIME_GET_NS => r[0] = 1_000_000,
                                MAP_UPDATE_ELEM => {
                                    assert_eq!((r[1], r[4]), (MAP, 0));
                                    let (k, v) = (slot(r[2]), slot(r[3]));
                                    assert_eq!(stack[v..v + 8], 1_000_000u64.to_ne_bytes());
                                    learned = Some(stack[k..k + 12].to_vec());
                                    r[0] = 0;
                                }
                                other => panic!("helper {other} at {}", pc - 1),
                            }
                            r[1..=5].fill(0xdead);
                            false
                        }
                        EXIT => {
                            return Ran {
                                insns: n,
                                loads,
                                learned,
                                ret: r[0] as i32,
                            };
                        }
                        JA => true,
                        JEQ => r[dst] == v,
                        JNE => r[dst] != v,
                        JGT => r[dst] > v,
                        JGE => r[dst] >= v,
                        JLT => r[dst] < v,
                        JLE => r[dst] <= v,
                        op => panic!("jump {op:#x} at {}", pc - 1),
                    };
                    if taken {
                        pc =
                            usize::try_from(i64::try_from(pc).unwrap() + i64::from(i.off)).unwrap();
                    }
                }
            }
        }
    }

    /// Every case as nftables learned it; the frame always passes on.
    #[test]
    fn keepalives_are_learned_as_nftables_learned_them() {
        let insns = hookgen::program(&spec(false));
        for Case {
            what,
            frame,
            vid,
            learned,
        } in cases()
        {
            let ran = run(&insns, &frame, &skb(&frame, vid));
            assert_eq!(ran.ret, TC_ACT_UNSPEC, "{what}");
            assert_eq!(ran.learned, learned, "{what}");
        }
        // Without Ethernet: the packet at the start.
        let l3 = hookgen::program(&spec(true));
        let ip = Packet::default().ip();
        let s = Skb {
            protocol: 0x0800,
            pkt_type: 0,
            vid: None,
        };
        assert_eq!(run(&l3, &ip, &s).learned, Some(key(PORT, VNI_A)));
        let frame = Packet::default().frame();
        assert_eq!(run(&l3, &frame, &skb(&frame, None)).learned, None);
    }

    /// What it costs: a frame that is no IPv4 leaves after two
    /// instructions, a longer one than a keepalive after four, an IPv4
    /// packet to no tunnel port after one load of its headers and 15
    /// instructions (one tunnel port; 17 for two).
    #[test]
    fn frames_that_are_no_keepalive_leave_at_once() {
        let one = HookSpec {
            learn: Some(Learn {
                l3: false,
                ports: [(PORT, [VNI_A].into())].into(),
            }),
            ..HookSpec::new(Direction::Ingress)
        };
        let passed = |insns: usize, loads: usize| Ran {
            insns,
            loads,
            learned: None,
            ret: TC_ACT_UNSPEC,
        };
        let other = Packet {
            port: 443,
            ..Packet::default()
        }
        .frame();
        let mut arp = other.clone();
        arp[12..14].copy_from_slice(&[8, 6]);
        let mut tcp = other.clone();
        tcp[23] = 6;
        // The instructions of the block and 3 of the program (r6, the
        // return value, exit).
        let mut long = other.clone();
        long.resize(151, 0);
        for (spec, cost) in [(one, 15), (spec(false), 17)] {
            let insns = hookgen::program(&spec);
            let run = |frame: &[u8]| run(&insns, frame, &skb(frame, None));
            assert_eq!(run(&arp), passed(2 + 3, 0), "no IP");
            assert_eq!(run(&long), passed(4 + 3, 0), "long");
            assert_eq!(run(&other), passed(cost + 3, 1), "UDP to another port");
            assert_eq!(run(&tcp), passed(cost + 3, 1), "TCP");
            // A packet too short for a keepalive: the load fails.
            assert_eq!(run(&other[..60]), passed(11 + 3, 1), "short");
            // A keepalive: on to the map, and no further load.
            let keepalive = Packet::default().frame();
            assert_eq!(run(&keepalive).loads, 1);
        }
        // IP options: a second load, a third for more than 28 bytes.
        let insns = hookgen::program(&spec(false));
        for (options, loads) in [(4, 2), (28, 2), (32, 3), (40, 3)] {
            let frame = Packet {
                options: [vec![1; options - 1], vec![0]].concat(),
                ..Packet::default()
            }
            .frame();
            assert_eq!(
                run(&insns, &frame, &skb(&frame, None)).loads,
                loads,
                "{options}"
            );
        }
    }

    /// The tests that need a real kernel (see the tests of
    /// [`crate::sys::frag`]).
    #[allow(unsafe_code)]
    mod in_kernel {
        use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};

        use super::*;
        use crate::sys::bpf::{Map, restricted, test_run};
        use crate::sys::hook::{HOOK_HANDLE, HOOK_PRIO, LEARN_MAP, LEARN_MAP_SIZE};
        use crate::sys::netlink::Netlink;
        use crate::sys::tc::TcOps as _;
        use crate::sys::{LinkUpdate, NetOps as _};

        /// The map of the learned endpoints.
        fn map() -> Map {
            let key = u32::try_from(std::mem::size_of::<LearnKey>()).unwrap();
            restricted(|| Map::lru_hash(LEARN_MAP, key, 8, LEARN_MAP_SIZE)).unwrap()
        }

        /// Empties `map`.
        fn clear(map: &Map) {
            for (key, _) in map.entries().unwrap() {
                map.delete(&key).unwrap();
            }
        }

        /// `CLOCK_MONOTONIC` in nanoseconds (`bpf_ktime_get_ns`).
        fn now() -> u64 {
            let mut ts = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            // SAFETY: `ts` is valid for the call.
            unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut ts) };
            u64::try_from(ts.tv_sec).unwrap() * 1_000_000_000 + u64::try_from(ts.tv_nsec).unwrap()
        }

        /// The program for `spec` with `map`, a tag of VLAN `vid` put into
        /// the metadata of the frame first (a test run's frame has none),
        /// with the capabilities of the service.
        fn tagged_first(spec: &HookSpec, vid: Option<u16>, map: &Map) -> OwnedFd {
            let Some(vid) = vid else {
                return restricted(|| {
                    hookgen::load(
                        spec,
                        hookgen::Maps {
                            learn: Some(map.fd()),
                            ..hookgen::Maps::default()
                        },
                    )
                })
                .unwrap();
            };
            let mut a = Asm::default();
            a.mov(R6, R1);
            a.movi(R2, be16(0x8100));
            a.movi(R3, i32::from(vid));
            a.call(SKB_VLAN_PUSH);
            a.mov(R1, R6);
            let mut insns = a.finish();
            insns.extend(hookgen::program(spec));
            assert_eq!(set_map(&mut insns, map.fd().as_raw_fd()), 1);
            restricted(|| crate::sys::bpf::load(&insns, "test_learn")).unwrap()
        }

        /// Frames through the program (`BPF_PROG_TEST_RUN`): the map holds
        /// what nftables learned, with the time; the frame passes on as it
        /// was.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn the_kernel_learns_as_nftables_did() {
            let map = map();
            let check = |what: &str, prog: &OwnedFd, frame: &[u8], want: Option<Vec<u8>>| {
                clear(&map);
                let before = now();
                let (ret, out) = test_run(prog, frame).unwrap();
                let after = now();
                assert_eq!(ret, TC_ACT_UNSPEC as u32, "{what}");
                assert_eq!(out, frame, "{what}: as it was");
                let entries = map.entries().unwrap();
                match want {
                    None => assert!(entries.is_empty(), "{what}: {entries:?}"),
                    Some(key) => {
                        assert_eq!(entries.len(), 1, "{what}: {entries:?}");
                        assert_eq!(entries[0].0, key, "{what}");
                        let time = u64::from_ne_bytes(entries[0].1.clone().try_into().unwrap());
                        assert!((before..=after).contains(&time), "{what}: {time}");
                    }
                }
            };
            for Case {
                what,
                frame,
                vid,
                learned,
            } in cases()
            {
                let prog = tagged_first(&spec(false), vid, &map);
                check(what, &prog, &frame, learned);
            }
            // Without Ethernet: the packet at the start (the protocol of a
            // test run's frame is read at bytes 12 and 13, here the start of
            // the source address).
            let prog = tagged_first(&spec(true), None, &map);
            let mut ip = Packet::default().ip();
            ip[12..14].copy_from_slice(&[8, 0]);
            ip[10..12].copy_from_slice(&[0, 0]);
            let sum = checksum(&ip[..20]);
            ip[10..12].copy_from_slice(&sum.to_be_bytes());
            let mut want = key(PORT, VNI_A);
            want[..2].copy_from_slice(&[8, 0]);
            check("without Ethernet", &prog, &ip, Some(want));
            // A spec that learns needs the map.
            assert!(hookgen::load(&spec(false), hookgen::Maps::default()).is_err());
        }

        fn socket(index: u32) -> OwnedFd {
            // SAFETY: plain socket calls; results checked.
            unsafe {
                let fd = libc::socket(
                    libc::AF_PACKET,
                    libc::SOCK_RAW,
                    i32::from((libc::ETH_P_ALL as u16).to_be()),
                );
                assert!(fd >= 0, "socket");
                let mut addr: libc::sockaddr_ll = std::mem::zeroed();
                addr.sll_family = libc::AF_PACKET as u16;
                addr.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
                addr.sll_ifindex = i32::try_from(index).unwrap();
                let len = std::mem::size_of::<libc::sockaddr_ll>() as u32;
                assert_eq!(libc::bind(fd, (&raw const addr).cast(), len), 0, "bind");
                OwnedFd::from_raw_fd(fd)
            }
        }

        fn send(fd: &OwnedFd, frame: &[u8]) {
            // SAFETY: `frame` lives for the call.
            let n = unsafe { libc::write(fd.as_raw_fd(), frame.as_ptr().cast(), frame.len()) };
            assert_eq!(usize::try_from(n).ok(), Some(frame.len()), "send");
        }

        /// A tun device named `name` (IP packets without a header): its
        /// descriptor. The device node is `/dev/net/tun`, or one made at
        /// `node` where that is missing (a container).
        fn tun(name: &str, node: &std::path::Path) -> OwnedFd {
            let path = std::ffi::CString::new(node.as_os_str().as_encoded_bytes()).unwrap();
            // SAFETY: plain calls; `path` and `req` live for them, `req` is
            // a `struct ifreq` (name, then the flags).
            unsafe {
                let fd = libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
                assert!(
                    fd >= 0,
                    "open {node:?}: {}",
                    std::io::Error::last_os_error()
                );
                let fd = OwnedFd::from_raw_fd(fd);
                let mut req = [0u8; 40];
                req[..name.len()].copy_from_slice(name.as_bytes());
                let flags = i16::try_from(libc::IFF_TUN | libc::IFF_NO_PI).unwrap();
                req[16..18].copy_from_slice(&flags.to_ne_bytes());
                let rc = libc::ioctl(fd.as_raw_fd(), libc::TUNSETIFF, req.as_mut_ptr());
                assert_eq!(rc, 0, "TUNSETIFF: {}", std::io::Error::last_os_error());
                fd
            }
        }

        /// The device node of tun: `/dev/net/tun`, or one made in the
        /// temporary directory (as root, before the capabilities are
        /// dropped).
        fn tun_node() -> std::path::PathBuf {
            let dev = std::path::PathBuf::from("/dev/net/tun");
            if dev.exists() {
                return dev;
            }
            let node = std::env::temp_dir().join(format!("wl-tun-{}", std::process::id()));
            let path = std::ffi::CString::new(node.as_os_str().as_encoded_bytes()).unwrap();
            // SAFETY: `path` lives for the calls.
            unsafe {
                libc::unlink(path.as_ptr());
                let rc = libc::mknod(path.as_ptr(), libc::S_IFCHR | 0o600, libc::makedev(10, 200));
                assert_eq!(rc, 0, "mknod {node:?}: {}", std::io::Error::last_os_error());
            }
            node
        }

        async fn index(net: &Netlink, name: &str) -> u32 {
            net.links()
                .await
                .unwrap()
                .into_iter()
                .find(|l| l.name == name)
                .unwrap()
                .index
        }

        async fn up(net: &Netlink, index: u32) {
            let update = LinkUpdate {
                up: Some(true),
                ..LinkUpdate::default()
            };
            net.update_link(index, &update).await.unwrap();
        }

        /// The keys in `map` once something is there (within a second).
        fn learned(map: &Map) -> Vec<Vec<u8>> {
            for _ in 0..20 {
                let entries = map.entries().unwrap();
                if !entries.is_empty() {
                    return entries.into_iter().map(|(key, _)| key).collect();
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Vec::new()
        }

        /// Keepalives through an uplink with Ethernet (a veth pair) and one
        /// without (tun): learned where they are for this host, as the
        /// program in its place (ingress) sees them; with the capabilities of
        /// the service.
        #[test]
        #[ignore = "needs CAP_NET_ADMIN, CAP_NET_RAW and CAP_BPF"]
        fn keepalives_through_an_uplink_are_learned() {
            let node = tun_node();
            let map = map();
            restricted(|| {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                runtime.block_on(async {
                    let net = Netlink::connect().unwrap();
                    let attach = async |index: u32, spec: &HookSpec| {
                        net.add_clsact(index).await.unwrap();
                        let prog = hookgen::load(
                            spec,
                            hookgen::Maps {
                                learn: Some(map.fd()),
                                ..hookgen::Maps::default()
                            },
                        )
                        .unwrap();
                        net.set_bpf(
                            "put the program in place",
                            index,
                            Direction::Ingress,
                            (HOOK_PRIO, HOOK_HANDLE),
                            u32::try_from(prog.as_raw_fd()).unwrap(),
                            spec.name(),
                        )
                        .await
                        .unwrap();
                    };

                    // wlla -> wllb, the uplink.
                    net.create_veth("wlla", "wllb", [2, 0, 0, 0, 0x0c, 3])
                        .await
                        .unwrap();
                    let (a, b) = (index(&net, "wlla").await, index(&net, "wllb").await);
                    up(&net, a).await;
                    up(&net, b).await;
                    attach(b, &spec(false)).await;
                    let outside = socket(a);
                    // For another host, of another VNI: nothing.
                    let other_host = Packet {
                        to: [2, 0, 0, 0, 0x0c, 9],
                        ..Packet::default()
                    };
                    let other_vni = Packet {
                        to: [0xff; 6],
                        vni: 10,
                        ..Packet::default()
                    };
                    send(&outside, &other_host.frame());
                    send(&outside, &other_vni.frame());
                    assert_eq!(learned(&map), Vec::<Vec<u8>>::new());
                    // To everyone: learned.
                    let keepalive = Packet {
                        to: [0xff; 6],
                        ..Packet::default()
                    };
                    send(&outside, &keepalive.frame());
                    assert_eq!(learned(&map), [key(PORT, VNI_A)]);
                    clear(&map);

                    // wllt, IP without Ethernet.
                    let fd = tun("wllt", &node);
                    let t = index(&net, "wllt").await;
                    up(&net, t).await;
                    attach(t, &spec(true)).await;
                    send(&fd, &Packet::default().ip());
                    assert_eq!(learned(&map), [key(PORT, VNI_A)]);

                    drop(fd);
                    net.delete_link(a).await.unwrap();
                });
            });
            if node != std::path::Path::new("/dev/net/tun") {
                let _ = std::fs::remove_file(node);
            }
        }
    }
}
