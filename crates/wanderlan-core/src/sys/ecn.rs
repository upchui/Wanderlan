//! ECN of the tunnel packets as they are unpacked, for the frames inside
//! with a VLAN tag: every frame through a tunnel of wanderlan has one (the
//! tunnel is a tagged member of each of its VLANs).
//!
//! On the way out the VXLAN driver takes the ECN of the inner IP header
//! into the outer one (`ip_tunnel_ecn_encap`), for a tagged frame too: a
//! queue on the path that marks instead of dropping can set CE outside.
//! Unpacking a packet, `vxlan_rcv` combines the ECN of the outer header
//! with that of the inner one as RFC 6040 says (`IP_ECN_decapsulate`,
//! over IPv6 `IP6_ECN_decapsulate`): an outer CE makes an inner ECT packet
//! CE (an inner Not-ECT one is dropped), an outer ECT(1) makes an inner
//! ECT(0) ECT(1). For a tagged frame it does nothing of that: the CE a
//! queue set on the way is lost (the senders do not slow down, the queue
//! fills until it drops). The kernel tests of this module show both ways
//! on every kernel tested, over IPv4 and over IPv6 alike
//! (`scripts/kernel-tests.sh`, `scripts/pi-kernels.sh`; the lines `ecn:`).
//! Why here and not upstream: docs/design-decisions.md, `ecn-tagged`.
//!
//! This block ([`emit`]) of the program on the incoming frames of every
//! uplink does the combination itself for a tunnel packet with ECN bits in
//! its outer header whose inner frame has a tag (802.1Q or 802.1ad) with
//! IPv4 or IPv6 behind it, and then clears the ECN bits of the outer
//! header, so that the kernel has nothing left to do (should a kernel
//! combine them for a tagged frame, it would not do it twice; should it
//! read the header at the tag, it finds no ECN to put there):
//!
//! * outer CE: an inner ECT(0) or ECT(1) becomes CE; an inner Not-ECT
//!   packet is dropped (as the kernel drops an untagged one: it cannot
//!   carry the signal of the queue that marked it);
//! * outer ECT(1): an inner ECT(0) becomes ECT(1);
//! * outer ECT(0): nothing.
//!
//! The outer header is IPv4 without options, or IPv6 with UDP right after
//! it where the box has tunnels over IPv6 ([`TunnelPackets::v6`]; its ECN
//! bits are the low two of the traffic class, the bits `0x30` of its second
//! byte). A frame with two tags gets its outer ECN bits cleared only. The
//! checksums: of the outer and an inner IPv4 header with
//! `bpf_l3_csum_replace` (the sum over the packet stays the same: the UDP
//! checksum and a checksum of the NIC over the whole packet stay right); an
//! IPv6 header has none: without a UDP checksum outside (a tunnel over
//! WireGuard or of an older version; over IPv6 one with `udp6zerocsumtx`)
//! the inner byte is written with `BPF_F_RECOMPUTE_CSUM` (the NIC's
//! checksum), with one (a tunnel over Ethernet, see
//! [`crate::desired::TunnelSpec::udp_csum`]; over IPv6 the rule) it is
//! written as it is and the UDP checksum follows with `bpf_l4_csum_replace`
//! (its first 16-bit word, 34 bytes into UDP; without the flag of the
//! pseudo header: the sum over the packet stays the same again,
//! `skb->csum` with it; the helper leaves the field of a packet whose
//! checksum is still to be computed, `CHECKSUM_PARTIAL`, as it is). The
//! byte of an outer IPv6 header is written with `BPF_F_RECOMPUTE_CSUM`
//! alone: the pseudo header of UDP holds the addresses, the length and the
//! next header, not the traffic class, so the UDP checksum stays right as
//! it is (the kernel test sends such packets through a tunnel over IPv6,
//! whose UDP checks them). Fragments of tunnel packets are left to the
//! kernel: their ECN must stay the same in every one, or the reassembly
//! drops the packet (over IPv6 a fragment has a header before UDP).
//!
//! What it costs: a frame that is no IPv4 leaves after two instructions
//! (where the block looks at IPv6, one that is no IPv6 either after
//! three), one without ECN bits in its outer header after reading its
//! first two bytes (directly, see [`super::hookgen`], or with the helper).
//! Only the others are looked at further (IPv4 without options or IPv6
//! without an extension header, UDP to a tunnel port, a tag), and written.
//! A tunnel packet for another host (`PACKET_OTHERHOST`: one to a macvlan
//! of the uplink) is left to its own decapsulator. One the box routes on
//! (to a site behind it, to the same tunnel port) cannot be told from its
//! own: it is combined and cleared here as if the box unpacked it.
//! The code for IPv6 lies after a jump of the way of IPv4: an IPv4 frame
//! costs the same with it as without.

use super::bpf::*;
use super::hook::TunnelPackets;

/// What it reads of a tunnel packet with ECN bits after the outer IP
/// header: UDP (8), VXLAN (8), the inner Ethernet header with a tag (18)
/// and the inner IP header up to its checksum (12).
const TAIL: i32 = 8 + 8 + 18 + 12;
/// Where it loads them (as the blocks before it on an uplink: no 8-byte
/// store of theirs is there).
const S_HDR: i16 = -480;
/// A byte to write, from an 8-byte slot (below every other block's but
/// learning's key, which is written before this block and read by its
/// helper only).
const S_NEW: i16 = -504;
// Where the fields are in what it read: in the outer IPv4 header,
const TOS: i16 = 1;
const FRAG: i16 = 6;
const PROTOCOL: i16 = 9;
const CHECK: i16 = 10;
// in the outer IPv6 header (the ECN bits are those of 0x30 of its second
// byte),
const NEXT_HEADER: i16 = 6;
// and after the outer header (UDP at 0).
const DPORT: i16 = 2;
const UDP_CHECK: i16 = 6;
const INNER_TYPE: i16 = 28;
const ENCAP_TYPE: i16 = 32;
const INNER: i16 = 34;
/// `bpf_skb_store_bytes`: update the checksum of the NIC over the frame.
const BPF_F_RECOMPUTE_CSUM: i32 = 1;
/// `bpf_l4_csum_replace`: a checksum of 0 (none, UDP) stays 0, a result of
/// 0 becomes 0xffff.
const BPF_F_MARK_MANGLED_0: i32 = 1 << 5;

/// The outer IP header of the tunnel packet.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Outer {
    /// IPv4 without options; r7 holds its TOS.
    V4,
    /// IPv6, UDP right after it; r7 holds its second byte (the low half of
    /// the traffic class, the top of the flow label).
    V6,
}

impl Outer {
    /// The length of the header.
    fn len(self) -> i16 {
        match self {
            Self::V4 => 20,
            Self::V6 => 40,
        }
    }

    /// The bits of its ECN in r7.
    fn ecn_bits(self) -> i32 {
        match self {
            Self::V4 => 0x03,
            Self::V6 => 0x30,
        }
    }
}

/// The inner IP header behind the tag.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Inner {
    V4,
    /// IPv6 in a tunnel packet without a UDP checksum.
    V6,
    /// IPv6 in one with a UDP checksum.
    V6Sum,
}

/// The block that carries the ECN of the outer header of the tunnel
/// packets `packets` names into their tagged inner frames, r6 the skb: on
/// to `next`, or `drop` (an outer CE around an inner Not-ECT packet).
/// Nothing is left in the registers.
pub(super) fn emit(a: &mut Asm, access: Access, packets: &TunnelPackets, next: Label, drop: Label) {
    let mut ports: Vec<i32> = packets.ports.iter().map(|p| be16(*p)).collect();
    if ports.is_empty() {
        return;
    }
    ports.sort_unstable();
    let off = if packets.l3 { 0 } else { ETH };
    // Where a frame that is no IPv4 goes: IPv6 where it is looked at.
    let v6 = packets.v6.then(|| a.label());

    // r7: the TOS of the outer header; without ECN bits on.
    a.ldx(Size::W, R2, R6, SKB_PROTOCOL);
    a.jmpi(JNE, R2, be16(0x0800), v6.unwrap_or(next));
    let h = read(a, access, (off, 2), S_HDR, R5, next);
    h.ldx(a, Size::B, R7, TOS);
    a.mov(R2, R7);
    a.alui(AND, R2, 3);
    a.jmpi(JEQ, R2, 0, next);

    // A tunnel packet (no options, no fragment) with a tag inside.
    let h = read(a, access, (off, 20 + TAIL), S_HDR, R5, next);
    h.ldx(a, Size::B, R2, 0);
    a.jmpi(JNE, R2, 0x45, next);
    h.ldx(a, Size::B, R2, PROTOCOL);
    a.jmpi(JNE, R2, PROTO_UDP, next);
    // (MF and the offset: the low 6 bits of the first byte, the second.)
    h.ldx(a, Size::H, R2, FRAG);
    a.alui(AND, R2, 0xff3f);
    a.jmpi(JNE, R2, 0, next);
    let v4 = dispatch(a, h, Outer::V4, &ports, next);

    // (After a jump: no IPv4 frame passes this code.)
    if let Some(v6) = v6 {
        // r7: the second byte of the outer header; without ECN bits on.
        a.bind(v6);
        a.jmpi(JNE, R2, be16(0x86dd), next);
        let h = read(a, access, (off, 2), S_HDR, R5, next);
        h.ldx(a, Size::B, R7, 1);
        a.mov(R2, R7);
        a.alui(AND, R2, Outer::V6.ecn_bits());
        a.jmpi(JEQ, R2, 0, next);
        // A tunnel packet (version 6, UDP right after the header: no
        // extension header, no fragment) with a tag inside.
        let h = read(a, access, (off, 40 + TAIL), S_HDR, R5, next);
        h.ldx(a, Size::B, R2, 0);
        a.alui(RSH, R2, 4);
        a.jmpi(JNE, R2, 6, next);
        h.ldx(a, Size::B, R2, NEXT_HEADER);
        a.jmpi(JNE, R2, PROTO_UDP, next);
        let ways = dispatch(a, h, Outer::V6, &ports, next);
        rewrite(a, h, Outer::V6, off, &ways, next, drop);
        a.ja(next);
    }
    rewrite(a, h, Outer::V4, off, &v4, next, drop);
}

/// Where [`dispatch`] sends a tunnel packet: by the inner header behind
/// the tag, and the outer one alone (two tags).
struct Ways {
    v4: Label,
    v6: Label,
    outer: Label,
}

/// A tunnel packet whose `outer` header `h` holds (a tunnel port, a tag
/// inside): on to the way of its inner header ([`Ways`]), else to `next`.
/// Ends with a jump.
fn dispatch(a: &mut Asm, h: Bytes, outer: Outer, ports: &[i32], next: Label) -> Ways {
    let ways = Ways {
        v4: a.label(),
        v6: a.label(),
        outer: a.label(),
    };
    let port = a.label();
    let tagged = a.label();
    let at = outer.len();
    h.ldx(a, Size::H, R2, at + DPORT);
    port_of(a, R2, ports, port, next);
    // Not one for another host (to a macvlan of the uplink): its own
    // decapsulator combines the ECN.
    a.ldx(Size::W, R2, R6, SKB_PKT_TYPE);
    a.jmpi(JEQ, R2, PACKET_OTHERHOST, next);
    h.ldx(a, Size::H, R2, at + INNER_TYPE);
    a.jmpi(JEQ, R2, be16(0x8100), tagged);
    a.jmpi(JNE, R2, be16(0x88a8), next);
    a.bind(tagged);
    h.ldx(a, Size::H, R2, at + ENCAP_TYPE);
    a.jmpi(JEQ, R2, be16(0x0800), ways.v4);
    a.jmpi(JEQ, R2, be16(0x86dd), ways.v6);
    // A second tag: the kernel would read the first one.
    a.jmpi(JEQ, R2, be16(0x8100), ways.outer);
    a.jmpi(JEQ, R2, be16(0x88a8), ways.outer);
    a.ja(next);
    ways
}

/// The ways of [`dispatch`] for an `outer` header (`h` as there; r7 its
/// byte with the ECN bits): the inner header combined ([`combine`]), then
/// the ECN bits of the outer one cleared; on after it (to `next` where a
/// helper fails), or to `drop`.
fn rewrite(a: &mut Asm, h: Bytes, outer: Outer, off: i32, ways: &Ways, next: Label, drop: Label) {
    let v6_sum = a.label();
    let at = outer.len();
    // r8: the byte of the inner header with its ECN bits, r9 (IPv4, and
    // IPv6 under a UDP checksum) the byte before it: the first 16-bit word
    // of the inner header, for the checksum. Read before the helpers.
    a.bind(ways.v4);
    h.ldx(a, Size::B, R8, at + INNER + 1);
    h.ldx(a, Size::B, R9, at + INNER);
    combine(a, Inner::V4, outer, off, ways.outer, drop);
    a.bind(ways.v6);
    h.ldx(a, Size::B, R8, at + INNER + 1);
    h.ldx(a, Size::H, R2, at + UDP_CHECK);
    a.jmpi(JNE, R2, 0, v6_sum);
    combine(a, Inner::V6, outer, off, ways.outer, drop);
    a.bind(v6_sum);
    h.ldx(a, Size::B, R9, at + INNER);
    combine(a, Inner::V6Sum, outer, off, ways.outer, drop);

    // The ECN bits of the outer header cleared (r7 its byte).
    a.bind(ways.outer);
    a.mov(R2, R7);
    a.alui(AND, R2, 0xff ^ outer.ecn_bits());
    a.stx(Size::DW, R10, S_NEW, R2);
    if outer == Outer::V6 {
        // No checksum of IPv6 covers the traffic class (UDP's pseudo
        // header neither): the NIC's over the frame follows.
        store(a, off + 1, BPF_F_RECOMPUTE_CSUM);
        return;
    }
    store(a, off + i32::from(TOS), 0);
    a.jmpi(JNE, R0, 0, next);
    // The checksum: the 16-bit word of version, length and TOS (0x45: no
    // options), as the frame holds it, old and new.
    a.mov(R1, R6);
    a.movi(R2, off + i32::from(CHECK));
    a.mov(R3, R7);
    a.alui(LSH, R3, 8);
    a.alui(OR, R3, 0x45);
    a.ldx(Size::B, R4, R10, S_NEW);
    a.alui(LSH, R4, 8);
    a.alui(OR, R4, 0x45);
    a.movi(R5, 2);
    a.call(L3_CSUM_REPLACE);
}

/// `bpf_skb_store_bytes` of the byte at `S_NEW` to `at` with `flags`.
fn store(a: &mut Asm, at: i32, flags: i32) {
    a.mov(R1, R6);
    a.movi(R2, at);
    a.mov(R3, R10);
    a.alui(ADD, R3, i32::from(S_NEW));
    a.movi(R4, 1);
    a.movi(R5, flags);
    a.call(SKB_STORE_BYTES);
}

/// The ECN of the inner header (r8 its byte, r9 the one before but for
/// IPv6 without a UDP checksum) from that of the `outer` one (in r7), as
/// RFC 6040 combines them: written, or on to `drop` (outer CE, inner
/// Not-ECT); then on to `outer`.
fn combine(a: &mut Asm, inner: Inner, outer_ip: Outer, off: i32, outer: Label, drop: Label) {
    let ce = a.label();
    let set = a.label();
    let at = outer_ip.len();
    // r3: the ECN of the inner header.
    a.mov(R3, R8);
    if inner != Inner::V4 {
        a.alui(RSH, R3, 4);
    }
    a.alui(AND, R3, 3);
    // r4: the one it gets.
    a.mov(R2, R7);
    if outer_ip == Outer::V6 {
        a.alui(RSH, R2, 4);
    }
    a.alui(AND, R2, 3);
    a.jmpi(JEQ, R2, 3, ce);
    // ECT(0) outside: nothing; ECT(1): an inner ECT(0) becomes ECT(1).
    a.jmpi(JNE, R2, 1, outer);
    a.jmpi(JNE, R3, 2, outer);
    a.movi(R4, 1);
    a.ja(set);
    // CE outside: an inner ECT becomes CE, a Not-ECT packet is dropped.
    a.bind(ce);
    a.jmpi(JEQ, R3, 0, drop);
    a.jmpi(JEQ, R3, 3, outer);
    a.movi(R4, 3);

    a.bind(set);
    a.mov(R2, R8);
    match inner {
        Inner::V4 => a.alui(AND, R2, 0xfc),
        Inner::V6 | Inner::V6Sum => {
            a.alui(AND, R2, 0xcf);
            a.alui(LSH, R4, 4);
        }
    }
    a.alu(OR, R2, R4);
    a.stx(Size::DW, R10, S_NEW, R2);
    let byte = off + i32::from(at + INNER) + 1;
    if inner == Inner::V6 {
        store(a, byte, BPF_F_RECOMPUTE_CSUM);
        a.ja(outer);
        return;
    }
    // A checksum over the first word of the inner header: that of the IPv4
    // header, or the UDP checksum around IPv6 (the word is 34 bytes into
    // UDP, at an even offset; without the flag of the pseudo header:
    // `skb->csum` stays as it is, as the sum over the packet does).
    let (helper, field, flags) = if inner == Inner::V4 {
        (L3_CSUM_REPLACE, at + INNER + CHECK, 2)
    } else {
        (L4_CSUM_REPLACE, at + UDP_CHECK, BPF_F_MARK_MANGLED_0 | 2)
    };
    store(a, byte, 0);
    a.jmpi(JNE, R0, 0, outer);
    // The word old and new, as the frame holds it.
    a.mov(R1, R6);
    a.movi(R2, off + i32::from(field));
    a.mov(R3, R8);
    a.alui(LSH, R3, 8);
    a.alu(OR, R3, R9);
    a.ldx(Size::B, R4, R10, S_NEW);
    a.alui(LSH, R4, 8);
    a.alu(OR, R4, R9);
    a.movi(R5, flags);
    a.call(helper);
    a.ja(outer);
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    /// What RFC 6040 makes of an inner ECN (the low two bits) under an
    /// outer one: the new inner ECN, or `None` (dropped).
    pub(super) fn rfc6040(outer: u8, inner: u8) -> Option<u8> {
        match (outer & 3, inner & 3) {
            (3, 0) => None,
            (3, _) => Some(3),
            (1, 2) => Some(1),
            (_, inner) => Some(inner),
        }
    }

    /// The ports in the code, the writes only with helpers, one drop; the
    /// way of an outer IPv6 header only where it is asked for.
    #[test]
    fn the_block_compares_the_ports_and_writes_with_helpers() {
        const STORE: i32 = SKB_STORE_BYTES;
        // The writes of an outer IPv4 header: the inner IPv4 byte and its
        // checksum, the inner IPv6 byte without and with a UDP checksum
        // (and that), the outer byte and its checksum; with the flags.
        let v4 = [
            (STORE, 0),
            (L3_CSUM_REPLACE, 2),
            (STORE, BPF_F_RECOMPUTE_CSUM),
            (STORE, 0),
            (L4_CSUM_REPLACE, BPF_F_MARK_MANGLED_0 | 2),
            (STORE, 0),
            (L3_CSUM_REPLACE, 2),
        ];
        // Those of an outer IPv6 header (before them in the code): the
        // same, the outer byte without a checksum of its own.
        let v6 = [
            (STORE, 0),
            (L3_CSUM_REPLACE, 2),
            (STORE, BPF_F_RECOMPUTE_CSUM),
            (STORE, 0),
            (L4_CSUM_REPLACE, BPF_F_MARK_MANGLED_0 | 2),
            (STORE, BPF_F_RECOMPUTE_CSUM),
        ];
        for with6 in [false, true] {
            for ports in [vec![51820u16], vec![51820, 4789, 51822]] {
                let packets = TunnelPackets {
                    l3: false,
                    v6: with6,
                    ports: ports.iter().copied().collect::<BTreeSet<u16>>(),
                };
                for access in Access::ALL {
                    let mut a = Asm::default();
                    let (next, drop) = (a.label(), a.label());
                    emit(&mut a, access, &packets, next, drop);
                    a.bind(next);
                    a.exit();
                    a.bind(drop);
                    a.exit();
                    let insns = a.finish();
                    for port in &ports {
                        assert!(insns.iter().any(|i| i.imm == be16(*port)), "{port}");
                    }
                    // Each helper but the loads, with the flags put into r5
                    // last before it.
                    let mut flags = None;
                    let mut calls = Vec::new();
                    for i in &insns {
                        if i.code == ALU64 | MOV | K && i.regs & 0x0f == R5 {
                            flags = Some(i.imm);
                        }
                        if i.code == JMP | CALL && i.imm != SKB_LOAD_BYTES {
                            calls.push((i.imm, flags.take().unwrap()));
                        }
                    }
                    let want: Vec<(i32, i32)> = if with6 {
                        v6.iter().chain(&v4).copied().collect()
                    } else {
                        v4.to_vec()
                    };
                    assert_eq!(calls, want, "{access:?}, IPv6 {with6}");
                    // IPv6 inside (and with it outside: the protocol, inside).
                    let v6_compared = insns.iter().filter(|i| i.imm == be16(0x86dd)).count();
                    assert_eq!(v6_compared, if with6 { 3 } else { 1 });
                }
            }
        }
        let mut a = Asm::default();
        let (next, drop) = (a.label(), a.label());
        let none = TunnelPackets {
            l3: false,
            v6: true,
            ports: BTreeSet::new(),
        };
        emit(&mut a, Access::Direct, &none, next, drop);
        a.bind(next);
        a.exit();
        assert_eq!(a.finish().len(), 1);
    }

    #[test]
    fn rfc_6040_as_the_kernel_does_it() {
        // Not-ECT, ECT(1), ECT(0), CE inside; by the outer.
        assert_eq!(
            [0, 1, 2, 3].map(|i| rfc6040(0, i)),
            [Some(0), Some(1), Some(2), Some(3)]
        );
        assert_eq!(
            [0, 1, 2, 3].map(|i| rfc6040(2, i)),
            [Some(0), Some(1), Some(2), Some(3)]
        );
        assert_eq!(
            [0, 1, 2, 3].map(|i| rfc6040(1, i)),
            [Some(0), Some(1), Some(1), Some(3)]
        );
        assert_eq!(
            [0, 1, 2, 3].map(|i| rfc6040(3, i)),
            [None, Some(3), Some(3), Some(3)]
        );
    }

    /// The tests that need a real kernel (see the tests of
    /// [`crate::sys::frag`]): what the kernel does with ECN in a VXLAN
    /// tunnel, tagged inner frames and untagged ones, both ways, without
    /// and with the block on the uplink.
    #[allow(unsafe_code)]
    mod in_kernel {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV4};
        use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};

        use super::rfc6040;
        use crate::sys::bpf::{
            Access, TC_ACT_SHOT, TC_ACT_UNSPEC, TEST_RUN_HOST, restricted, restricted_async,
            restricted_perfmon, test_run,
        };
        use crate::sys::hook::{HookSpec, TunnelPackets};
        use crate::sys::hookgen;
        use crate::sys::netlink::Netlink;
        use crate::sys::tc::{Direction, TcOps as _};
        use crate::sys::{BridgeOptions, LinkUpdate, NetOps as _, VlanFlags, VxlanParams};

        const DPORT: u16 = 47893;
        const VNI: u32 = 4244;
        const LOCAL: Ipv4Addr = Ipv4Addr::new(10, 98, 1, 1);
        const REMOTE: Ipv4Addr = Ipv4Addr::new(10, 98, 1, 2);
        const LOCAL6: Ipv6Addr = Ipv6Addr::new(0xfd98, 0, 0, 1, 0, 0, 0, 1);
        const REMOTE6: Ipv6Addr = Ipv6Addr::new(0xfd98, 0, 0, 1, 0, 0, 0, 2);
        const LOCAL_MAC: [u8; 6] = [2, 0, 0, 0, 0xe0, 0x0a];
        const REMOTE_MAC: [u8; 6] = [2, 0, 0, 0, 0xe0, 0x0b];
        const INNER_SRC: [u8; 6] = [2, 0, 0, 0, 0xe0, 0x01];
        const INNER_DST: [u8; 6] = [2, 0, 0, 0, 0xe0, 0x02];
        const PACKET_AUXDATA: libc::c_int = 8;
        const TP_STATUS_VLAN_VALID: u32 = 1 << 4;
        /// The VLANs: each value of the low two bits of the VLAN ID (the
        /// kernel takes them for the ECN of a tagged frame).
        const VLANS: [u16; 4] = [20, 21, 22, 23];

        /// A line past the capture of the test's output (the console of
        /// scripts/pi-kernels.sh shows it).
        macro_rules! say {
            ($($arg:tt)*) => {{
                use std::io::Write as _;
                let _ = writeln!(std::io::stderr(), "ecn: {}", format!($($arg)*));
            }};
        }

        fn checksum(bytes: &[u8]) -> u16 {
            let mut sum: u32 = bytes
                .chunks(2)
                .map(|c| u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)])))
                .sum();
            while sum > 0xffff {
                sum = (sum & 0xffff) + (sum >> 16);
            }
            !(sum as u16)
        }

        fn ipv4(tos: u8, src: [u8; 4], dst: [u8; 4], proto: u8, l4: &[u8]) -> Vec<u8> {
            let mut ip = vec![0x45, tos];
            ip.extend_from_slice(&u16::try_from(20 + l4.len()).unwrap().to_be_bytes());
            ip.extend_from_slice(&[0x12, 0x34, 0x40, 0, 64, proto, 0, 0]);
            ip.extend_from_slice(&src);
            ip.extend_from_slice(&dst);
            let sum = checksum(&ip);
            ip[10..12].copy_from_slice(&sum.to_be_bytes());
            ip.extend_from_slice(l4);
            ip
        }

        /// The IP packet of an inner frame: IPv4 or IPv6, UDP, with `ecn`.
        fn packet(v6: bool, ecn: u8) -> (u16, Vec<u8>) {
            let mut udp = vec![0x9c, 0x40, 0, 9, 0, 24, 0, 0];
            udp.extend_from_slice(&[0x5a; 16]);
            if !v6 {
                return (
                    0x0800,
                    ipv4(0xb8 | ecn, [10, 97, 1, 1], [10, 97, 1, 2], 17, &udp),
                );
            }
            // Traffic class 0xb8 | ecn, flow label 0x12345.
            let tc = 0xb8 | ecn;
            let mut ip = vec![0x60 | (tc >> 4), (tc << 4) | 0x1, 0x23, 0x45];
            ip.extend_from_slice(&u16::try_from(udp.len()).unwrap().to_be_bytes());
            ip.extend_from_slice(&[17, 64]);
            ip.extend_from_slice(&[0xfd, 0x97, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
            ip.extend_from_slice(&[0xfd, 0x97, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
            ip.extend_from_slice(&udp);
            (0x86dd, ip)
        }

        /// An inner frame with `ecn`, behind a tag of `vid`.
        fn inner(v6: bool, ecn: u8, vid: Option<u16>) -> Vec<u8> {
            let (ethertype, ip) = packet(v6, ecn);
            let mut f = [&INNER_DST[..], &INNER_SRC].concat();
            if let Some(vid) = vid {
                f.extend_from_slice(&[0x81, 0]);
                f.extend_from_slice(&vid.to_be_bytes());
            }
            f.extend_from_slice(&ethertype.to_be_bytes());
            f.extend(ip);
            f
        }

        /// A tunnel packet from REMOTE to LOCAL with `ecn` around `inner`:
        /// without a UDP checksum (as the tunnels over WireGuard and those
        /// of older versions send them), or with one where `sum` (those
        /// over Ethernet).
        fn outer(ecn: u8, inner: &[u8], sum: bool) -> Vec<u8> {
            let len = u16::try_from(16 + inner.len()).unwrap();
            let mut udp = vec![0x9c, 0x41];
            udp.extend_from_slice(&DPORT.to_be_bytes());
            udp.extend_from_slice(&len.to_be_bytes());
            udp.extend_from_slice(&[0, 0, 8, 0, 0, 0]);
            udp.extend_from_slice(&(VNI << 8).to_be_bytes());
            udp.extend_from_slice(inner);
            if sum {
                let pseudo = [
                    &REMOTE.octets()[..],
                    &LOCAL.octets(),
                    &[0, 17],
                    &len.to_be_bytes(),
                ]
                .concat();
                let c = match checksum(&[pseudo, udp.clone()].concat()) {
                    0 => 0xffff,
                    c => c,
                };
                udp[6..8].copy_from_slice(&c.to_be_bytes());
            }
            let mut f = [&LOCAL_MAC[..], &REMOTE_MAC, &[8, 0]].concat();
            f.extend(ipv4(0x20 | ecn, REMOTE.octets(), LOCAL.octets(), 17, &udp));
            f
        }

        /// [`outer`] over IPv6, from REMOTE6 to LOCAL6: traffic class
        /// `0x20 | ecn`, flow label 0x9abcd; without a UDP checksum as a
        /// tunnel with `udp6zerocsumtx` sends it.
        fn outer6(ecn: u8, inner: &[u8], sum: bool) -> Vec<u8> {
            let len = u16::try_from(16 + inner.len()).unwrap();
            let mut udp = vec![0x9c, 0x41];
            udp.extend_from_slice(&DPORT.to_be_bytes());
            udp.extend_from_slice(&len.to_be_bytes());
            udp.extend_from_slice(&[0, 0, 8, 0, 0, 0]);
            udp.extend_from_slice(&(VNI << 8).to_be_bytes());
            udp.extend_from_slice(inner);
            if sum {
                let pseudo = [
                    &REMOTE6.octets()[..],
                    &LOCAL6.octets(),
                    &u32::from(len).to_be_bytes(),
                    &[0, 0, 0, 17],
                ]
                .concat();
                let c = match checksum(&[pseudo, udp.clone()].concat()) {
                    0 => 0xffff,
                    c => c,
                };
                udp[6..8].copy_from_slice(&c.to_be_bytes());
            }
            let tc = 0x20 | ecn;
            let mut f = [&LOCAL_MAC[..], &REMOTE_MAC, &[0x86, 0xdd]].concat();
            f.extend_from_slice(&[0x60 | (tc >> 4), (tc << 4) | 0x9, 0xab, 0xcd]);
            f.extend_from_slice(&len.to_be_bytes());
            f.extend_from_slice(&[17, 64]);
            f.extend_from_slice(&REMOTE6.octets());
            f.extend_from_slice(&LOCAL6.octets());
            f.extend(udp);
            f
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
                let on: libc::c_int = 1;
                let rc = libc::setsockopt(
                    fd,
                    libc::SOL_PACKET,
                    PACKET_AUXDATA,
                    (&raw const on).cast(),
                    4,
                );
                assert_eq!(rc, 0, "PACKET_AUXDATA");
                let mut addr: libc::sockaddr_ll = std::mem::zeroed();
                addr.sll_family = libc::AF_PACKET as u16;
                addr.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
                addr.sll_ifindex = i32::try_from(index).unwrap();
                let len = std::mem::size_of::<libc::sockaddr_ll>() as u32;
                assert_eq!(libc::bind(fd, (&raw const addr).cast(), len), 0, "bind");
                let tv = libc::timeval {
                    tv_sec: 0,
                    tv_usec: 100_000,
                };
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_RCVTIMEO,
                    (&raw const tv).cast(),
                    std::mem::size_of::<libc::timeval>() as u32,
                );
                OwnedFd::from_raw_fd(fd)
            }
        }

        fn send(fd: &OwnedFd, frame: &[u8]) {
            // SAFETY: `frame` lives for the call.
            let n = unsafe { libc::send(fd.as_raw_fd(), frame.as_ptr().cast(), frame.len(), 0) };
            assert_eq!(usize::try_from(n).ok(), Some(frame.len()), "send");
        }

        /// The incoming frames within the timeout, each with the tag in its
        /// metadata (PACKET_AUXDATA) put back in.
        fn received(fd: &OwnedFd) -> Vec<Vec<u8>> {
            let mut out = Vec::new();
            loop {
                let mut buf = vec![0u8; 4096];
                let mut ctl = [0u64; 16];
                // SAFETY: plain old data.
                let mut from: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
                let mut iov = libc::iovec {
                    iov_base: buf.as_mut_ptr().cast(),
                    iov_len: buf.len(),
                };
                // SAFETY: every buffer lives for the call, with its length.
                let (n, vlan) = unsafe {
                    let mut msg: libc::msghdr = std::mem::zeroed();
                    msg.msg_name = (&raw mut from).cast();
                    msg.msg_namelen = std::mem::size_of::<libc::sockaddr_ll>() as u32;
                    msg.msg_iov = &raw mut iov;
                    msg.msg_iovlen = 1;
                    msg.msg_control = ctl.as_mut_ptr().cast();
                    msg.msg_controllen = std::mem::size_of_val(&ctl) as _;
                    let n = libc::recvmsg(fd.as_raw_fd(), &raw mut msg, 0);
                    let mut vlan = None;
                    let mut c = libc::CMSG_FIRSTHDR(&raw const msg);
                    while !c.is_null() {
                        if (*c).cmsg_level == libc::SOL_PACKET && (*c).cmsg_type == PACKET_AUXDATA {
                            let d = libc::CMSG_DATA(c).cast::<u32>();
                            let status = d.read_unaligned();
                            let tci = d.add(4).cast::<u16>().read_unaligned();
                            if status & TP_STATUS_VLAN_VALID != 0 {
                                vlan = Some(tci);
                            }
                        }
                        c = libc::CMSG_NXTHDR(&raw const msg, c);
                    }
                    (n, vlan)
                };
                let Ok(len) = usize::try_from(n) else { break };
                if from.sll_pkttype == libc::PACKET_OUTGOING {
                    continue;
                }
                buf.truncate(len);
                if let Some(tci) = vlan {
                    let [high, low] = tci.to_be_bytes();
                    buf.splice(12..12, [0x81, 0, high, low]);
                }
                out.push(buf);
            }
            out
        }

        /// `Udp6InCsumErrors` (`/proc/net/snmp6`): the tunnel packets over
        /// IPv6 dropped for a wrong checksum.
        fn udp6_csum_errors() -> u64 {
            let text = std::fs::read_to_string("/proc/net/snmp6").unwrap();
            text.lines()
                .filter_map(|l| l.split_once(char::is_whitespace))
                .find(|(n, _)| *n == "Udp6InCsumErrors")
                .and_then(|(_, v)| v.trim().parse().ok())
                .unwrap()
        }

        /// `InCsumErrors` of UDP (`/proc/net/snmp`, of the network namespace
        /// of the test): the tunnel packets dropped for a wrong checksum.
        fn udp_csum_errors() -> u64 {
            let text = std::fs::read_to_string("/proc/net/snmp").unwrap();
            let mut udp = text.lines().filter(|l| l.starts_with("Udp:"));
            let (names, values) = (udp.next().unwrap(), udp.next().unwrap());
            names
                .split_whitespace()
                .zip(values.split_whitespace())
                .find(|(n, _)| *n == "InCsumErrors")
                .and_then(|(_, v)| v.parse().ok())
                .unwrap()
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

        fn name(ecn: u8) -> &'static str {
            ["Not-ECT", "ECT(1)", "ECT(0)", "CE"][usize::from(ecn & 3)]
        }

        /// What an inner frame came out as: its VLAN, ECN, whether its IP
        /// header is the one sent but for the ECN bits (and an IPv4
        /// checksum right).
        #[derive(Debug, Clone, PartialEq, Eq)]
        struct Out {
            vid: Option<u16>,
            ecn: u8,
            intact: bool,
        }

        /// The inner frames from INNER_SRC among `frames`, as [`Out`],
        /// against the frame `sent` (that is in them).
        fn unpacked(frames: Vec<Vec<u8>>, sent: &[u8]) -> Vec<Out> {
            frames
                .into_iter()
                .filter(|f| f.len() == sent.len() && f[6..12] == INNER_SRC)
                .map(|f| {
                    let tagged = f[12..14] == [0x81, 0];
                    let vid = tagged.then(|| u16::from_be_bytes([f[14], f[15]]) & 0xfff);
                    let l3 = if tagged { 18 } else { 14 };
                    let v6 = f[l3 - 2..l3] == [0x86, 0xdd];
                    let (ecn, mask) = if v6 {
                        ((f[l3 + 1] >> 4) & 3, (l3 + 1, 0x30))
                    } else {
                        (f[l3 + 1] & 3, (l3 + 1, 0x03))
                    };
                    let mut a = f.clone();
                    let mut b = sent.to_vec();
                    for x in [&mut a, &mut b] {
                        x[mask.0] &= !mask.1;
                        if !v6 {
                            x[l3 + 10..l3 + 12].fill(0);
                        }
                        x[14..16].fill(0);
                    }
                    let sum_ok = v6 || checksum(&f[l3..l3 + 20]) == 0;
                    Out {
                        vid,
                        ecn,
                        intact: a == b && sum_ok,
                    }
                })
                .collect()
        }

        /// The outer ECN of the tunnel packets of `inner_src` among
        /// `frames`.
        fn outer_ecn(frames: Vec<Vec<u8>>) -> Vec<u8> {
            frames
                .into_iter()
                .filter(|f| f.len() > 64 && f[12..14] == [8, 0] && f[23] == 17)
                .filter(|f| f[36..38] == DPORT.to_be_bytes() && f[56..62] == INNER_SRC)
                .map(|f| f[15] & 3)
                .collect()
        }

        /// The tunnel: wlea (LOCAL) and wleb (REMOTE's side) a veth pair,
        /// wlevx over it; with VLAN filtering in the bridge (not on
        /// Raspberry Pi OS 11), wlevx and wlec (a trunk port, wled its far
        /// end) in VLANs 20 to 23, tagged. Encapsulation (frames into the
        /// tunnel through the bridge and straight into wlevx) and
        /// unpacking (tunnel packets with every outer and inner ECN, inner
        /// frames untagged and in each VLAN, IPv4 and IPv6) without a
        /// program on wlea, in words; then with the block of the uplink on
        /// wlea in both variants, tunnel packets without and with a UDP
        /// checksum: every inner frame as RFC 6040 says, in its VLAN,
        /// nothing else changed. veth hands the packets over unchecked
        /// (`CHECKSUM_NONE`): one whose checksum the block got wrong would
        /// be dropped (and counted in `InCsumErrors`).
        #[test]
        #[ignore = "needs CAP_NET_ADMIN, CAP_NET_RAW and CAP_BPF"]
        fn ecn_reaches_the_tagged_frames_inside() {
            let direct = restricted(crate::sys::bpf::probe_direct).is_ok();
            restricted_async(|| async move {
                let net = Netlink::connect().unwrap();
                net.create_veth("wlea", "wleb", LOCAL_MAC).await.unwrap();
                net.create_veth("wlec", "wled", [2, 0, 0, 0, 0xe0, 0x0c])
                    .await
                    .unwrap();
                let (a, b) = (index(&net, "wlea").await, index(&net, "wleb").await);
                let (c, d) = (index(&net, "wlec").await, index(&net, "wled").await);
                for l in [a, b, c, d] {
                    up(&net, l).await;
                }
                net.handle()
                    .address()
                    .add(a, IpAddr::V4(LOCAL), 24)
                    .execute()
                    .await
                    .unwrap();
                net.handle()
                    .neighbours()
                    .add(a, IpAddr::V4(REMOTE))
                    .link_layer_address(&REMOTE_MAC)
                    .execute()
                    .await
                    .unwrap();
                let params = VxlanParams {
                    vni: VNI,
                    port: DPORT,
                    source_port: None,
                    local6: None,
                };
                net.create_vxlan("wlevx", &params, false, 1450)
                    .await
                    .unwrap();
                let vx = index(&net, "wlevx").await;
                up(&net, vx).await;
                let remote = SocketAddrV4::new(REMOTE, DPORT);
                net.set_tunnel_remote(vx, "wlevx", DPORT, Some(remote.into()))
                    .await
                    .unwrap();
                let options = BridgeOptions {
                    vlan_filtering: true,
                    stp: false,
                    default_pvid: 0,
                    nf_call: false,
                    vlan_stats: false,
                };
                let bridged = net.create_bridge("wlebr", &options).await.is_ok();
                let br = if bridged {
                    index(&net, "wlebr").await
                } else {
                    0
                };
                if bridged {
                    let vlans: Vec<(u16, VlanFlags)> =
                        VLANS.iter().map(|v| (*v, VlanFlags::TAGGED)).collect();
                    for port in [c, vx] {
                        let update = LinkUpdate {
                            master: Some(Some(br)),
                            ..LinkUpdate::default()
                        };
                        net.update_link(port, &update).await.unwrap();
                        net.add_vlans(port, false, &vlans).await.unwrap();
                    }
                    up(&net, br).await;
                }
                let (at_b, at_d, at_vx) = (socket(b), socket(d), socket(vx));

                // Encapsulation: the outer ECN is the inner one (CE: ECT(0)),
                // untagged (the kernel's own), tagged as the bridge hands the
                // frame over (in words).
                let encap = |inside: u8| if inside == 3 { 2 } else { inside };
                for v6 in [false, true] {
                    for ecn in 0..4u8 {
                        send(&at_vx, &inner(v6, ecn, None));
                        let got = outer_ecn(received(&at_b));
                        assert_eq!(got, [encap(ecn)], "untagged, IPv6 {v6}, {}", name(ecn));
                    }
                }
                let mut encap_wrong = Vec::new();
                for vid in VLANS.into_iter().filter(|_| bridged) {
                    for v6 in [false, true] {
                        for ecn in 0..4u8 {
                            // (The bridge forwards as soon as its ports do.)
                            let mut got = Vec::new();
                            for _ in 0..20 {
                                send(&at_d, &inner(v6, ecn, Some(vid)));
                                got = outer_ecn(received(&at_b));
                                if !got.is_empty() {
                                    break;
                                }
                            }
                            if got != [encap(ecn)] {
                                let got: Vec<&str> = got.iter().map(|e| name(*e)).collect();
                                encap_wrong.push(format!(
                                    "VLAN {vid}, {} {}: outer {got:?}",
                                    if v6 { "IPv6" } else { "IPv4" },
                                    name(ecn)
                                ));
                            }
                        }
                    }
                }
                // What the kernel does, in one line (the console of
                // scripts/pi-kernels.sh shows the first one), then the
                // details.
                let mut summary = vec![if bridged {
                    format!(
                        "into the tunnel, tagged through the bridge: {} of {} not as inside",
                        encap_wrong.len(),
                        VLANS.len() * 8
                    )
                } else {
                    "no VLAN filtering in this kernel: nothing through a bridge".to_string()
                }];
                let mut details = encap_wrong;

                // Unpacking: every outer and inner ECN, untagged and in each
                // VLAN, IPv4 and IPv6; what arrives on wlevx.
                let at_wleb = socket(b);
                let unpack = |outer_ecn: u8, frame: &[u8], sum: bool| -> Vec<Out> {
                    send(&at_wleb, &outer(outer_ecn, frame, sum));
                    unpacked(received(&at_vx), frame)
                };
                let cases: Vec<(u8, bool, u8, Option<u16>)> = (0..4u8)
                    .flat_map(|o| {
                        [false, true].into_iter().flat_map(move |v6| {
                            (0..4u8).flat_map(move |i| {
                                [None, Some(VLANS[0]), Some(VLANS[2])]
                                    .into_iter()
                                    .map(move |vid| (o, v6, i, vid))
                            })
                        })
                    })
                    .collect();
                let expected = |&(o, _, i, vid): &(u8, bool, u8, Option<u16>)| -> Vec<Out> {
                    rfc6040(o, i)
                        .map(|ecn| Out {
                            vid,
                            ecn,
                            intact: true,
                        })
                        .into_iter()
                        .collect()
                };
                // What differs, by kind.
                let mut kinds: std::collections::BTreeMap<&str, usize> =
                    std::collections::BTreeMap::new();
                let mut wrong = 0;
                for case @ &(o, v6, i, vid) in &cases {
                    let got = unpack(o, &inner(v6, i, vid), false);
                    let want = expected(case);
                    if got == want {
                        continue;
                    }
                    wrong += 1;
                    // The untagged ones are the kernel's own.
                    assert!(vid.is_some(), "untagged: {got:?} instead of {want:?}");
                    let kind = match (got.as_slice(), want.as_slice()) {
                        ([], _) => "dropped",
                        (_, []) => "Not-ECT under CE passed",
                        ([g], _) if g.vid != vid => "VLAN changed",
                        ([g], _) if !g.intact => "header changed",
                        ([g], _) if g.ecn == i => "ECN outside not taken in",
                        _ => "other",
                    };
                    *kinds.entry(kind).or_default() += 1;
                    details.push(format!(
                        "outer {}, inner {} {} in {vid:?}: {got:?}",
                        name(o),
                        if v6 { "IPv6" } else { "IPv4" },
                        name(i)
                    ));
                }
                let kinds: Vec<String> = kinds.iter().map(|(k, n)| format!("{k} {n}")).collect();
                summary.push(format!(
                    "out of it without the program: {wrong} of {} not as RFC 6040 says ({})",
                    cases.len(),
                    if kinds.is_empty() {
                        "untagged ones as it says".to_string()
                    } else {
                        format!("all tagged: {}", kinds.join(", "))
                    }
                ));

                // With the block on the uplink: all of them, without and
                // with a UDP checksum.
                let csum_errors = udp_csum_errors();
                net.add_clsact(a).await.unwrap();
                let accesses: Vec<Access> = if direct {
                    Access::ALL.to_vec()
                } else {
                    vec![Access::Helper]
                };
                for access in accesses {
                    let spec = HookSpec {
                        ecn: Some(TunnelPackets {
                            l3: false,
                            v6: false,
                            ports: [DPORT].into(),
                        }),
                        access,
                        ..HookSpec::new(Direction::Ingress)
                    };
                    net.set_hook(a, &spec).await.unwrap();
                    for sum in [false, true] {
                        for case @ &(o, v6, i, vid) in &cases {
                            let got = unpack(o, &inner(v6, i, vid), sum);
                            assert_eq!(
                                got,
                                expected(case),
                                "{access:?}, UDP checksum {sum}: outer {}, inner {} {} in {vid:?}",
                                name(o),
                                if v6 { "IPv6" } else { "IPv4" },
                                name(i)
                            );
                        }
                    }
                }
                assert_eq!(udp_csum_errors(), csum_errors, "UDP checksum errors");
                summary.push(format!(
                    "with the program ({}, without and with a UDP checksum): as it says",
                    if direct { "both variants" } else { "helpers" }
                ));
                say!(
                    "{}: {}",
                    std::fs::read_to_string("/proc/sys/kernel/osrelease")
                        .unwrap_or_default()
                        .trim(),
                    summary.join("; ")
                );
                for line in &details {
                    say!("  {line}");
                }

                for link in [vx, a, c, br].into_iter().filter(|l| *l != 0) {
                    net.delete_link(link).await.unwrap();
                }
            });
        }

        /// Tunnel packets for this host over IPv4 and IPv6 through the
        /// block alone (`BPF_PROG_TEST_RUN`), without and with the way of
        /// IPv6, both variants: every outer and inner ECN, inner IPv4 and
        /// IPv6, untagged and tagged, without and with a UDP checksum. A
        /// tagged frame comes out as built with the outer ECN cleared and
        /// the inner one as RFC 6040 says, every checksum as computed anew
        /// (the UDP checksum over IPv6 the one it came with, but for a
        /// change inside: no pseudo header holds the traffic class), or is
        /// dropped; an untagged one, and one over IPv6 where the block does
        /// not look at IPv6, as it came. So does a tagged one for another
        /// host (to LOCAL_MAC here: a macvlan of the uplink), also one the
        /// block would write or drop.
        #[test]
        #[ignore = "needs CAP_BPF and CAP_PERFMON"]
        fn the_block_writes_as_rfc_6040_says_over_both_families() {
            let direct_without = restricted(crate::sys::bpf::probe_direct).is_ok();
            // For this host in a test run (built to LOCAL_MAC, for another
            // host there).
            let here = |mut f: Vec<u8>| {
                f[..6].copy_from_slice(&TEST_RUN_HOST);
                f
            };
            for access in Access::ALL {
                for with6 in [false, true] {
                    let spec = HookSpec {
                        ecn: Some(TunnelPackets {
                            l3: false,
                            v6: with6,
                            ports: [DPORT].into(),
                        }),
                        access,
                        ..HookSpec::new(Direction::Ingress)
                    };
                    let load = || hookgen::load(&spec, hookgen::Maps::default()).unwrap();
                    let prog = if access == Access::Direct && !direct_without {
                        restricted_perfmon(load)
                    } else {
                        restricted(load)
                    };
                    for outside6 in [false, true] {
                        let build: fn(u8, &[u8], bool) -> Vec<u8> =
                            if outside6 { outer6 } else { outer };
                        for (o, v6, i, vid, sum) in (0..4u8).flat_map(|o| {
                            [false, true].into_iter().flat_map(move |v6| {
                                (0..4u8).flat_map(move |i| {
                                    [None, Some(VLANS[1])].into_iter().flat_map(move |vid| {
                                        [false, true].map(move |sum| (o, v6, i, vid, sum))
                                    })
                                })
                            })
                        }) {
                            let sent = here(build(o, &inner(v6, i, vid), sum));
                            let looked_at = vid.is_some() && (with6 || !outside6);
                            let want = if looked_at {
                                rfc6040(o, i).map(|e| here(build(0, &inner(v6, e, vid), sum)))
                            } else {
                                Some(sent.clone())
                            };
                            let what = format!(
                                "{access:?}, IPv6 {with6}: outer {} {}, inner {} {} in {vid:?}, UDP checksum {sum}",
                                if outside6 { "IPv6" } else { "IPv4" },
                                name(o),
                                if v6 { "IPv6" } else { "IPv4" },
                                name(i)
                            );
                            let (ret, out) = test_run(&prog, &sent).unwrap();
                            match want {
                                None => assert_eq!(ret, TC_ACT_SHOT as u32, "{what}"),
                                Some(want) => {
                                    assert_eq!(ret, TC_ACT_UNSPEC as u32, "{what}");
                                    assert_eq!(out, want, "{what}");
                                }
                            }
                        }
                        // For another host: CE around ECT(0) (written for
                        // this host) and around Not-ECT (dropped), as they
                        // came.
                        for i in [2, 0] {
                            let sent = build(3, &inner(false, i, Some(VLANS[1])), true);
                            let what = format!(
                                "{access:?}, IPv6 {with6}: outer {} CE, inner IPv4 {} in VLAN {}, for another host",
                                if outside6 { "IPv6" } else { "IPv4" },
                                name(i),
                                VLANS[1]
                            );
                            let (ret, out) = test_run(&prog, &sent).unwrap();
                            assert_eq!(ret, TC_ACT_UNSPEC as u32, "{what}");
                            assert_eq!(out, sent, "{what}");
                        }
                    }
                }
            }
        }

        /// A tunnel over IPv6: wl6a (LOCAL6) and wl6b (REMOTE6's side) a
        /// veth pair, wl6vx over it (taking tunnel packets without a UDP
        /// checksum, `udp6zerocsumrx`). Tunnel packets with every outer and
        /// inner ECN, IPv4 and IPv6 inside, tagged, without and with a UDP
        /// checksum: without a program on wl6a, in words; then with the
        /// block of the uplink (the way of IPv6) on wl6a in both variants,
        /// every inner frame as RFC 6040 says, in its VLAN, nothing else
        /// changed, and no packet dropped by UDP for a wrong checksum (its
        /// outer ECN cleared, the checksum as it came).
        #[test]
        #[ignore = "needs CAP_NET_ADMIN, CAP_NET_RAW and CAP_BPF"]
        fn ecn_over_ipv6_reaches_the_tagged_frames_inside() {
            use rtnetlink::LinkVxlan;
            use rtnetlink::packet_route::address::AddressHeaderFlags;

            let direct = restricted(crate::sys::bpf::probe_direct).is_ok();
            restricted_async(|| async move {
                let net = Netlink::connect().unwrap();
                net.create_veth("wl6a", "wl6b", LOCAL_MAC).await.unwrap();
                let (a, b) = (index(&net, "wl6a").await, index(&net, "wl6b").await);
                for l in [a, b] {
                    up(&net, l).await;
                }
                // (No duplicate address detection: usable at once.)
                let mut add = net.handle().address().add(a, IpAddr::V6(LOCAL6), 64);
                add.message_mut().header.flags = AddressHeaderFlags::Nodad;
                add.execute().await.unwrap();
                let vxlan = LinkVxlan::new("wl6vx", VNI)
                    .port(DPORT)
                    .learning(false)
                    .local6(LOCAL6)
                    .remote6(REMOTE6)
                    .udp_zero_csum6_rx(true)
                    .mtu(1400)
                    .build();
                net.handle().link().add(vxlan).execute().await.unwrap();
                let vx = index(&net, "wl6vx").await;
                up(&net, vx).await;
                let (at_b, at_vx) = (socket(b), socket(vx));
                let unpack = |outer_ecn: u8, frame: &[u8], sum: bool| -> Vec<Out> {
                    send(&at_b, &outer6(outer_ecn, frame, sum));
                    unpacked(received(&at_vx), frame)
                };
                let vid = Some(VLANS[2]);
                let cases: Vec<(u8, bool, u8, bool)> = (0..4u8)
                    .flat_map(|o| {
                        [false, true].into_iter().flat_map(move |v6| {
                            (0..4u8)
                                .flat_map(move |i| [false, true].map(move |sum| (o, v6, i, sum)))
                        })
                    })
                    .collect();
                let expected = |o: u8, i: u8| -> Vec<Out> {
                    rfc6040(o, i)
                        .map(|ecn| Out {
                            vid,
                            ecn,
                            intact: true,
                        })
                        .into_iter()
                        .collect()
                };
                let csum_errors = udp6_csum_errors();
                let without = cases
                    .iter()
                    .filter(|&&(o, v6, i, sum)| {
                        unpack(o, &inner(v6, i, vid), sum) != expected(o, i)
                    })
                    .count();
                net.add_clsact(a).await.unwrap();
                let accesses: Vec<Access> = if direct {
                    Access::ALL.to_vec()
                } else {
                    vec![Access::Helper]
                };
                for access in accesses {
                    let spec = HookSpec {
                        ecn: Some(TunnelPackets {
                            l3: false,
                            v6: true,
                            ports: [DPORT].into(),
                        }),
                        access,
                        ..HookSpec::new(Direction::Ingress)
                    };
                    net.set_hook(a, &spec).await.unwrap();
                    for &(o, v6, i, sum) in &cases {
                        assert_eq!(
                            unpack(o, &inner(v6, i, vid), sum),
                            expected(o, i),
                            "{access:?}, UDP checksum {sum}: outer {}, inner {} {}",
                            name(o),
                            if v6 { "IPv6" } else { "IPv4" },
                            name(i)
                        );
                    }
                }
                assert_eq!(udp6_csum_errors(), csum_errors, "UDP checksum errors");
                say!(
                    "{}: over IPv6, tagged: without the program {without} of {} not as RFC 6040 says; with it ({}, without and with a UDP checksum): as it says",
                    std::fs::read_to_string("/proc/sys/kernel/osrelease")
                        .unwrap_or_default()
                        .trim(),
                    cases.len(),
                    if direct { "both variants" } else { "helpers" }
                );
                for link in [vx, a] {
                    net.delete_link(link).await.unwrap();
                }
            });
        }
    }
}
