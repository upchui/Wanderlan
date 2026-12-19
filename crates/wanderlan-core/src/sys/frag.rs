//! IPv4 packets too large for the path, split by the box itself (eBPF).
//!
//! A frame whose tunnel packet would be larger than the path MTU is
//! normally fragmented outside: the VXLAN interface sends without DF, the
//! peer puts the fragments together. Some paths lose fragments (a NAT, a
//! firewall, a provider). Towards such a peer a block ([`emit`], the first
//! after the split horizon and the drops of the local breakouts) of the
//! program on the egress of its tunnel interface ([`super::hook`])
//! splits an IPv4 packet that does not fit into IPv4 fragments that each
//! fit, DF cleared (as VPN gateways do); the destination host puts them
//! together. No tunnel packet needs fragmenting outside any more.
//!
//! It runs in the kernel: a frame that fits costs one comparison. The
//! limit is a constant of the code. What it leaves as it is (fragmented
//! outside as before):
//!
//! * frames with the VLAN tag in the frame, GSO packets but those of UDP
//!   (below);
//! * IPv4 with options;
//! * TCP and SCTP (TCP is clamped, and comes in GSO packets);
//! * where the daemon has no detour ([`super::detour`]): a packet whose
//!   checksum is still to be computed (below).
//!
//! A packet of a VM or container on the box itself (a tap or veth port of
//! the bridge) mostly comes with its checksum still to be computed
//! (`CHECKSUM_PARTIAL`: the field holds the sum of the pseudo header, the
//! kernel or the card computes the rest as it leaves): split, that would
//! be computed over one part only, or (in a part without the transport
//! header) at a place that is no longer in the frame (WireGuard warns and
//! drops it). The program tells such a frame exactly: `bpf_l4_csum_replace`
//! without the pseudo header changes nothing in it and the field in any
//! other ([`probe`]; at the header checksum of IPv4, which the split
//! writes anew, or the source MAC of IPv6, which the answer writes anew).
//! No helper can clear that state, so such a frame goes through the
//! detour (`bpf_redirect` to a veth without checksum offload, where the
//! kernel computes the checksum as on every such device, back into the
//! egress of its tunnel, [`super::detour`]) and is split as it comes back,
//! as any other. So does a GSO packet of UDP (from a socket with
//! `UDP_SEGMENT`, or put together by UDP GRO on its way) whose segments are
//! larger than the limit: the kernel cuts it there, each segment comes back
//! as a packet of its own. A frame that came back never goes again (where
//! it is still such a frame: as it is). Without the detour such a frame
//! stays as it is, as before.
//!
//! The split, from the last part to the first (as many as the packet needs,
//! up to the largest IPv4 packet: a frame larger than its interface comes
//! from a LAN of jumbo frames, or from where something before the box put
//! the fragments of a datagram together again, as the firewall of a
//! hypervisor does): the header is made that of
//! the part, a copy of the frame goes to the egress of the same interface
//! (`bpf_clone_redirect`), where the whole program runs again and this
//! block (before it only the split horizon and the drops of the breakouts,
//! which let the copy pass as its frame) removes the payload before the
//! part
//! (`bpf_skb_adjust_room`); the frame itself loses that part at its end
//! (`bpf_skb_change_tail`). What is left is the first part. The frame is
//! only cut at its end and a copy only before its part: kernels before 6.6
//! (Raspberry Pi OS 11: 5.15, 6.1) cannot cut the end of a frame that lost
//! bytes before its payload. A copy is told by its fragment offset and by
//! what it carries before its part: exactly the payload of the parts
//! before it (a multiple of the payload of a part). Any other frame longer
//! than its packet has a trailer (padding, the FCS a card left; a fragment
//! may have one too): the trailer is cut first, and the packet is split
//! as any other; a frame shorter than its packet says (cut, or a header
//! that lies) is left as it is. Before the first header is written, the
//! frame gets the hash of its flow (`bpf_get_hash_recalc`, from the header
//! of the packet): the parts keep it, so the tunnel sends them from the
//! source port of the flow, not from one of the fragments' own hash
//! (addresses only), and they are not reordered against the packets of the
//! flow. A datagram that was no fragment (no MF, offset 0) gets an ID of
//! its own for its parts (random, not 0): its sender may have given every
//! such datagram the same one (Linux sends those with DF from a socket
//! without a peer with 0), and the parts of two datagrams with one ID
//! would be put together wrong where a part is lost. Fragments keep theirs.
//!
//! IPv6 may only be split by its sender. An IPv6 packet too large is
//! answered as an IPv6 router answers it: the frame itself becomes an
//! ICMPv6 Packet Too Big with the limit (its start quoted, 1280 bytes in
//! all) and goes back into the bridge as if it came out of the tunnel
//! (`bpf_redirect` to the ingress), to the sender; the sender sends smaller
//! (UDP and ping fragmented, TCP with a smaller MSS). Not for an error, a
//! multicast frame or sender; not for a packet that fits in a frame with a
//! trailer; not where the limit is below the IPv6 minimum of 1280. A
//! packet whose checksum is still to be computed goes through the detour
//! first, as above (its answer would quote it with a checksum the kernel
//! then completes inside the quote, after the checksum of the answer was
//! computed), and so does a GSO packet of UDP whose segments are larger
//! than the limit: each of them is answered as it comes back.
//!
//! Where the program counts ([`super::hook::HookSpec::count`]), a frame
//! split, a Packet Too Big sent and a frame sent through the detour each
//! add one to their counter of the tunnel ([`super::hookgen::count`]): the
//! frame once, not each part (the copies never get to the split; a frame
//! that came back from the detour is split and counted as any other).
//!
//! The frame is read with `bpf_skb_load_bytes` and written with
//! `bpf_skb_store_bytes` in both variants of the programs (see
//! [`super::hookgen`]): a frame that fits costs no read, and the header of
//! a part is made on the stack. Several bytes of
//! the stack are written with one store of 8 (`st8`), and such a slot is
//! not written again in parts, not by a helper either, on any way through
//! the program: the verifier of 5.15 and 6.1 refuses that without
//! `CAP_PERFMON`.

use super::bpf::*;
use super::hook::{Count, Detour};
use crate::mtu;

/// The tc priority of the filter older versions had for this (on the egress
/// of tunnel interfaces; before the programs now, so the two never act on
/// one frame: it is removed once the program is in place).
pub const FRAG_PRIO: u16 = 0xC100;
/// Its handle.
pub const FRAG_HANDLE: u32 = 1;
/// Start of its name (the limit follows).
const NAME_PREFIX: &str = "wl-frag-";
/// A tunnel over IPv4 inside WireGuard.
const WIREGUARD_V4: mtu::Encap = mtu::Encap {
    family: mtu::Family::V4,
    wireguard: true,
};
/// The smallest limit worth splitting for, and the smallest of any path
/// ([`limit_for_pmtu`]): that of a path of the minimum IPv4 MTU through
/// WireGuard (458; 522 in the clear).
const MIN_LIMIT: u16 = match WIREGUARD_V4.inner_limit(mtu::PROBE_MIN) {
    Some(limit) => limit,
    None => 0,
};

/// The largest inner IP packet that fits a path of `pmtu` bytes of a
/// tunnel wrapped as `encap` (its family; inside WireGuard or not) without
/// fragmenting outside ([`mtu::Encap::inner_limit`], with WireGuard's
/// padding); `None` where every frame fits. At least what fits a path of
/// the minimum MTU of the family (every path carries it).
pub fn limit_for_pmtu(encap: mtu::Encap, pmtu: u16) -> Option<u16> {
    encap.inner_limit(pmtu.max(encap.family.probe_min()))
}

/// The name of the filter of an older version for `limit`.
pub fn filter_name(limit: u16) -> String {
    format!("{NAME_PREFIX}{limit}")
}

/// The limit of a filter of an older version, by its name.
pub fn limit_of(name: &str) -> Option<u16> {
    name.trim_end_matches('\0')
        .strip_prefix(NAME_PREFIX)?
        .parse()
        .ok()
}

/// The IPv4 header on the stack (8-byte aligned; every field naturally).
const HDR: i16 = -24;
/// The 2 bytes [`probe`] reads back.
const PROBE: i16 = -32;
const IP: i32 = 20;
/// The largest IPv4 packet (its length field): what the split takes. A
/// frame larger than its interface reaches it from a LAN of jumbo frames,
/// or where something before the box put the fragments of a datagram
/// together again (the firewall of a hypervisor), as one frame.
const IP_MAX: i32 = 65535;
/// The IPv6 header, the minimum MTU, and what a Packet Too Big quotes of
/// the packet (the answer fills the minimum MTU).
const IP6: i32 = 40;
const IPV6_MIN_MTU: i32 = 1280;
const ICMP6: i32 = 8;
const QUOTE: i32 = IPV6_MIN_MTU - IP6 - ICMP6;
// The stack of the IPv6 branch.
const S6_HDR: i16 = -104;
const S6_PSEUDO: i16 = -144;
const S6_ETH_IN: i16 = -160;
const S6_ETH_OUT: i16 = -176;
const S6_ICMP: i16 = -184;
const S6_L4: i16 = -192;
const S6_CSUM: i16 = -200;
/// A part of the message, for its checksum (a multiple of 4 bytes, as
/// `bpf_csum_diff` takes them; the message, 1240 bytes, too).
const S6_PART: i16 = -456;
const S6_PART_LEN: i32 = 256;

/// Writes `bytes` onto the stack at `at` (a multiple of 8) with one store.
/// Not with two: the verifier of Debian 12 (6.1 from about 6.1.80 on)
/// records a narrow store of a constant or bounded value at the start of an
/// 8-byte slot as a spilled register, and without `CAP_PERFMON` refuses
/// every narrow store into the rest of that slot after it ("attempt to
/// corrupt spilled pointer on stack"; later kernels refuse that only for
/// pointers). This store of a constant is such a spill itself, there and on
/// 5.15: after it, on no way through the program (the blocks after this
/// one too), may a narrow store or a helper (`bpf_skb_load_bytes`, which
/// writes byte by byte) write into that slot. The answer below leaves only
/// to `drop` or its end once it used `st8` (the test
/// `nothing_writes_into_a_spilled_slot` of [`super::hookgen`] follows every
/// way).
fn st8(a: &mut Asm, at: i16, bytes: [u8; 8]) {
    a.movi(
        R2,
        i32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
    );
    a.zext32(R2);
    a.movi(
        R3,
        i32::from_ne_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
    );
    a.alui(LSH, R3, 32);
    a.alu(OR, R2, R3);
    a.stx(Size::DW, R10, at, R2);
}

/// Copies `len` bytes (a multiple of 8) on the stack.
fn copy8(a: &mut Asm, from: i16, to: i16, len: i16) {
    for at in (0..len).step_by(8) {
        a.ldx(Size::DW, R2, R10, from + at);
        a.stx(Size::DW, R10, to + at, R2);
    }
}

/// `r0` = the ones' complement sum (`csum_diff`) of `len` bytes at stack
/// offset `at`, added to the sum in `seed` (a register, or none).
fn csum_stack(a: &mut Asm, at: i16, len: i32, seed: Option<u8>) {
    a.movi(R1, 0);
    a.movi(R2, 0);
    a.mov(R3, R10);
    a.alui(ADD, R3, i32::from(at));
    a.movi(R4, len);
    match seed {
        Some(r) => a.mov(R5, r),
        None => a.movi(R5, 0),
    }
    a.call(CSUM_DIFF);
}

/// Writes `len` bytes from stack offset `from` into the frame at `to`;
/// jumps to `failed` if that fails.
fn store(a: &mut Asm, to: i32, from: i16, len: i32, failed: Label) {
    a.mov(R1, R6);
    a.movi(R2, to);
    a.mov(R3, R10);
    a.alui(ADD, R3, i32::from(from));
    a.movi(R4, len);
    a.movi(R5, 0);
    a.call(SKB_STORE_BYTES);
    a.jmpi(JNE, R0, 0, failed);
}

/// The IPv6 branch (see the module doc): the frame becomes a Packet Too Big
/// to its sender (the program ends with the result of `bpf_redirect`;
/// counted where `count`), goes to `partial` (its checksum is still to be
/// computed), or stays as it is (`ok`).
fn ipv6(a: &mut Asm, l: i32, count: bool, partial: Label, ok: Label, drop: Label) {
    // (`l`: the largest packet sent on, and the MTU the answer gives.)
    let answer = a.label();
    // Not to multicast, not from multicast or nobody.
    load_bytes(a, 0, ETH, S6_ETH_IN, ok);
    a.ldx(Size::B, R2, R10, S6_ETH_IN);
    a.alui(AND, R2, 1);
    a.jmpi(JNE, R2, 0, ok);
    load_bytes(a, ETH, IP6, S6_HDR, ok);
    a.ldx(Size::B, R2, R10, S6_HDR);
    a.alui(RSH, R2, 4);
    a.jmpi(JNE, R2, 6, ok);
    // A packet that fits, in a frame with a trailer (padding, the FCS a
    // card left): as it is.
    a.ldx(Size::H, R2, R10, S6_HDR + 4);
    a.swap16(R2);
    a.alui(ADD, R2, IP6);
    a.jmpi(JLE, R2, l, ok);
    a.ldx(Size::B, R2, R10, S6_HDR + 8);
    a.jmpi(JEQ, R2, 0xff, ok);
    a.ldx(Size::DW, R2, R10, S6_HDR + 8);
    a.ldx(Size::DW, R3, R10, S6_HDR + 16);
    a.alu(OR, R2, R3);
    a.jmpi(JEQ, R2, 0, ok);
    // No error answers an error.
    a.ldx(Size::B, R2, R10, S6_HDR + 6);
    a.jmpi(JNE, R2, 58, answer);
    load_bytes(a, ETH + IP6, 1, S6_L4, ok);
    a.ldx(Size::B, R2, R10, S6_L4);
    a.jmpi(JLT, R2, 128, ok);

    // The answer. Its Ethernet header first: back to the sender (the
    // addresses of the frame, swapped), and the last way on to `ok` or
    // `partial` (a frame whose checksum is still to be computed, told by
    // the source MAC, which the answer writes anew); after the first `st8`
    // only `drop` or the end (see `st8`).
    a.bind(answer);
    load_bytes(a, 6, 6, S6_ETH_OUT, ok);
    load_bytes(a, 0, 6, S6_ETH_OUT + 6, ok);
    probe(a, 6, S6_ETH_IN + 6, S6_CSUM, partial, ok, drop);
    a.sti(
        Size::H,
        R10,
        S6_ETH_OUT + 12,
        i32::from(i16::from_ne_bytes([0x86, 0xdd])),
    );
    // Its pseudo header (from the original destination to its sender,
    // ICMPv6 of 1240 bytes) and its sum.
    copy8(a, S6_HDR + 24, S6_PSEUDO, 16);
    copy8(a, S6_HDR + 8, S6_PSEUDO + 16, 16);
    let [m0, m1] = u16::try_from(ICMP6 + QUOTE)
        .unwrap_or_default()
        .to_be_bytes();
    st8(a, S6_PSEUDO + 32, [0, 0, m0, m1, 0, 0, 0, 58]);
    csum_stack(a, S6_PSEUDO, 40, None);
    a.mov(R9, R0);
    // Its headers: IPv6 (hop limit 64), ICMPv6 Packet Too Big with the
    // limit.
    st8(a, S6_HDR, [0x60, 0, 0, 0, m0, m1, 58, 64]);
    copy8(a, S6_PSEUDO, S6_HDR + 8, 32);
    let [l0, l1, l2, l3] = u32::try_from(l).unwrap_or_default().to_be_bytes();
    st8(a, S6_ICMP, [2, 0, 0, 0, l0, l1, l2, l3]);
    // The frame: its start quoted, room for the new headers.
    a.mov(R1, R6);
    a.movi(R2, ETH + QUOTE);
    a.movi(R3, 0);
    a.call(SKB_CHANGE_TAIL);
    a.jmpi(JNE, R0, 0, drop);
    a.mov(R1, R6);
    a.movi(R2, IP6 + ICMP6);
    a.movi(R3, BPF_ADJ_ROOM_MAC);
    a.movi(R4, 0);
    a.call(SKB_ADJUST_ROOM);
    a.jmpi(JNE, R0, 0, drop);
    store(a, 0, S6_ETH_OUT, ETH, drop);
    store(a, ETH, S6_HDR, IP6, drop);
    store(a, ETH + IP6, S6_ICMP, ICMP6, drop);
    // The checksum over the message, read from the frame onto the stack a
    // part at a time (not read directly: see the module doc).
    let total = ETH + IP6 + ICMP6 + QUOTE;
    let mut at = ETH + IP6;
    while at < total {
        let len = (total - at).min(S6_PART_LEN);
        load_bytes(a, at, len, S6_PART, drop);
        a.movi(R1, 0);
        a.movi(R2, 0);
        a.mov(R3, R10);
        a.alui(ADD, R3, i32::from(S6_PART));
        a.movi(R4, len);
        a.mov(R5, R9);
        a.call(CSUM_DIFF);
        a.mov(R9, R0);
        at += len;
    }
    a.mov(R0, R9);
    a.zext32(R0);
    fold16(a, R0, R1);
    a.alui(XOR, R0, 0xffff);
    a.stx(Size::H, R10, S6_CSUM, R0);
    store(a, ETH + IP6 + 2, S6_CSUM, 2, drop);
    if count {
        super::hookgen::count(a, Count::PacketTooBig);
    }
    // Back to the sender, as if it came out of the tunnel.
    a.ldx(Size::W, R1, R6, SKB_IFINDEX);
    a.movi(R2, BPF_F_INGRESS);
    a.call(REDIRECT);
    a.exit();
}

/// Whether the checksum of the frame is still to be computed
/// (`CHECKSUM_PARTIAL`; then on to `partial`): `bpf_l4_csum_replace`
/// without the pseudo header changes nothing in such a frame, and in any
/// other the 2 bytes at `at` (as if a field of 0 became 1: never the same
/// bytes after it). Those were `orig` (on the stack) before; they are read
/// back into `scratch`. Where the helper fails (nothing written) on to
/// `failed`, where the bytes cannot be read back to `drop`. The bytes at
/// `at` must be ones every way after this writes anew (but those to
/// `partial` and `failed`).
pub(super) fn probe(
    a: &mut Asm,
    at: i32,
    orig: i16,
    scratch: i16,
    partial: Label,
    failed: Label,
    drop: Label,
) {
    a.mov(R1, R6);
    a.movi(R2, at);
    a.movi(R3, 0);
    a.movi(R4, 1);
    a.movi(R5, 2);
    a.call(L4_CSUM_REPLACE);
    a.jmpi(JNE, R0, 0, failed);
    load_bytes(a, at, 2, scratch, drop);
    a.ldx(Size::H, R2, R10, scratch);
    a.ldx(Size::H, R3, R10, orig);
    a.jmp(JEQ, R2, R3, partial);
}

/// `r` = `r` folded to 16 bits twice (ones' complement), with `tmp`.
pub(super) fn fold16(a: &mut Asm, r: u8, tmp: u8) {
    for _ in 0..2 {
        a.mov(tmp, r);
        a.alui(RSH, tmp, 16);
        a.alui(AND, r, 0xffff);
        a.alu(ADD, r, tmp);
    }
}

/// Computes the checksum of the header on the stack and writes it back
/// into the frame; jumps to `failed` if that fails.
fn store_header(a: &mut Asm, failed: Label) {
    a.sti(Size::H, R10, HDR + 10, 0);
    a.movi(R1, 0);
    a.movi(R2, 0);
    a.mov(R3, R10);
    a.alui(ADD, R3, i32::from(HDR));
    a.movi(R4, IP);
    a.movi(R5, 0);
    a.call(CSUM_DIFF);
    a.zext32(R0);
    fold16(a, R0, R1);
    a.alui(XOR, R0, 0xffff);
    a.stx(Size::H, R10, HDR + 10, R0);
    a.mov(R1, R6);
    a.movi(R2, ETH);
    a.mov(R3, R10);
    a.alui(ADD, R3, i32::from(HDR));
    a.movi(R4, IP);
    a.movi(R5, 0);
    a.call(SKB_STORE_BYTES);
    a.jmpi(JNE, R0, 0, failed);
}

/// The block for packets larger than `limit` bytes (IP packet), r6 the
/// skb: on to `ok` with the frame (split, the first part, or as it was);
/// to `drop` where a part left already and the rest cannot be made right.
/// Nothing is left in the registers. Only blocks that decide the same for a
/// copy as for its frame may come before it (the split horizon, the drops
/// of the local breakouts): the copies
/// it sends go through the whole program again, are trimmed here and then
/// meet every later block once, as every part does. So does a frame that
/// comes back from the `detour` (where there is one; the program ends
/// where a frame goes there). With `count`, a frame split, a Packet Too Big
/// sent and a frame sent through the detour are counted.
///
/// `later` (with `whole` and a detour, [`remembers`]): the tunnel packet is
/// cut on the WireGuard device, not by the kernel ([`super::bundle`]). So a
/// frame whose checksum is still to be computed goes through the detour
/// before it goes whole, a GSO packet of UDP with large segments too, and
/// so do the smaller frames of their flow for [`BEHIND_MS`] after them, so
/// that none passes them; nothing is counted as split here.
pub(super) fn emit(
    a: &mut Asm,
    limit: u16,
    (whole, later): (bool, bool),
    count: bool,
    detour: Option<Detour>,
    ok: Label,
    drop: Label,
) {
    let l = i32::from(limit.max(MIN_LIMIT));
    // The payload of every part but the last: a multiple of 8.
    let chunk = (l - IP) & !7;
    // Up to the largest IPv4 packet (see [`IP_MAX`]).
    let parts = (IP_MAX - IP + chunk - 1) / chunk;
    let packet = a.label();
    let trailer = a.label();
    let split = a.label();
    let v6 = a.label();
    // Split between the boxes (`whole`): a frame of up to a full one goes
    // on whole, marked so (see [`emit_whole`]); only a larger one is split
    // or answered here. IPv6 is answered only where the limit (the size
    // the answer gives) is not below its minimum.
    let (answer6, with_v6) = if whole {
        (FULL, true)
    } else {
        (l, l >= IPV6_MIN_MTU)
    };
    let in_parts = if whole { a.label() } else { ok };
    // A GSO packet that is not split here (split between the boxes:
    // marked, not counted: its segments are cut and fragmented as the
    // kernel finds them).
    let mark = if whole { a.label() } else { ok };
    // A frame whose checksum is still to be computed: through the detour,
    // else as it is; and so a GSO packet of UDP with segments too large.
    let partial = if detour.is_some() { a.label() } else { ok };
    let gso = if detour.is_some() || whole {
        a.label()
    } else {
        ok
    };

    let later = remembers(whole, later, detour);
    let fits = if later { a.label() } else { ok };
    // A frame that fits goes on at once, and so does a GSO packet (cut
    // into segments later; by its size: the count of segments of one from
    // a tap, vhost or veth may still be 0 here) but one of UDP.
    a.ldx(Size::W, R2, R6, SKB_LEN);
    a.jmpi(JLE, R2, ETH + l, fits);
    a.ldx(Size::W, R2, R6, SKB_GSO_SIZE);
    a.jmpi(JNE, R2, 0, gso);
    a.ldx(Size::W, R2, R6, SKB_PROTOCOL);
    if with_v6 {
        a.jmpi(JEQ, R2, i32::from(0x86ddu16.to_be()), v6);
    }
    // Neither IPv4 nor IPv6 (also a frame with its VLAN tag in it), and
    // IPv4 with options: as it is (split between the boxes: whole, where
    // it is not larger than a full frame with a tag).
    let other = if whole { a.label() } else { ok };
    a.jmpi(JNE, R2, i32::from(0x0800u16.to_be()), other);
    // The IP header onto the stack.
    load_bytes(a, ETH, IP, HDR, ok);
    a.ldx(Size::B, R2, R10, HDR);
    a.jmpi(JNE, R2, 0x45, other);
    // r7: the length of the packet; r8: flags and fragment offset.
    a.ldx(Size::H, R7, R10, HDR + 2);
    a.swap16(R7);
    a.ldx(Size::H, R8, R10, HDR + 6);
    a.swap16(R8);
    // A frame longer than its packet (r2 its end): a copy made below, or
    // one with a trailer. A copy is a fragment whose header says its part,
    // the end of the frame, after exactly the payload of the parts before
    // it (k of them, 1 to parts − 1: a multiple of the chunk): that goes.
    // One shorter (cut, a header that lies) is left as it is (the stack
    // drops it).
    a.mov(R2, R7);
    a.alui(ADD, R2, ETH);
    a.ldx(Size::W, R3, R6, SKB_LEN);
    a.jmp(JGT, R2, R3, ok);
    a.jmp(JEQ, R2, R3, packet);
    a.mov(R4, R8);
    a.alui(AND, R4, 0x1fff);
    a.jmpi(JEQ, R4, 0, trailer);
    a.mov(R4, R3);
    a.alu(SUB, R4, R2);
    a.jmpi(JGT, R4, (parts - 1) * chunk, trailer);
    a.mov(R5, R4);
    a.alui(MOD, R5, chunk);
    a.jmpi(JNE, R5, 0, trailer);
    // The kernel takes out at most 0xfff bytes at a time
    // (`bpf_skb_adjust_room`): r7 what is still to go.
    a.mov(R7, R4);
    let last = a.label();
    for _ in 0..(IP_MAX - 1) / ROOM_STEP {
        a.jmpi(JLE, R7, ROOM_STEP, last);
        a.mov(R1, R6);
        a.movi(R2, -ROOM_STEP);
        a.movi(R3, 0);
        a.movi(R4, 0);
        a.call(SKB_ADJUST_ROOM);
        a.jmpi(JNE, R0, 0, drop);
        a.alui(ADD, R7, -ROOM_STEP);
    }
    a.bind(last);
    a.movi(R2, 0);
    a.alu(SUB, R2, R7);
    a.mov(R1, R6);
    a.movi(R3, 0);
    a.movi(R4, 0);
    a.call(SKB_ADJUST_ROOM);
    a.jmpi(JNE, R0, 0, drop);
    a.ja(ok);
    // Anything else after the packet (padding, the FCS a card left, also
    // behind a fragment) is cut, before anything else is done to the frame
    // (see the module doc); then it is a packet as any other.
    a.bind(trailer);
    a.mov(R1, R6);
    a.movi(R3, 0);
    a.call(SKB_CHANGE_TAIL);
    a.jmpi(JNE, R0, 0, ok);
    a.bind(packet);
    a.jmpi(JLE, R7, l, ok);
    // Split between the boxes: a packet of up to a full frame whole (a copy
    // made below, trimmed above, never gets here).
    if whole {
        a.jmpi(JLE, R7, FULL, in_parts);
    }
    a.mov(R2, R8);
    a.alui(AND, R2, 0x1fff);
    a.jmpi(JNE, R2, 0, split);
    // The first part (or the whole) of a datagram: TCP and SCTP as they
    // are.
    a.ldx(Size::B, R3, R10, HDR + 9);
    a.jmpi(JEQ, R3, 6, ok);
    a.jmpi(JEQ, R3, 132, ok);

    // The parts from the last to the first: each a copy that leaves at
    // once (it loses the payload before its part, see above), then the
    // frame loses that part at its end. The frame itself is only ever cut
    // at its end, a copy only before its part: kernels before 6.6 cannot
    // cut the end of a frame that lost bytes before (its transport header
    // stays behind).
    a.bind(split);
    // Its checksum still to be computed (told by the header checksum, which
    // every part gets anew below): not split here (see the module doc).
    probe(a, ETH + 10, HDR + 10, PROBE, partial, ok, drop);
    if count {
        super::hookgen::count(a, Count::Split);
    }
    // The hash of the flow, while the header is still that of the packet
    // (computed where the frame has none yet): every part keeps it (the
    // copies with the frame), so the tunnel sends them from the source port
    // of their flow, as the packets of the flow before and after them.
    // Computed for the fragments, it would be another (of the addresses
    // alone).
    a.mov(R1, R6);
    a.call(GET_HASH_RECALC);
    // A datagram that was no fragment (no MF, offset 0): an ID of its own,
    // random and not 0, in every part (see the module doc).
    let keep_id = a.label();
    let id = a.label();
    a.mov(R2, R8);
    a.alui(AND, R2, 0x3fff);
    a.jmpi(JNE, R2, 0, keep_id);
    a.call(GET_PRANDOM_U32);
    a.mov(R2, R0);
    a.alui(AND, R2, 0xffff);
    a.jmpi(JNE, R2, 0, id);
    a.movi(R2, 1);
    a.bind(id);
    a.stx(Size::H, R10, HDR + 4, R2);
    a.bind(keep_id);
    // r7 from here: whether a part left already (the last one leaves
    // first). Each part reads the frame as it is now (the length of the
    // packet before it is cut, then the end of the part before): the
    // verifier then meets the same few states at the start of each part,
    // where with the packet's length in a register it would follow one way
    // per part through all of them (instructions processed by the square
    // of the parts).
    a.movi(R7, 0);
    for k in (1..parts).rev() {
        let skip = a.label();
        let size = a.label();
        let more = a.label();
        // r3: the payload from this part on.
        a.ldx(Size::W, R3, R6, SKB_LEN);
        a.alui(ADD, R3, -(ETH + IP));
        a.jmpi(JLE, R3, k * chunk, skip);
        a.alui(ADD, R3, -(k * chunk));
        a.mov(R2, R3);
        a.jmpi(JLE, R2, chunk, size);
        a.movi(R2, chunk);
        a.bind(size);
        a.alui(ADD, R2, IP);
        a.swap16(R2);
        a.stx(Size::H, R10, HDR + 2, R2);
        // MF but on the last part, which keeps the packet's own.
        a.movi(R4, 0x2000);
        a.jmpi(JNE, R7, 0, more);
        a.jmpi(JGT, R3, chunk, more);
        a.mov(R4, R8);
        a.alui(AND, R4, 0x2000);
        a.bind(more);
        a.movi(R7, 1);
        a.mov(R2, R8);
        a.alui(AND, R2, 0x1fff);
        a.alui(ADD, R2, k * chunk / 8);
        a.alu(OR, R2, R4);
        a.swap16(R2);
        a.stx(Size::H, R10, HDR + 6, R2);
        store_header(a, drop);
        a.mov(R1, R6);
        a.ldx(Size::W, R2, R6, SKB_IFINDEX);
        a.movi(R3, 0);
        a.call(CLONE_REDIRECT);
        a.jmpi(JNE, R0, 0, drop);
        a.mov(R1, R6);
        a.movi(R2, ETH + IP + k * chunk);
        a.movi(R3, 0);
        a.call(SKB_CHANGE_TAIL);
        a.jmpi(JNE, R0, 0, drop);
        a.bind(skip);
    }
    // The first part is what is left of the frame.
    a.movi(R2, IP + chunk);
    a.swap16(R2);
    a.stx(Size::H, R10, HDR + 2, R2);
    a.mov(R2, R8);
    a.alui(AND, R2, 0x1fff);
    a.alui(OR, R2, 0x2000);
    a.swap16(R2);
    a.stx(Size::H, R10, HDR + 6, R2);
    store_header(a, drop);
    a.ja(ok);

    if with_v6 {
        a.bind(v6);
        if whole {
            // Up to a full frame (with a tag, or a trailer) whole.
            a.ldx(Size::W, R2, R6, SKB_LEN);
            a.jmpi(JLE, R2, ETH + 4 + FULL, in_parts);
        }
        ipv6(a, answer6, count, partial, ok, drop);
    }

    if whole {
        a.bind(other);
        a.ldx(Size::W, R2, R6, SKB_LEN);
        a.jmpi(JLE, R2, ETH + 4 + FULL, in_parts);
        a.ja(ok);
    }

    if detour.is_some() || whole {
        // A GSO packet of UDP whose segments (without IP options or
        // extension headers) are larger than the limit: through the detour,
        // which cuts it (split between the boxes: whole, where its segments
        // are not larger than a full frame; the kernel cuts it and
        // fragments the tunnel packets). Without the detour as it is. Any
        // other GSO packet as it is (split between the boxes: whole; TCP is
        // clamped, its segments fit).
        a.bind(gso);
        let gso4 = a.label();
        let large = if detour.is_some() { partial } else { ok };
        // Segments larger than the limit: r2 the size of one.
        let big = a.label();
        a.ldx(Size::W, R2, R6, SKB_PROTOCOL);
        a.jmpi(JEQ, R2, i32::from(0x0800u16.to_be()), gso4);
        if with_v6 {
            a.jmpi(JNE, R2, i32::from(0x86ddu16.to_be()), mark);
            load_bytes(a, ETH, 8, S6_HDR, ok);
            a.ldx(Size::B, R2, R10, S6_HDR);
            a.alui(RSH, R2, 4);
            a.jmpi(JNE, R2, 6, mark);
            a.ldx(Size::B, R2, R10, S6_HDR + 6);
            a.jmpi(JNE, R2, 17, mark);
            a.ldx(Size::W, R2, R6, SKB_GSO_SIZE);
            a.alui(ADD, R2, IP6 + 8);
            a.jmpi(JGT, R2, l, big);
            a.ja(ok);
        } else {
            a.ja(mark);
        }
        // (IPv4 UDP: of a socket with `UDP_SEGMENT`, UDP GRO, and the
        // fragments of a datagram in one GSO packet, the legacy UFO of a
        // tap or virtio: each segment carries at most the size more than
        // the header, the first fragment its UDP header in it.)
        a.bind(gso4);
        load_bytes(a, ETH, IP, HDR, ok);
        a.ldx(Size::B, R2, R10, HDR);
        a.jmpi(JNE, R2, 0x45, mark);
        a.ldx(Size::B, R2, R10, HDR + 9);
        a.jmpi(JNE, R2, 17, mark);
        a.ldx(Size::W, R2, R6, SKB_GSO_SIZE);
        a.alui(ADD, R2, IP + 8);
        a.jmpi(JGT, R2, l, big);
        a.ja(ok);
        a.bind(big);
        if whole && !later {
            a.jmpi(JLE, R2, FULL, in_parts);
        }
        a.ja(large);
    }

    if whole {
        a.bind(in_parts);
        if later {
            complete(a, partial, drop);
        }
        emit_whole(a, count && !later, ok);
        a.bind(mark);
        emit_whole(a, false, ok);
    }

    if let Some(d) = detour {
        a.bind(partial);
        if later {
            remember(a, d, ok);
        }
        super::detour::emit_send(a, d, count, ok);
        if later {
            a.bind(fits);
            behind(a, d, ok);
        }
    }
}

/// Whether a tunnel's program remembers the flows it sent through the
/// detour ([`super::bundle::FLOW_MAP`]): where the packets are cut later.
pub(super) fn remembers(whole: bool, later: bool, detour: Option<Detour>) -> bool {
    whole && later && detour.is_some()
}

/// How long (about a millisecond each) the smaller frames of a flow follow
/// one of it through the detour.
const BEHIND_MS: i32 = 50;
/// The stack of the memory of the flows: the index of a slot, its value
/// (the hash in the low half, the time in the high), the source MAC.
const S_SLOT: i16 = -208;
const S_FLOW: i16 = -216;
const S_MAC: i16 = -224;
const S_SEEN: i16 = -232;

/// On to `partial` with a frame whose checksum is still to be computed
/// ([`probe`], at its source MAC, which stays as it was); on after it with
/// any other.
fn complete(a: &mut Asm, partial: Label, drop: Label) {
    let no = a.label();
    load_bytes(a, 6, 2, S_MAC, no);
    probe(a, 6, S_MAC, S_SEEN, partial, no, drop);
    store(a, 6, S_MAC, 2, drop);
    a.bind(no);
}

/// r0 = the slot `slot` (a register) of [`super::bundle::FLOW_MAP`], on to
/// `none` where there is none.
fn flow_slot(a: &mut Asm, slot: u8, none: Label) {
    a.stx(Size::DW, R10, S_SLOT, slot);
    a.ld_map_fd(R1, MAP_BU_FLOW);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(S_SLOT));
    a.call(MAP_LOOKUP_ELEM);
    a.jmpi(JEQ, R0, 0, none);
}

/// Notes the flow of the frame that goes through the detour (the last of
/// its slot, and of all); one that came back from it on to `ok`.
fn remember(a: &mut Asm, d: Detour, ok: Label) {
    let done = a.label();
    a.ldx(Size::W, R2, R6, SKB_INGRESS_IFINDEX);
    a.jmpi(JEQ, R2, i32::try_from(d.back).unwrap_or(-1), ok);
    a.mov(R1, R6);
    a.call(GET_HASH_RECALC);
    a.mov(R7, R0);
    a.call(KTIME_GET_NS);
    a.alui(RSH, R0, 20);
    a.alui(LSH, R0, 32);
    a.alu(OR, R0, R7);
    a.stx(Size::DW, R10, S_FLOW, R0);
    a.alui(AND, R7, super::bundle::FLOWS - 1);
    flow_slot(a, R7, done);
    a.ldx(Size::DW, R1, R10, S_FLOW);
    a.stx(Size::DW, R0, 0, R1);
    a.movi(R7, super::bundle::FLOWS);
    flow_slot(a, R7, done);
    a.ldx(Size::DW, R1, R10, S_FLOW);
    a.stx(Size::DW, R0, 0, R1);
    a.bind(done);
}

/// A frame that fits: through the detour where one of its flow went there a
/// moment ago, else on to `ok` (one look at the slot of the latest of all
/// where there was none).
fn behind(a: &mut Asm, d: Detour, ok: Label) {
    a.movi(R7, super::bundle::FLOWS);
    flow_slot(a, R7, ok);
    a.ldx(Size::DW, R7, R0, 0);
    a.jmpi(JEQ, R7, 0, ok);
    a.call(KTIME_GET_NS);
    a.alui(RSH, R0, 20);
    a.mov(R8, R0);
    a.alui(RSH, R7, 32);
    a.alu32(SUB, R0, R7);
    a.jmpi(JGT, R0, BEHIND_MS, ok);
    a.ldx(Size::W, R2, R6, SKB_INGRESS_IFINDEX);
    a.jmpi(JEQ, R2, i32::try_from(d.back).unwrap_or(-1), ok);
    a.mov(R1, R6);
    a.call(GET_HASH_RECALC);
    a.mov(R7, R0);
    a.alui(AND, R7, super::bundle::FLOWS - 1);
    a.stx(Size::DW, R10, S_FLOW, R0);
    flow_slot(a, R7, ok);
    a.ldx(Size::W, R1, R0, 0);
    a.ldx(Size::DW, R2, R10, S_FLOW);
    a.jmp(JNE, R1, R2, ok);
    a.ldx(Size::W, R1, R0, 4);
    a.alu32(SUB, R8, R1);
    a.jmpi(JGT, R8, BEHIND_MS, ok);
    super::detour::emit_send(a, d, false, ok);
}

/// A full frame: the largest IP packet a frame of an interface of 1500
/// bytes carries.
const FULL: i32 = 1500;

/// The most `bpf_skb_adjust_room` takes out of a frame at a time (it takes
/// no more than 0xfff bytes).
const ROOM_STEP: i32 = 4088;

/// A frame larger than the limit that goes whole to a peer that takes its
/// tunnel packets in parts (`whole` of [`emit`]): the kernel fragments its
/// VXLAN packet between the inner addresses of the two boxes, inside
/// WireGuard (the route to the peer has the MTU of the path through
/// WireGuard), and the peer puts it together before VXLAN; the frame
/// arrives as it left. It is marked `PACKET_HOST` first: the VXLAN driver
/// answers a frame of a bridge larger than its route (IPv4 with DF, every
/// IPv6) with an ICMP error as from the path and drops it
/// (`skb_tunnel_check_pmtu`), but not a frame for this host; the mark goes
/// with the encapsulation (`skb_scrub_packet`). Counted as split; on to
/// `ok`.
fn emit_whole(a: &mut Asm, count: bool, ok: Label) {
    if count {
        super::hookgen::count(a, Count::Split);
    }
    a.mov(R1, R6);
    a.movi(R2, PACKET_HOST);
    a.call(SKB_CHANGE_TYPE);
    a.ja(ok);
}

/// The program of an older version (a filter of its own, `TC_ACT_OK` at
/// the end): for the tests of the migration.
#[cfg(test)]
pub(super) fn legacy_program(limit: u16) -> Vec<Insn> {
    let mut a = Asm::default();
    let ok = a.label();
    let drop = a.label();
    a.mov(R6, R1);
    emit(&mut a, limit, (false, false), false, None, ok, drop);
    // Parts left already: the rest with the wrong header is worth nothing.
    a.bind(drop);
    a.movi(R0, TC_ACT_SHOT);
    a.exit();
    a.bind(ok);
    a.movi(R0, TC_ACT_OK);
    a.exit();
    a.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::hook::HookSpec;
    use crate::sys::hookgen;
    use crate::sys::tc::Direction;

    #[test]
    fn the_limit_follows_the_path() {
        const V4: mtu::Encap = mtu::Encap::plain(mtu::Family::V4);
        const V6: mtu::Encap = mtu::Encap::plain(mtu::Family::V6);
        assert_eq!(limit_for_pmtu(V4, 1500), Some(1446));
        assert_eq!(limit_for_pmtu(V4, 1400), Some(1346));
        assert_eq!(limit_for_pmtu(V4, 1554), None, "a full frame fits");
        assert_eq!(limit_for_pmtu(V4, 9000), None);
        assert_eq!(limit_for_pmtu(V4, 300), Some(522), "the IPv4 minimum");
        // Over IPv6 the outer header takes 20 bytes more.
        assert_eq!(limit_for_pmtu(V6, 1500), Some(1426));
        assert_eq!(limit_for_pmtu(V6, 1554), Some(1480));
        assert_eq!(limit_for_pmtu(V6, 1574), None, "a full frame fits");
        assert_eq!(limit_for_pmtu(V6, 1000), Some(1206), "the IPv6 minimum");
        // Inside WireGuard: its headers, the VXLAN over IPv4 and the
        // padding to a multiple of 16 (none for a full packet of its device).
        let wg = WIREGUARD_V4;
        assert_eq!(limit_for_pmtu(wg, 1500), Some(1386));
        assert_eq!(limit_for_pmtu(wg, 1515), Some(1386));
        assert_eq!(limit_for_pmtu(wg, 1613), Some(1498));
        assert_eq!(limit_for_pmtu(wg, 1614), None, "a full frame fits");
        // The smallest limit there is: the program splits from it on.
        assert_eq!(limit_for_pmtu(wg, 300), Some(MIN_LIMIT));
        assert_eq!(MIN_LIMIT, 458);
        assert_eq!(filter_name(1446), "wl-frag-1446");
        assert_eq!(limit_of("wl-frag-1446\0"), Some(1446));
        assert_eq!(limit_of("other"), None);
    }

    fn spec(limit: u16) -> HookSpec {
        HookSpec {
            frag: Some(limit),
            ..HookSpec::new(Direction::Egress)
        }
    }

    /// The program of a tunnel whose frames go whole to a peer that
    /// reassembles their tunnel packets.
    fn whole_spec(limit: u16) -> HookSpec {
        HookSpec {
            whole: true,
            ..spec(limit)
        }
    }

    #[test]
    fn the_program_is_whole() {
        for limit in [MIN_LIMIT, 1346, 1446] {
            let program = hookgen::program(&spec(limit));
            let legacy = legacy_program(limit);
            assert_eq!(
                program.len(),
                legacy.len(),
                "the same block, other ends ({limit})"
            );
            let insns = program;
            // The parts up to the largest IPv4 packet, unrolled: under 60
            // instructions each (152 at the smallest limit, 49 at 1386).
            let parts =
                (IP_MAX - IP + ((i32::from(limit) - IP) & !7) - 1) / ((i32::from(limit) - IP) & !7);
            let most = 1000 + 60 * usize::try_from(parts).unwrap_or(0);
            assert!(
                insns.len() < most,
                "{} instructions at limit {limit} ({parts} parts)",
                insns.len()
            );
            // Split between the boxes: a few more (the mark; below the
            // minimum of IPv6 its answer too).
            let whole = hookgen::program(&whole_spec(limit));
            let more = whole.len().saturating_sub(insns.len());
            assert!((1..400).contains(&more), "{more} more at limit {limit}");
            // IPv6 is answered only where the limit is not below its minimum.
            let v6 = insns
                .iter()
                .any(|i| i.code == JMP | JEQ | K && i.imm == i32::from(0x86ddu16.to_be()));
            assert_eq!(v6, limit >= 1280, "IPv6 branch at limit {limit}");
            assert_eq!(insns.last().map(|i| i.code), Some(JMP | EXIT));
            for (at, insn) in insns.iter().enumerate() {
                let class = insn.code & 0x07;
                let op = insn.code & 0xf0;
                if class == JMP && op != CALL && op != EXIT {
                    let target = i64::try_from(at).unwrap_or(0) + 1 + i64::from(insn.off);
                    assert!(
                        (0..i64::try_from(insns.len()).unwrap_or(0)).contains(&target),
                        "jump at {at} leaves the program"
                    );
                }
            }
            // The limit is in the first comparison (Ethernet header and
            // packet).
            assert_eq!(insns[2].imm, 14 + i32::from(limit));
        }
        // Little-endian: destination register in the low nibble.
        let first = hookgen::program(&spec(1446))[0];
        assert_eq!(first.bytes()[..2], [ALU64 | MOV | X, (R1 << 4) | R6]);
    }

    /// The tests that need a real kernel (CAP_NET_ADMIN and CAP_BPF, as
    /// root); every module of them is named `in_kernel`, so that the filter
    /// `::in_kernel::` selects them all: on the running kernel
    /// `scripts/kernel-tests.sh`, on kernels in QEMU `scripts/pi-kernels.sh`.
    #[allow(unsafe_code)]
    mod in_kernel {
        use std::collections::BTreeSet;
        use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};

        use super::super::{FRAG_HANDLE, FRAG_PRIO, MIN_LIMIT, filter_name, legacy_program};
        use super::spec;
        use crate::sys::bpf::restricted_async;
        use crate::sys::hook::{Count, HookSpec, parse_name};
        use crate::sys::hookgen::{self, MARKED, MARKER_PRIO};
        use crate::sys::netlink::Netlink;
        use crate::sys::tc::{Direction, IfTc, TcOps as _};
        use crate::sys::{LinkUpdate, NetOps as _};

        const SRC: [u8; 4] = [10, 99, 0, 1];
        const DST: [u8; 4] = [10, 99, 0, 2];
        const SRC6: [u8; 16] = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        const DST6: [u8; 16] = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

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
                let tv = libc::timeval {
                    tv_sec: 0,
                    tv_usec: 300_000,
                };
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_RCVTIMEO,
                    (&raw const tv).cast(),
                    std::mem::size_of::<libc::timeval>() as u32,
                );
                // Room for the parts of the largest packets: each copy
                // holds the frame up to its part (taken out of a clone).
                let room: libc::c_int = 16 << 20;
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_RCVBUFFORCE,
                    (&raw const room).cast(),
                    std::mem::size_of::<libc::c_int>() as u32,
                );
                OwnedFd::from_raw_fd(fd)
            }
        }

        fn send(fd: &OwnedFd, frame: &[u8]) {
            // SAFETY: `frame` lives for the call.
            let n = unsafe { libc::send(fd.as_raw_fd(), frame.as_ptr().cast(), frame.len(), 0) };
            assert_eq!(usize::try_from(n).ok(), Some(frame.len()), "send");
        }

        /// The IPv4 frames from SRC that arrive within the timeout.
        fn receive(fd: &OwnedFd) -> Vec<Vec<u8>> {
            let mut out = Vec::new();
            loop {
                let mut buf = vec![0u8; 4096];
                // SAFETY: `buf` lives for the call, with its length.
                let n =
                    unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
                let Ok(n) = usize::try_from(n) else { break };
                buf.truncate(n);
                if buf.len() > 34 && buf[12..14] == [8, 0] && buf[26..30] == SRC {
                    out.push(buf);
                }
            }
            out
        }

        /// The IPv6 frames that arrive within the timeout: from SRC6, or
        /// (`answers`) Packet Too Big to it.
        fn receive6(fd: &OwnedFd, answers: bool) -> Vec<Vec<u8>> {
            let mut out = Vec::new();
            loop {
                let mut buf = vec![0u8; 4096];
                // SAFETY: `buf` lives for the call, with its length.
                let n =
                    unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
                let Ok(n) = usize::try_from(n) else { break };
                buf.truncate(n);
                if buf.len() <= 62 || buf[12..14] != [0x86, 0xdd] {
                    continue;
                }
                let wanted = if answers {
                    buf[20] == 58 && buf[54] == 2 && buf[38..54] == SRC6
                } else {
                    buf[22..38] == SRC6
                };
                if wanted {
                    out.push(buf);
                }
            }
            out
        }

        /// An Ethernet frame with an IPv6 packet of `len` bytes.
        fn frame6(len: usize, next: u8, l4_check: Option<[u8; 2]>) -> Vec<u8> {
            let mut f = vec![0; 14 + len];
            f[0..6].copy_from_slice(&[2, 0, 0, 0, 0, 2]);
            f[6..12].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
            f[12..14].copy_from_slice(&[0x86, 0xdd]);
            f[14] = 0x60;
            f[18..20].copy_from_slice(&u16::try_from(len - 40).unwrap().to_be_bytes());
            f[20] = next;
            f[21] = 64;
            f[22..38].copy_from_slice(&SRC6);
            f[38..54].copy_from_slice(&DST6);
            for (i, b) in f[54..].iter_mut().enumerate() {
                *b = (i % 249) as u8;
            }
            if next == 17 {
                f[54..56].copy_from_slice(&[0x30, 0x39]);
                f[56..58].copy_from_slice(&[0x11, 0x95]);
                f[58..60].copy_from_slice(&u16::try_from(len - 40).unwrap().to_be_bytes());
                f[60..62].copy_from_slice(&l4_check.unwrap_or([0, 0]));
            }
            f
        }

        /// The IPv6 pseudo header.
        fn pseudo6(src: &[u8], dst: &[u8], len: u32, next: u8) -> Vec<u8> {
            let mut p = src.to_vec();
            p.extend_from_slice(dst);
            p.extend_from_slice(&len.to_be_bytes());
            p.extend_from_slice(&[0, 0, 0, next]);
            p
        }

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

        /// An Ethernet frame with an IPv4 packet of `len` bytes.
        fn frame(len: usize, proto: u8, df: bool, udp_check: Option<[u8; 2]>) -> Vec<u8> {
            let mut f = vec![0xaa; 14 + len];
            f[0..6].copy_from_slice(&[2, 0, 0, 0, 0, 2]);
            f[6..12].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
            f[12..14].copy_from_slice(&[8, 0]);
            let ip = &mut f[14..34];
            ip.copy_from_slice(&[0; 20]);
            ip[0] = 0x45;
            ip[2..4].copy_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
            ip[4..6].copy_from_slice(&[0x12, 0x34]);
            ip[6] = if df { 0x40 } else { 0 };
            ip[8] = 64;
            ip[9] = proto;
            ip[12..16].copy_from_slice(&SRC);
            ip[16..20].copy_from_slice(&DST);
            let c = checksum(ip);
            ip[10..12].copy_from_slice(&c.to_be_bytes());
            for (i, b) in f[34..].iter_mut().enumerate() {
                *b = (i % 251) as u8;
            }
            if proto == 17 {
                let ulen = u16::try_from(len - 20).unwrap();
                f[34..36].copy_from_slice(&[0x30, 0x39]);
                f[36..38].copy_from_slice(&[0x11, 0x95]);
                f[38..40].copy_from_slice(&ulen.to_be_bytes());
                f[40..42].copy_from_slice(&udp_check.unwrap_or([0, 0]));
            }
            f
        }

        /// The packet put together from its fragments (payload by offset).
        /// The fragment offset of a part (bytes).
        fn offset(p: &[u8]) -> usize {
            usize::from(u16::from_be_bytes([p[20], p[21]]) & 0x1fff) * 8
        }

        /// The packet put together from its parts, in any order: every part
        /// but the last with MF.
        fn reassemble(parts: &[Vec<u8>]) -> Vec<u8> {
            reassemble_of(parts, false)
        }

        /// [`reassemble`], the last part with the MF of the packet split
        /// (`more`: a fragment that more of its datagram follow). Every
        /// part carries one ID (a datagram that was no fragment one of its
        /// own, see [`one_new_id`]).
        fn reassemble_of(parts: &[Vec<u8>], more: bool) -> Vec<u8> {
            let ids: BTreeSet<[u8; 2]> = parts.iter().map(|p| [p[18], p[19]]).collect();
            assert_eq!(ids.len(), 1, "one ID in every part: {ids:?}");
            let mut payload = Vec::new();
            for p in parts {
                let ip = &p[14..34];
                assert_eq!(checksum(ip), 0, "header checksum of a part");
                assert_eq!(ip[6] & 0x40, 0, "DF cleared");
                let tot = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
                assert_eq!(p.len(), 14 + tot, "a part is as long as it says");
                let off = usize::from(u16::from_be_bytes([ip[6], ip[7]]) & 0x1fff) * 8;
                if payload.len() < off + tot - 20 {
                    payload.resize(off + tot - 20, 0);
                }
                payload[off..off + tot - 20].copy_from_slice(&p[34..]);
            }
            let end = parts.iter().map(|p| offset(p)).max().unwrap();
            for p in parts {
                assert_eq!(
                    p[20] & 0x20 == 0,
                    offset(p) == end && !more,
                    "MF but on the last part"
                );
            }
            payload
        }

        /// The parts of a datagram that was no fragment, split by the
        /// program: one ID in all of them, not 0 (random, the datagram's
        /// own not kept).
        fn one_new_id(parts: &[Vec<u8>]) {
            let ids: BTreeSet<[u8; 2]> = parts.iter().map(|p| [p[18], p[19]]).collect();
            assert_eq!(ids.len(), 1, "one ID in every part: {ids:?}");
            assert!(!ids.contains(&[0, 0]), "a new ID, not 0");
        }

        /// `frame` with a trailer after its packet (as padding or the FCS a
        /// card left).
        fn with_trailer(frame: &[u8]) -> Vec<u8> {
            [frame, &[0xde, 0xad, 0xbe, 0xef]].concat()
        }

        /// The verifier of the running kernel takes it.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn the_kernel_takes_the_program() {
            for limit in [MIN_LIMIT, 1346, 1446] {
                for spec in [spec(limit), super::whole_spec(limit)] {
                    let insns = hookgen::program(&spec);
                    match crate::sys::bpf::load_stats(&insns, "wl_frag") {
                        Ok((_, stats)) => {
                            eprintln!("limit {limit}, whole {}: {stats}", spec.whole);
                        }
                        Err(e) => panic!("limit {limit}, whole {}: {e}", spec.whole),
                    }
                    if let Err(e) = hookgen::load(&spec, hookgen::Maps::default()) {
                        panic!("limit {limit}: {e}");
                    }
                }
                if let Err(e) = crate::sys::bpf::load(&legacy_program(limit), "wl_frag") {
                    panic!("limit {limit}, the program of older versions: {e}");
                }
            }
        }

        /// A veth pair `<a>`/`<b>`, both ends up, a clsact qdisc on `<a>`:
        /// their indexes.
        async fn pair(net: &Netlink, a: &str, b: &str) -> (u32, u32) {
            net.create_veth(a, b, [2, 0, 0, 0, 0, 1]).await.unwrap();
            let links = net.links().await.unwrap();
            let index = |n: &str| links.iter().find(|l| l.name == n).unwrap().index;
            let (a, b) = (index(a), index(b));
            for i in [a, b] {
                let up = LinkUpdate {
                    up: Some(true),
                    ..LinkUpdate::default()
                };
                net.update_link(i, &up).await.unwrap();
            }
            net.add_clsact(a).await.unwrap();
            (a, b)
        }

        /// What tc says of interface `index`.
        async fn tc(net: &Netlink, index: u32) -> IfTc {
            net.tc_state()
                .await
                .unwrap()
                .get(&index)
                .cloned()
                .unwrap_or_default()
        }

        /// The limit of the program on the egress, by the name of its
        /// filter.
        fn limit(tc: &IfTc) -> Option<u16> {
            tc.hooks
                .get(&Direction::Egress)
                .and_then(|h| parse_name(&h.name))
                .and_then(|n| n.frag)
        }

        /// The lengths of the frames of parts (for a message).
        fn shape(parts: &[Vec<u8>]) -> Vec<usize> {
            parts.iter().map(Vec::len).collect()
        }

        /// Frames through a veth pair with the program on one end.
        #[tokio::test]
        #[ignore = "needs CAP_NET_ADMIN and CAP_BPF"]
        async fn large_packets_leave_in_parts() {
            let net = Netlink::connect().unwrap();
            let (a, b) = pair(&net, "wlfa", "wlfb").await;
            net.set_hook(a, &spec(1000)).await.unwrap();
            assert_eq!(limit(&tc(&net, a).await), Some(1000));
            let (tx, rx) = (socket(a), socket(b));
            receive(&rx);

            // UDP with DF and without checksum: two parts.
            let sent = frame(1500, 17, true, None);
            send(&tx, &sent);
            let parts = receive(&rx);
            assert_eq!(
                parts.len(),
                2,
                "{:?}",
                parts.iter().map(Vec::len).collect::<Vec<_>>()
            );
            let first = parts.iter().find(|p| offset(p) == 0).unwrap();
            assert_eq!(first.len(), 14 + 20 + 976, "the first part fills the limit");
            assert_eq!(reassemble(&parts), sent[34..]);
            one_new_id(&parts);
            // The same with a trailer (sent where the MTU leaves room for
            // it): cut, then split as well.
            let mtu = LinkUpdate {
                mtu: Some(1600),
                ..LinkUpdate::default()
            };
            net.update_link(a, &mtu).await.unwrap();
            send(&tx, &with_trailer(&sent));
            let parts = receive(&rx);
            assert_eq!(parts.len(), 2, "{:?}", shape(&parts));
            assert_eq!(reassemble(&parts), sent[34..]);
            one_new_id(&parts);

            // A datagram with ID 0 (Linux, DF from a socket without a peer):
            // its parts get one of their own, the same in each.
            let mut zero = frame(1500, 17, true, None);
            zero[18..20].copy_from_slice(&[0, 0]);
            zero[24..26].copy_from_slice(&[0, 0]);
            let c = checksum(&zero[14..34]);
            zero[24..26].copy_from_slice(&c.to_be_bytes());
            send(&tx, &zero);
            let parts = receive(&rx);
            assert_eq!(parts.len(), 2, "{:?}", shape(&parts));
            assert_eq!(reassemble(&parts), zero[34..]);
            one_new_id(&parts);

            // A frame that fits passes as it is.
            let small = frame(1000, 17, true, None);
            send(&tx, &small);
            assert_eq!(receive(&rx), vec![small]);
            // So does one shorter than its packet says (left to the stack,
            // which drops it).
            let mut cut = frame(1500, 1, false, None);
            cut.truncate(14 + 1470);
            send(&tx, &cut);
            assert_eq!(receive(&rx), vec![cut]);

            // TCP: as it is.
            let tcp = frame(1500, 6, true, None);
            send(&tx, &tcp);
            assert_eq!(receive(&rx), vec![tcp]);
            // UDP whose checksum field holds the sum of the pseudo header
            // (as one still to be computed), but complete for the kernel
            // (from a packet socket): split as any other (only the state of
            // the kernel counts, see `super::super::detour`).
            let sum = u32::from_ne_bytes(SRC) + u32::from_ne_bytes(DST) + ((17 + 1480u32) << 8);
            let mut sum = u64::from(sum);
            while sum > 0xffff {
                sum = (sum & 0xffff) + (sum >> 16);
            }
            let looks_partial = frame(1500, 17, false, Some((sum as u16).to_ne_bytes()));
            send(&tx, &looks_partial);
            let parts = receive(&rx);
            assert_eq!(parts.len(), 2, "{:?}", shape(&parts));
            assert_eq!(reassemble(&parts), looks_partial[34..]);

            // IPv6 too large: a Packet Too Big back to the sender, the
            // packet goes no further.
            net.set_hook(a, &spec(1446)).await.unwrap();
            let big = frame6(1500, 17, None);
            send(&tx, &big);
            assert!(receive6(&rx, false).is_empty(), "the packet is not sent on");
            let back = receive6(&tx, true);
            assert_eq!(back.len(), 1, "one Packet Too Big");
            let p = &back[0];
            assert_eq!(p.len(), 14 + 1280, "the answer fills the IPv6 minimum");
            assert_eq!((&p[0..6], &p[6..12]), (&big[6..12], &big[0..6]), "MACs");
            assert_eq!(p[14] >> 4, 6);
            assert_eq!(
                p[18..22],
                [0x04, 0xd8, 58, 64],
                "1240 bytes ICMPv6, hop limit 64"
            );
            assert_eq!(
                (&p[22..38], &p[38..54]),
                (&DST6[..], &SRC6[..]),
                "addresses"
            );
            assert_eq!(p[54..56], [2, 0], "Packet Too Big");
            assert_eq!(p[58..62], 1446u32.to_be_bytes(), "the MTU");
            assert_eq!(
                p[62..],
                big[14..14 + 1232],
                "the start of the packet quoted"
            );
            let mut sum = pseudo6(&p[22..38], &p[38..54], 1240, 58);
            sum.extend_from_slice(&p[54..]);
            assert_eq!(checksum(&sum), 0, "ICMPv6 checksum");
            // IPv6 that fits, also with a trailer: on.
            let small = frame6(1400, 17, None);
            send(&tx, &small);
            assert_eq!(receive6(&rx, false), vec![small]);
            let full = with_trailer(&frame6(1446, 17, None));
            send(&tx, &full);
            assert_eq!(receive6(&rx, false), vec![full]);
            assert!(receive6(&tx, true).is_empty(), "no Packet Too Big");
            // UDP that only looks as if its checksum were still to be
            // computed: answered as any other.
            let looks_partial = !checksum(&pseudo6(&SRC6, &DST6, 1460, 17));
            let looks_partial = frame6(1500, 17, Some(looks_partial.to_be_bytes()));
            send(&tx, &looks_partial);
            assert!(receive6(&rx, false).is_empty());
            let back = receive6(&tx, true);
            assert_eq!(back.len(), 1, "one Packet Too Big");
            assert_eq!(
                back[0][62..],
                looks_partial[14..14 + 1232],
                "quoted as it was"
            );

            // The smallest limit (a path of 576 through WireGuard): four
            // parts, each within it; a fragment split again.
            net.set_hook(a, &spec(MIN_LIMIT)).await.unwrap();
            let fits = 14 + usize::from(MIN_LIMIT);
            let sent = frame(1500, 1, false, None);
            send(&tx, &sent);
            let parts = receive(&rx);
            // Length of the frame, and of its packet, offset and MF.
            let shape: Vec<(usize, u16, u16, bool)> = parts
                .iter()
                .map(|p| {
                    let flags = u16::from_be_bytes([p[20], p[21]]);
                    (
                        p.len(),
                        u16::from_be_bytes([p[16], p[17]]),
                        (flags & 0x1fff) * 8,
                        flags & 0x2000 != 0,
                    )
                })
                .collect();
            assert_eq!(parts.len(), 4, "{shape:?}");
            assert!(parts.iter().all(|p| p.len() <= fits), "{shape:?}");
            assert_eq!(reassemble(&parts), sent[34..]);
            one_new_id(&parts);
            // A fragment (more of its datagram follow) with a trailer: no
            // copy of a split (that has an offset and nothing after its
            // part), cut and split the same.
            let mut fragment = sent.clone();
            fragment[20] |= 0x20;
            fragment[24..26].copy_from_slice(&[0, 0]);
            let c = checksum(&fragment[14..34]);
            fragment[24..26].copy_from_slice(&c.to_be_bytes());
            send(&tx, &with_trailer(&fragment));
            let parts = receive(&rx);
            let lengths: Vec<usize> = parts.iter().map(Vec::len).collect();
            assert_eq!(parts.len(), 4, "{lengths:?}");
            assert!(lengths.iter().all(|l| *l <= fits), "{lengths:?}");
            assert_eq!(reassemble_of(&parts, true), fragment[34..]);
            assert!(
                parts.iter().all(|p| p[18..20] == [0x12, 0x34]),
                "a fragment keeps its ID"
            );

            // Packets that need more than two parts (a packet put together
            // before the box, a jumbo frame): as many as they need, every
            // one within the limit, the last with the packet's own MF.
            let mtu = LinkUpdate {
                mtu: Some(9100),
                ..LinkUpdate::default()
            };
            net.update_link(a, &mtu).await.unwrap();
            for (limit, len, count) in [(1000, 4000, 5), (1000, 9000, 10), (MIN_LIMIT, 9000, 21)] {
                net.set_hook(a, &spec(limit)).await.unwrap();
                let fits = 14 + usize::from(limit);
                for proto in [17, 1] {
                    let sent = frame(len, proto, false, None);
                    send(&tx, &sent);
                    let parts = receive(&rx);
                    let lengths: Vec<usize> = parts.iter().map(Vec::len).collect();
                    assert_eq!(parts.len(), count, "{len} at {limit}: {lengths:?}");
                    assert!(lengths.iter().all(|l| *l <= fits), "{lengths:?}");
                    assert_eq!(reassemble(&parts), sent[34..]);
                    one_new_id(&parts);
                }
            }

            net.del_hook(a, Direction::Egress).await.unwrap();
            assert_eq!(limit(&tc(&net, a).await), None);
            net.delete_link(a).await.unwrap();
        }

        /// What the program counts, with the capabilities of the service: a
        /// frame it splits once (not its parts), a Packet Too Big, by the
        /// interface it runs on; a frame that fits nothing. The counters go
        /// with the program.
        #[test]
        #[ignore = "needs CAP_NET_ADMIN, CAP_NET_RAW and CAP_BPF"]
        fn splits_and_packet_too_big_are_counted() {
            restricted_async(|| async {
                let net = Netlink::connect().unwrap();
                let (a, b) = pair(&net, "wlca", "wlcb").await;
                let counting = HookSpec {
                    count: true,
                    ..spec(1446)
                };
                net.set_hook(a, &counting).await.unwrap();
                let (tx, rx) = (socket(a), socket(b));
                receive(&rx);
                let sent = frame(1500, 17, true, None);
                send(&tx, &sent);
                let parts = receive(&rx);
                assert_eq!(parts.len(), 2, "{:?}", shape(&parts));
                assert_eq!(reassemble(&parts), sent[34..]);
                one_new_id(&parts);
                send(&tx, &frame(1000, 17, true, None));
                assert_eq!(receive(&rx).len(), 1);
                send(&tx, &frame6(1500, 17, None));
                assert_eq!(receive6(&tx, true).len(), 1, "one Packet Too Big");
                let counts = net.hook_counts().await.unwrap();
                assert_eq!(
                    counts,
                    [((a, Count::Split), 1), ((a, Count::PacketTooBig), 1)].into()
                );
                send(&tx, &sent);
                assert_eq!(receive(&rx).len(), 2);
                assert_eq!(net.hook_counts().await.unwrap()[&(a, Count::Split)], 2);
                net.del_hook(a, Direction::Egress).await.unwrap();
                net.tc_state().await.unwrap();
                assert!(net.hook_counts().await.unwrap().is_empty());
                net.delete_link(a).await.unwrap();
            });
        }

        /// The filter of an older version (`wl-frag-…`, before the program,
        /// at the end `TC_ACT_OK`) splits alone while it is there: a packet
        /// is never split twice. Once it is gone the program splits, and a
        /// filter of someone else after ours sees every part
        /// (`TC_ACT_UNSPEC`).
        #[tokio::test]
        #[ignore = "needs CAP_NET_ADMIN and CAP_BPF"]
        async fn the_old_filter_splits_until_it_goes() {
            let net = Netlink::connect().unwrap();
            let (a, b) = pair(&net, "wlga", "wlgb").await;
            let old = crate::sys::bpf::load(&legacy_program(1000), "wl_frag").unwrap();
            net.set_bpf(
                "put the filter of an older version",
                a,
                Direction::Egress,
                (FRAG_PRIO, FRAG_HANDLE),
                u32::try_from(old.as_raw_fd()).unwrap(),
                filter_name(1000),
            )
            .await
            .unwrap();
            let marker = crate::sys::bpf::load(&hookgen::marker(), "test_marker").unwrap();
            net.set_bpf(
                "put the marker",
                a,
                Direction::Egress,
                (MARKER_PRIO, 1),
                u32::try_from(marker.as_raw_fd()).unwrap(),
                "test marker".into(),
            )
            .await
            .unwrap();
            net.set_hook(a, &spec(600)).await.unwrap();
            let state = tc(&net, a).await;
            assert!(state.old_frag, "the old filter is seen");
            assert_eq!((limit(&state), state.foreign), (Some(600), 1));
            let (tx, rx) = (socket(a), socket(b));
            receive(&rx);

            // Split once, by the old filter (limit 1000); the program after
            // it and the marker never see the parts.
            let sent = frame(1500, 17, true, None);
            send(&tx, &sent);
            let parts = receive(&rx);
            assert_eq!(parts.len(), 2, "{:?}", shape(&parts));
            assert!(parts.iter().all(|p| p[11] != MARKED), "nothing after it");
            assert_eq!(reassemble(&parts), sent[34..]);

            // The old filter gone: the program splits (limit 600), every
            // part passes the marker.
            net.del_old_frag(a).await.unwrap();
            let state = tc(&net, a).await;
            assert!(!state.old_frag);
            assert_eq!(limit(&state), Some(600));
            drop(old);
            send(&tx, &sent);
            let parts = receive(&rx);
            assert_eq!(parts.len(), 3, "{:?}", shape(&parts));
            assert!(
                parts.iter().all(|p| p.len() <= 14 + 600),
                "{:?}",
                shape(&parts)
            );
            assert!(parts.iter().all(|p| p[11] == MARKED), "seen after ours");
            assert_eq!(reassemble(&parts), sent[34..]);
            one_new_id(&parts);
            // A frame that fits: as it is, on to the marker.
            let small = frame(500, 17, true, None);
            send(&tx, &small);
            let got = receive(&rx);
            assert_eq!(got.len(), 1);
            assert_eq!((got[0][11], &got[0][12..]), (MARKED, &small[12..]));
            net.delete_link(a).await.unwrap();
        }
    }
}
