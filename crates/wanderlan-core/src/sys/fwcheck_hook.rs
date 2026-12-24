//! The kernel part of the breakout check ([`crate::fwcheck`]), in eBPF: two
//! blocks of the programs of the trunk ports ([`super::hook`]) and the maps
//! they share with the daemon.
//!
//! * **The gateways** ([`learn_gateway`]), incoming on a trunk port, in the
//!   divert of a VLAN with the check ([`super::hook::Divert::check`]): a
//!   frame the breakout sends to its router (its destination MAC about to
//!   be rewritten, [`super::breakout_hook`]; not one for the router itself,
//!   UPnP, NAT-PMP, its address) leaves the MAC it was sent to, the
//!   gateway of the device at the server site, in [`GW_MAP`] under the
//!   number of the VLAN, the family and its source MAC. A device has two
//!   places there: a gateway it has is seen anew (written once half of
//!   [`GW_HOLD_SECS`] passed), another one takes a place only where the
//!   device did not send through the one there for [`GW_HOLD_SECS`] (a
//!   lookup and a comparison or two per frame; a write only then). The
//!   daemon sends its tests to the one it learned first while the device
//!   uses it ([`crate::fwcheck::gw_of`],
//!   [`super::breakout::BreakoutOps::check_gateway`]).
//! * **The catcher** ([`emit_catch`]), outgoing on a trunk port of a segment
//!   with the check, after the drops of the breakouts: a frame the bridge
//!   forwards from a tunnel of the segment (where the tests went, so where
//!   their answers come back; never from the port of a router, which brings
//!   the answers of the real connection of the same device), while
//!   [`PENDING_MAP`] counts tests waiting, is looked up in [`PROBE_MAP`] by
//!   the key of the test it answers ([`ProbeKey`], built as
//!   [`crate::fwcheck`] says it); one found is dropped (the device never
//!   sees an answer to a test of its own), and the first answer of a test
//!   goes into its value ([`ProbeAnswer`]: what it was, the tunnel, the
//!   source MAC and the number it came with, the time last). Whether it is
//!   an answer to that test, the daemon says: where not, it makes the entry
//!   anew and waits on.
//!   Every other frame passes as it was, also an answer that comes after
//!   the daemon removed its test.
//!
//! The catcher reads only IPv4 without options and IPv6 without extension
//! headers in front of the transport header (the answers of a firewall, a
//! router and a TCP stack carry none); the header an ICMP error quotes may
//! have options (its length counts). The tag of the frame is in its
//! metadata there: the receive path takes the outer tag of every frame out
//! of the frame (`skb_vlan_untag`) before the bridge sees it, and the egress
//! puts it back into the frame only after tc (`validate_xmit_skb`); only a
//! frame with a second tag carries one in its data, and no answer to a test
//! (one tag) does. Both variants of the programs read the frame with the
//! helper here ([`super::bpf::Access`]): the block runs only while tests
//! wait.
//!
//! What it costs (the test `what_frames_cost` of [`super::breakout_hook`]
//! counts it): outgoing, a frame from elsewhere than a tunnel of the
//! segment 2 instructions more, one from a tunnel while no test waits one
//! lookup of the array (12); while tests wait, a frame from a tunnel one
//! load of its headers (the longest first: up to three tries for a frame
//! shorter than 70 bytes) and one lookup of the hash, 120 to 155
//! instructions. Incoming, a frame to the router of a VLAN with the check
//! one lookup in the map of the gateways and the time of the last tick more
//! (25 instructions; 30 with the update where it is new).
//!
//! The maps are the daemon's, made with the first program that uses them
//! and kept while the process runs ([`check_maps`]); not pinned, like those
//! of the routers: the programs a daemon before left use its maps and are
//! replaced (see `crate::reconcile::hooks`).

use std::os::fd::{AsRawFd as _, BorrowedFd};
use std::sync::{Arc, Mutex, PoisonError};

use super::bpf::*;
use super::hook::BreakoutHook;
use crate::fwcheck::{
    AnswerKind, FAMILY_V4, FAMILY_V6, GW_HOLD_SECS, GW_KEY_SIZE, GW_MAP, GW_MAP_SIZE,
    GW_VALUE_SIZE, GwKey, PENDING_MAP, PROBE_KEY_SIZE, PROBE_MAP, PROBE_MAP_SIZE, PROBE_VALUE_SIZE,
    ProbeAnswer, ProbeKey, gw_of,
};

const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86dd;
const PROTO_ICMP: i32 = crate::fwcheck::PROTO_ICMP as i32;
const PROTO_TCP: i32 = crate::fwcheck::PROTO_TCP as i32;
const PROTO_ICMPV6: i32 = crate::fwcheck::PROTO_ICMPV6 as i32;
/// TCP's RST; SYN and ACK.
const TCP_RST: i32 = 0x04;
const TCP_SYN_ACK: i32 = 0x12;

// Where the headers of an answer are, from the start of the frame. IPv4
// without options: its TTL, protocol, source and destination; the
// transport header (the ports, the flags of TCP; the type, code and
// identifier of ICMP); the IP header an ICMP error quotes (its version and
// length, protocol, source, destination).
const V4_TTL: i16 = 22;
const V4_PROTO: i16 = 23;
const V4_SRC: i16 = 26;
const V4_DST: i16 = 30;
const V4_TH: i16 = 34;
/// What a TCP segment acknowledges, from its transport header on.
const TCP_ACK: i16 = 8;
const V4_IN: i16 = V4_TH + 8;
const V4_IN_PROTO: i16 = V4_IN + 9;
const V4_IN_SRC: i16 = V4_IN + 12;
const V4_IN_DST: i16 = V4_IN + 16;
// IPv6: its hop limit, next header, source and destination; the transport
// header; the IPv6 header an ICMPv6 error quotes and its transport header.
const V6_NEXT: i16 = 20;
const V6_HOPS: i16 = 21;
const V6_SRC: i16 = 22;
const V6_DST: i16 = 38;
const V6_TH: i16 = 54;
const V6_IN: i16 = V6_TH + 8;
const V6_IN_NEXT: i16 = V6_IN + 6;
const V6_IN_SRC: i16 = V6_IN + 8;
const V6_IN_DST: i16 = V6_IN + 24;
const V6_IN_TH: i16 = V6_IN + 40;
/// What is loaded of an IPv4 answer: up to the 8 bytes behind the IP
/// header an ICMP error quotes (without options), else up to the flags of
/// TCP (a segment without options), else 8 bytes of the transport header.
const V4_LOADS: [i32; 3] = [V4_IN as i32 + 28, V4_TH as i32 + 20, V4_TH as i32 + 8];
/// The same of an IPv6 answer.
const V6_LOADS: [i32; 3] = [V6_IN_TH as i32 + 8, V6_TH as i32 + 20, V6_TH as i32 + 8];

// The stack. The headers of an answer at 2 modulo 8: the addresses of IPv6
// (22, 38, 70, 86) aligned for loads of 8 bytes, those of IPv4 (26, 30, 54,
// 58) for loads of 4, the ports and identifiers for loads of 2; only the
// helper writes there (as the drops before this block write at
// `breakout_hook`'s `S_HDR`).
const S_ANS: i16 = -118;
/// The transport header behind the IPv4 header an ICMP error quotes
/// (behind its options): 8 bytes, by the helper.
const S_INNER: i16 = -40;
/// The key of [`PROBE_MAP`] (40 bytes) and that of [`PENDING_MAP`] (index
/// 0): written with stores of 8 bytes only (spills, see `st8` in
/// [`super::frag`]), then only read, by the helpers. At the bottom of the
/// stack, where of the blocks after this one only those of the broadcast
/// limits write, with stores of 8 bytes too (and the pacer's, which runs
/// on tunnels only); the others load frames above (the DHCP replies, the
/// splits of [`super::frag`] from -456 on).
const S_PROBE: i16 = -512;
const S_PEND: i16 = -472;
/// The number of the answer ([`ProbeAnswer::number`]), as on the wire:
/// written and read with 8 bytes, above the key of [`PENDING_MAP`].
const S_NUM: i16 = -464;
/// The key and the value of [`GW_MAP`] (incoming): the slots of the router
/// key and the rewrite of [`super::breakout_hook`] (`S_VAL`, `S_KEY`,
/// `S_MAC`) and below them those of the counters of [`super::hookgen`],
/// written with stores of 8 bytes only there too.
const S_GW_KEY: i16 = -120;
const S_GW_VAL: i16 = -152;
/// The places of a value of [`GW_MAP`]: the gateway, then when it was seen.
const GW_FIRST: i16 = 0;
const GW_SECOND: i16 = 16;
/// [`GW_HOLD_SECS`] in nanoseconds.
const HOLD_NS: u64 = GW_HOLD_SECS * 1_000_000_000;

/// True if the spec of a program needs the maps of the check: it learns
/// gateways or catches answers.
pub fn uses_maps(bo: &BreakoutHook) -> bool {
    bo.divert.iter().any(|d| d.check) || !bo.catch.is_empty()
}

/// The gateway of a frame on its way to the router of a VLAN with the
/// check (`id` its number, `family` [`FAMILY_V4`] or [`FAMILY_V6`]), read
/// (`h`: its MACs at 0 and 6) into [`GW_MAP`]: a gateway the device has is
/// seen now, another one takes the second place where the device did not
/// send through the one there for [`GW_HOLD_SECS`] (or there is none), and
/// the entry anew where it did not use the first either. On after it either
/// way. r0 to r5 and r8, r9 used: `h` is gone (the rewrite follows).
pub(super) fn learn_gateway(a: &mut Asm, h: Bytes, id: u16, family: u8) {
    let new = a.label();
    let done = a.label();
    // The key: the number, the family, the source MAC (its bytes 6 to 10,
    // then 10 and 11, as they are in the frame).
    a.movi(R2, i32::from(id) | i32::from(family) << 16);
    h.ldx(a, Size::W, R3, 6);
    a.alui(LSH, R3, 32);
    a.alu(OR, R2, R3);
    a.stx(Size::DW, R10, S_GW_KEY, R2);
    h.ldx(a, Size::H, R2, 10);
    a.stx(Size::DW, R10, S_GW_KEY + 8, R2);
    // The gateway, as the value has it (r9): bytes 0 and 1, then 2 to 6.
    h.ldx(a, Size::H, R9, 0);
    h.ldx(a, Size::W, R3, 2);
    a.alui(LSH, R3, 16);
    a.alu(OR, R9, R3);
    // Now, as of the last tick (r8: nothing more is read of the frame).
    a.call(KTIME_GET_COARSE_NS);
    a.mov(R8, R0);
    a.ld_map_fd(R1, MAP_FW_GW);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(S_GW_KEY));
    a.call(MAP_LOOKUP_ELEM);
    a.jmpi(JEQ, R0, 0, new);
    // A gateway the device has: seen now (written once half the hold
    // passed).
    for place in [GW_FIRST, GW_SECOND] {
        let other = a.label();
        a.ldx(Size::DW, R2, R0, place);
        a.jmp(JNE, R2, R9, other);
        a.ldx(Size::DW, R2, R0, place + 8);
        a.mov(R3, R8);
        a.alu(SUB, R3, R2);
        a.jmp64(JLT, R3, HOLD_NS / 2, R4, done);
        a.stx(Size::DW, R0, place + 8, R8);
        a.ja(done);
        a.bind(other);
    }
    // Another one: into the second place where the one there is not held
    // (or there is none), anew where the first is not either; else it
    // waits.
    a.ldx(Size::DW, R2, R0, GW_SECOND + 8);
    a.mov(R3, R8);
    a.alu(SUB, R3, R2);
    a.jmp64(JLT, R3, HOLD_NS, R4, done);
    a.ldx(Size::DW, R2, R0, GW_FIRST + 8);
    a.mov(R3, R8);
    a.alu(SUB, R3, R2);
    a.jmp64(JGE, R3, HOLD_NS, R4, new);
    a.stx(Size::DW, R0, GW_SECOND + 8, R8);
    a.stx(Size::DW, R0, GW_SECOND, R9);
    a.ja(done);
    a.bind(new);
    a.stx(Size::DW, R10, S_GW_VAL, R9);
    a.stx(Size::DW, R10, S_GW_VAL + 8, R8);
    a.movi(R2, 0);
    a.stx(Size::DW, R10, S_GW_VAL + 16, R2);
    a.stx(Size::DW, R10, S_GW_VAL + 24, R2);
    a.ld_map_fd(R1, MAP_FW_GW);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(S_GW_KEY));
    a.mov(R3, R10);
    a.alui(ADD, R3, i32::from(S_GW_VAL));
    a.movi(R4, 0);
    a.call(MAP_UPDATE_ELEM);
    a.bind(done);
}

/// The catcher (see the module doc), r6 the skb, `tunnels` the indexes of
/// the tunnels of the segment: a frame that answers a test goes to `drop`,
/// every other one on to `next` as it was. Nothing is left in the
/// registers.
pub(super) fn emit_catch(a: &mut Asm, tunnels: &[u32], next: Label, drop: Label) {
    let mut from: Vec<i32> = tunnels
        .iter()
        .filter_map(|&i| i32::try_from(i).ok())
        .filter(|&i| i > 0)
        .collect();
    from.sort_unstable();
    from.dedup();
    if from.is_empty() {
        return;
    }
    // From a tunnel of the segment (0: the box itself, never).
    a.ldx(Size::W, R2, R6, SKB_INGRESS_IFINDEX);
    if let [one] = from[..] {
        a.jmpi(JNE, R2, one, next);
    } else {
        let tunnel = a.label();
        let leaves: Vec<(i32, i32, Label)> = from.iter().map(|&i| (i, i, tunnel)).collect();
        a.tree(R2, &leaves, next);
        a.bind(tunnel);
    }
    // Tests waiting.
    a.sti(Size::DW, R10, S_PEND, 0);
    a.ld_map_fd(R1, MAP_FW_PEND);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(S_PEND));
    a.call(MAP_LOOKUP_ELEM);
    a.jmpi(JEQ, R0, 0, next);
    a.ldx(Size::W, R2, R0, 0);
    a.jmpi(JEQ, R2, 0, next);
    // The key of the test it would answer (r7 the family, r9 what goes to
    // byte 8 of the value: kind, type, code, TTL).
    let v6 = a.label();
    let lookup = a.label();
    a.sti(Size::DW, R10, S_NUM, 0);
    a.ldx(Size::W, R2, R6, SKB_PROTOCOL);
    a.jmpi(JEQ, R2, be16(ETH_P_IPV6), v6);
    a.jmpi(JNE, R2, be16(ETH_P_IP), next);
    answer4(a, lookup, next);
    a.bind(v6);
    answer6(a, lookup, next);
    // One found: dropped, and the first answer written (`at` last: the
    // daemon reads the rest once it is there).
    let h = Bytes::stack(S_ANS);
    a.bind(lookup);
    a.ld_map_fd(R1, MAP_FW_PROBE);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(S_PROBE));
    a.call(MAP_LOOKUP_ELEM);
    a.jmpi(JEQ, R0, 0, next);
    a.mov(R8, R0);
    a.ldx(Size::DW, R2, R8, 0);
    a.jmpi(JNE, R2, 0, drop);
    a.stx(Size::W, R8, 8, R9);
    // Its source, IPv4 mapped.
    let mapped = a.label();
    let source = a.label();
    a.jmpi(JEQ, R7, i32::from(FAMILY_V4), mapped);
    for k in 0..4 {
        h.ldx(a, Size::W, R2, V6_SRC + 4 * k);
        a.stx(Size::W, R8, 12 + 4 * k, R2);
    }
    a.ja(source);
    a.bind(mapped);
    a.sti(Size::W, R8, 12, 0);
    a.sti(Size::W, R8, 16, 0);
    a.movi(R2, 0xffff);
    a.alui(LSH, R2, 16);
    a.stx(Size::W, R8, 20, R2);
    h.ldx(a, Size::W, R2, V4_SRC);
    a.stx(Size::W, R8, 24, R2);
    a.bind(source);
    // The tunnel, the source MAC, the number.
    a.ldx(Size::W, R2, R6, SKB_INGRESS_IFINDEX);
    a.stx(Size::W, R8, 28, R2);
    h.ldx(a, Size::W, R2, 6);
    a.stx(Size::W, R8, 32, R2);
    h.ldx(a, Size::H, R2, 10);
    a.stx(Size::H, R8, 36, R2);
    a.ldx(Size::DW, R2, R10, S_NUM);
    a.stx(Size::W, R8, 40, R2);
    a.call(KTIME_GET_NS);
    a.stx(Size::DW, R8, 0, R0);
    a.ja(drop);
}

/// Loads the headers of an answer onto the stack, the longest of `lens`
/// first (where a load fails, the helper clears its bytes: for the
/// verifier all of them are written on every way on, and those the frame
/// lacks are 0); on to `next` where the frame is shorter than all.
fn load(a: &mut Asm, lens: [i32; 3], next: Label) -> Bytes {
    let got = a.label();
    for (k, len) in lens.into_iter().enumerate() {
        if k + 1 == lens.len() {
            load_bytes(a, 0, len, S_ANS, next);
        } else {
            let shorter = a.label();
            load_bytes(a, 0, len, S_ANS, shorter);
            a.ja(got);
            a.bind(shorter);
        }
    }
    a.bind(got);
    Bytes::stack(S_ANS)
}

/// Byte 8 of the value, the kind, into r9 (with what is there).
fn kind(a: &mut Asm, kind: AnswerKind) {
    a.alui(OR, R9, kind as i32);
}

/// The type (r3) and code (r4) of ICMP into r9, as bytes 9 and 10 of the
/// value.
fn type_code(a: &mut Asm) {
    a.alui(LSH, R4, 16);
    a.alu(OR, R9, R4);
    a.mov(R4, R3);
    a.alui(LSH, R4, 8);
    a.alu(OR, R9, R4);
}

/// The number of the answer, in r5 as on the wire, for its value.
fn number(a: &mut Asm) {
    a.stx(Size::DW, R10, S_NUM, R5);
}

/// The kind of a TCP segment (its header at `th`) into r9, the number it
/// acknowledges beside: on to `ports`.
fn tcp_kind(a: &mut Asm, h: Bytes, th: i16, ports: Label) {
    let reset = a.label();
    let syn_ack = a.label();
    h.ldx(a, Size::W, R5, th + TCP_ACK);
    number(a);
    h.ldx(a, Size::B, R3, th + 13);
    a.mov(R4, R3);
    a.alui(AND, R4, TCP_RST);
    a.jmpi(JNE, R4, 0, reset);
    a.alui(AND, R3, TCP_SYN_ACK);
    a.jmpi(JEQ, R3, TCP_SYN_ACK, syn_ack);
    kind(a, AnswerKind::Other);
    a.ja(ports);
    a.bind(reset);
    kind(a, AnswerKind::TcpReset);
    a.ja(ports);
    a.bind(syn_ack);
    kind(a, AnswerKind::SynAck);
    a.ja(ports);
}

/// The first 8 bytes of the key: the family (r7), the protocol (r2), the
/// device's port (r3) and the destination's (r4), as on the wire.
fn key_head(a: &mut Asm) {
    a.alui(LSH, R4, 32);
    a.alui(LSH, R3, 16);
    a.alu(OR, R4, R3);
    a.alui(LSH, R2, 8);
    a.alu(OR, R4, R2);
    a.alu(OR, R4, R7);
    a.stx(Size::DW, R10, S_PROBE, R4);
}

/// The addresses of the key from IPv4 (the device's at `device`, the
/// destination's at `remote` in the headers read), mapped.
fn key_addrs4(a: &mut Asm, h: Bytes, device: i16, remote: i16) {
    a.sti(Size::DW, R10, S_PROBE + 8, 0);
    a.sti(Size::DW, R10, S_PROBE + 24, 0);
    a.movi(R5, 0xffff);
    a.alui(LSH, R5, 16);
    for (at, from) in [(S_PROBE + 16, device), (S_PROBE + 32, remote)] {
        h.ldx(a, Size::W, R2, from);
        a.alui(LSH, R2, 32);
        a.alu(OR, R2, R5);
        a.stx(Size::DW, R10, at, R2);
    }
}

/// The same from IPv6.
fn key_addrs6(a: &mut Asm, h: Bytes, device: i16, remote: i16) {
    for (at, from) in [
        (S_PROBE + 8, device),
        (S_PROBE + 16, device + 8),
        (S_PROBE + 24, remote),
        (S_PROBE + 32, remote + 8),
    ] {
        h.ldx(a, Size::DW, R2, from);
        a.stx(Size::DW, R10, at, R2);
    }
}

/// An IPv4 frame: its key on the stack, on to `lookup`; to `next` where it
/// can answer no test.
fn answer4(a: &mut Asm, lookup: Label, next: Label) {
    let h = load(a, V4_LOADS, next);
    let tcp = a.label();
    let udp = a.label();
    let ports = a.label();
    let echo = a.label();
    let outer = a.label();
    let quoted = a.label();
    // Without options, no later fragment.
    h.ldx(a, Size::B, R2, 14);
    a.jmpi(JNE, R2, 0x45, next);
    h.ldx(a, Size::H, R2, 20);
    a.alui(AND, R2, be16(0x1fff));
    a.jmpi(JNE, R2, 0, next);
    a.movi(R7, i32::from(FAMILY_V4));
    h.ldx(a, Size::B, R9, V4_TTL);
    a.alui(LSH, R9, 24);
    h.ldx(a, Size::B, R2, V4_PROTO);
    a.jmpi(JEQ, R2, PROTO_TCP, tcp);
    a.jmpi(JEQ, R2, PROTO_UDP, udp);
    a.jmpi(JNE, R2, PROTO_ICMP, next);
    // ICMP: an echo reply, or an error that quotes the test.
    h.ldx(a, Size::B, R3, V4_TH);
    h.ldx(a, Size::B, R4, V4_TH + 1);
    type_code(a);
    a.jmpi(JEQ, R3, 0, echo);
    errors(
        a,
        &[
            (3, AnswerKind::Unreachable),
            (11, AnswerKind::TimeExceeded),
            (12, AnswerKind::Other),
        ],
        quoted,
        next,
    );
    a.bind(echo);
    kind(a, AnswerKind::EchoReply);
    h.ldx(a, Size::H, R3, V4_TH + 4);
    a.movi(R4, 0);
    a.ja(outer);
    a.bind(tcp);
    tcp_kind(a, h, V4_TH, ports);
    a.bind(udp);
    kind(a, AnswerKind::Udp);
    // From the destination to the device.
    a.bind(ports);
    h.ldx(a, Size::H, R3, V4_TH + 2);
    h.ldx(a, Size::H, R4, V4_TH);
    a.bind(outer);
    key_head(a);
    key_addrs4(a, h, V4_DST, V4_SRC);
    a.ja(lookup);
    // The test as it left: version 4, its header length (r5), the
    // transport header behind it (where the frame has it).
    a.bind(quoted);
    h.ldx(a, Size::B, R5, V4_IN);
    a.mov(R3, R5);
    a.alui(RSH, R3, 4);
    a.jmpi(JNE, R3, 4, next);
    a.alui(AND, R5, 0x0f);
    a.jmpi(JLT, R5, 5, next);
    a.alui(LSH, R5, 2);
    a.mov(R2, R5);
    a.alui(ADD, R2, i32::from(V4_IN));
    load_at(a, S_INNER, 8, next);
    a.ldx(Size::W, R5, R10, S_INNER + 4);
    number(a);
    let icmp = a.label();
    let inner = a.label();
    h.ldx(a, Size::B, R2, V4_IN_PROTO);
    a.jmpi(JEQ, R2, PROTO_ICMP, icmp);
    a.ldx(Size::H, R3, R10, S_INNER);
    a.ldx(Size::H, R4, R10, S_INNER + 2);
    a.ja(inner);
    a.bind(icmp);
    a.ldx(Size::H, R3, R10, S_INNER + 4);
    a.movi(R4, 0);
    a.bind(inner);
    key_head(a);
    key_addrs4(a, h, V4_IN_SRC, V4_IN_DST);
    a.ja(lookup);
}

/// An IPv6 frame, as [`answer4`].
fn answer6(a: &mut Asm, lookup: Label, next: Label) {
    let h = load(a, V6_LOADS, next);
    let tcp = a.label();
    let udp = a.label();
    let ports = a.label();
    let echo = a.label();
    let outer = a.label();
    let quoted = a.label();
    h.ldx(a, Size::B, R2, 14);
    a.alui(RSH, R2, 4);
    a.jmpi(JNE, R2, 6, next);
    a.movi(R7, i32::from(FAMILY_V6));
    h.ldx(a, Size::B, R9, V6_HOPS);
    a.alui(LSH, R9, 24);
    h.ldx(a, Size::B, R2, V6_NEXT);
    a.jmpi(JEQ, R2, PROTO_TCP, tcp);
    a.jmpi(JEQ, R2, PROTO_UDP, udp);
    a.jmpi(JNE, R2, PROTO_ICMPV6, next);
    h.ldx(a, Size::B, R3, V6_TH);
    h.ldx(a, Size::B, R4, V6_TH + 1);
    type_code(a);
    a.jmpi(JEQ, R3, 129, echo);
    errors(
        a,
        &[
            (1, AnswerKind::Unreachable),
            (2, AnswerKind::Other),
            (3, AnswerKind::TimeExceeded),
            (4, AnswerKind::Other),
        ],
        quoted,
        next,
    );
    a.bind(echo);
    kind(a, AnswerKind::EchoReply);
    h.ldx(a, Size::H, R3, V6_TH + 4);
    a.movi(R4, 0);
    a.ja(outer);
    a.bind(tcp);
    tcp_kind(a, h, V6_TH, ports);
    a.bind(udp);
    kind(a, AnswerKind::Udp);
    a.bind(ports);
    h.ldx(a, Size::H, R3, V6_TH + 2);
    h.ldx(a, Size::H, R4, V6_TH);
    a.bind(outer);
    key_head(a);
    key_addrs6(a, h, V6_DST, V6_SRC);
    a.ja(lookup);
    // The test as it left (IPv6 without extension headers, as it went).
    a.bind(quoted);
    h.ldx(a, Size::B, R3, V6_IN);
    a.alui(RSH, R3, 4);
    a.jmpi(JNE, R3, 6, next);
    h.ldx(a, Size::W, R5, V6_IN_TH + 4);
    number(a);
    let icmp = a.label();
    let inner = a.label();
    h.ldx(a, Size::B, R2, V6_IN_NEXT);
    a.jmpi(JEQ, R2, PROTO_ICMPV6, icmp);
    h.ldx(a, Size::H, R3, V6_IN_TH);
    h.ldx(a, Size::H, R4, V6_IN_TH + 2);
    a.ja(inner);
    a.bind(icmp);
    h.ldx(a, Size::H, R3, V6_IN_TH + 4);
    a.movi(R4, 0);
    a.bind(inner);
    key_head(a);
    key_addrs6(a, h, V6_IN_SRC, V6_IN_DST);
    a.ja(lookup);
}

/// The ICMP errors that quote the test (type in r3, their kinds): on to
/// `quoted` with the kind in r9, any other type to `next`.
fn errors(a: &mut Asm, kinds: &[(i32, AnswerKind)], quoted: Label, next: Label) {
    let leaves: Vec<(i32, AnswerKind, Label)> =
        kinds.iter().map(|&(t, k)| (t, k, a.label())).collect();
    for &(t, _, leaf) in &leaves {
        a.jmpi(JEQ, R3, t, leaf);
    }
    a.ja(next);
    for &(_, k, leaf) in &leaves {
        a.bind(leaf);
        kind(a, k);
        a.ja(quoted);
    }
}

/// The maps of the breakout check: the gateways of the devices, the tests
/// waiting for an answer, how many wait.
#[derive(Debug)]
pub struct CheckMaps {
    gw: Map,
    probe: Map,
    pending: Map,
}

/// Their descriptors, for [`super::hookgen::load`].
#[derive(Debug, Clone, Copy)]
pub struct CheckFds<'a> {
    pub gw: BorrowedFd<'a>,
    pub probe: BorrowedFd<'a>,
    pub pending: BorrowedFd<'a>,
}

impl CheckMaps {
    /// Makes them (not pinned).
    pub fn create() -> Result<Self, String> {
        Ok(Self {
            gw: Map::lru_hash(GW_MAP, GW_KEY_SIZE, GW_VALUE_SIZE, GW_MAP_SIZE)?,
            probe: Map::hash(PROBE_MAP, PROBE_KEY_SIZE, PROBE_VALUE_SIZE, PROBE_MAP_SIZE)?,
            pending: Map::array(PENDING_MAP, 4, 1)?,
        })
    }

    /// Their descriptors.
    pub fn fds(&self) -> CheckFds<'_> {
        CheckFds {
            gw: self.gw.fd(),
            probe: self.probe.fd(),
            pending: self.pending.fd(),
        }
    }

    /// The gateway of the device of `key` ([`gw_of`]); `None`: none seen
    /// (or the oldest went).
    pub fn gateway(&self, key: &GwKey) -> Result<Option<[u8; 6]>, String> {
        let now = super::netlink_tc::monotonic_ns();
        Ok(self
            .gw
            .lookup(&key.to_bytes())?
            .and_then(|v| gw_of(&v, now)))
    }

    /// A test waits for its answer: its entry, all zero (one there
    /// already starts anew). An error where the map is full.
    pub fn add_probe(&self, key: &ProbeKey) -> Result<(), String> {
        self.probe
            .update(&key.to_bytes(), &[0; PROBE_VALUE_SIZE as usize])
    }

    /// The first answer to the test of `key`; `None`: none yet (or no such
    /// test). The entry stays.
    pub fn answer(&self, key: &ProbeKey) -> Result<Option<ProbeAnswer>, String> {
        Ok(self
            .probe
            .lookup(&key.to_bytes())?
            .and_then(|v| ProbeAnswer::from_bytes(&v)))
    }

    /// The test of `key` waits no more (none there: no error).
    pub fn remove_probe(&self, key: &ProbeKey) -> Result<(), String> {
        self.probe.delete(&key.to_bytes())
    }

    /// How many tests wait: 0, the catchers look no frame up.
    pub fn set_pending(&self, count: u32) -> Result<(), String> {
        self.pending
            .update(&0u32.to_ne_bytes(), &count.to_ne_bytes())
    }
}

/// The maps of the check of this process.
static MAPS: Mutex<Option<Arc<CheckMaps>>> = Mutex::new(None);

/// The maps of the check of this process, made at the first call (with the
/// first program that uses them, [`super::netlink_tc`]); where that fails,
/// the next call tries again.
pub fn check_maps() -> Result<Arc<CheckMaps>, String> {
    let mut maps = MAPS.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(m) = &*maps {
        return Ok(Arc::clone(m));
    }
    let m = Arc::new(CheckMaps::create()?);
    *maps = Some(Arc::clone(&m));
    Ok(m)
}

/// The maps of the check of this process where they were made (a program
/// that uses them was loaded); `None` before.
pub fn made_check_maps() -> Option<Arc<CheckMaps>> {
    MAPS.lock().unwrap_or_else(PoisonError::into_inner).clone()
}

/// Puts the maps of `fds` into a program.
pub(super) fn map_fds(fds: CheckFds<'_>) -> [(i32, i32); 3] {
    [
        (MAP_FW_GW, fds.gw.as_raw_fd()),
        (MAP_FW_PROBE, fds.probe.as_raw_fd()),
        (MAP_FW_PEND, fds.pending.as_raw_fd()),
    ]
}
