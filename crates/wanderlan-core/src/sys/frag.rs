//! IPv4 packets too large for the path, split by the box itself (eBPF).
//!
//! A frame whose tunnel packet would be larger than the path MTU is
//! normally fragmented outside: the VXLAN interface sends without DF, the
//! peer puts the fragments together. Some paths lose fragments (a NAT, a
//! firewall, a provider). Towards such a peer a small program on the egress
//! of its tunnel interface (tc clsact, `cls_bpf` in direct action) splits an
//! IPv4 packet that does not fit into IPv4 fragments that each fit, DF
//! cleared (as VPN gateways do); the destination host puts them together.
//! No tunnel packet needs fragmenting outside any more.
//!
//! It runs in the kernel: a frame that fits costs one comparison. The
//! program is assembled here (no compiler for BPF needed), with the limit
//! as a constant: one program per limit, loaded once. What it leaves as it
//! is (fragmented outside as before):
//!
//! * frames with the VLAN tag in the frame, GSO packets;
//! * IPv4 with options;
//! * TCP and SCTP (TCP is clamped, and comes in GSO packets);
//! * UDP whose checksum the network card still has to compute (a packet of
//!   a VM or container on the box itself: the field holds the sum of the
//!   pseudo header): split, the card would compute it over one part only.
//!
//! The split, from the last part to the first: the header is made that of
//! the part, a copy of the frame goes to the egress of the same interface
//! (`bpf_clone_redirect`), where the program removes the payload before
//! the part (`bpf_skb_adjust_room`) and it leaves; the frame itself loses
//! that part at its end (`bpf_skb_change_tail`). What is left is the first
//! part. The frame is only cut at its end and a copy only before its part:
//! kernels before 6.6 (Raspberry Pi OS 11: 5.15, 6.1) cannot cut the end
//! of a frame that lost bytes before its payload.
//!
//! IPv6 may only be split by its sender. An IPv6 packet too large is
//! answered as an IPv6 router answers it: the frame itself becomes an
//! ICMPv6 Packet Too Big with the limit (its start quoted, 1280 bytes in
//! all) and goes back into the bridge as if it came out of the tunnel
//! (`bpf_redirect` to the ingress), to the sender; the sender sends smaller
//! (UDP and ping fragmented, TCP with a smaller MSS). Not for an error, a
//! multicast frame or sender, or UDP/TCP whose checksum the card still
//! computes; not where the limit is below the IPv6 minimum of 1280.

use std::os::fd::OwnedFd;

use crate::mtu;

/// The tc priority of the filter (on the egress of tunnel interfaces; the
/// VLAN rules of the trunks have [`super::tc::TC_PRIO_BASE`]).
pub const FRAG_PRIO: u16 = 0xC100;
/// Its handle.
pub const FRAG_HANDLE: u32 = 1;
/// Start of the name of the filter (the limit follows).
const NAME_PREFIX: &str = "wl-frag-";
/// Bytes between the inner IP packet and the tunnel packet on the path:
/// outer IPv4, UDP, VXLAN, inner Ethernet with a VLAN tag.
pub const OVERHEAD: u16 = mtu::OUTER_IP + mtu::UDP + mtu::VXLAN + mtu::ETHERNET_VLAN;
/// The smallest limit worth splitting for (a path of the minimum IPv4 MTU).
const MIN_LIMIT: u16 = mtu::PROBE_MIN - OVERHEAD;

/// The largest inner IP packet that fits a path of `pmtu` bytes without
/// fragmenting outside; `None` where every frame fits.
pub fn limit_for_pmtu(pmtu: u16) -> Option<u16> {
    (pmtu < mtu::PROBE_MAX).then(|| pmtu.saturating_sub(OVERHEAD).max(MIN_LIMIT))
}

/// The name of the filter for `limit` (`tc filter show` shows it).
pub fn filter_name(limit: u16) -> String {
    format!("{NAME_PREFIX}{limit}")
}

/// The limit of a filter of ours, by its name.
pub fn limit_of(name: &str) -> Option<u16> {
    name.trim_end_matches('\0')
        .strip_prefix(NAME_PREFIX)?
        .parse()
        .ok()
}

// --- A small eBPF assembler -------------------------------------------------

/// One eBPF instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Insn {
    code: u8,
    regs: u8,
    off: i16,
    imm: i32,
}

impl Insn {
    /// The instruction as the kernel reads it (little-endian hosts: the
    /// destination register in the low nibble).
    fn bytes(self) -> [u8; 8] {
        let mut out = [0; 8];
        out[0] = self.code;
        out[1] = self.regs;
        out[2..4].copy_from_slice(&self.off.to_ne_bytes());
        out[4..8].copy_from_slice(&self.imm.to_ne_bytes());
        out
    }
}

const R0: u8 = 0;
const R1: u8 = 1;
const R2: u8 = 2;
const R3: u8 = 3;
const R4: u8 = 4;
const R5: u8 = 5;
const R6: u8 = 6;
const R7: u8 = 7;
const R8: u8 = 8;
const R9: u8 = 9;
const R10: u8 = 10;

// Instruction classes, sizes, modes, operations.
const LDX: u8 = 0x01;
const ST: u8 = 0x02;
const STX: u8 = 0x03;
const ALU: u8 = 0x04;
const JMP: u8 = 0x05;
const ALU64: u8 = 0x07;
const MEM: u8 = 0x60;
const K: u8 = 0x00;
const X: u8 = 0x08;
const ADD: u8 = 0x00;
const SUB: u8 = 0x10;
const OR: u8 = 0x40;
const AND: u8 = 0x50;
const LSH: u8 = 0x60;
const RSH: u8 = 0x70;
const XOR: u8 = 0xa0;
const MOV: u8 = 0xb0;
const END: u8 = 0xd0;
const TO_BE: u8 = 0x08;
const JA: u8 = 0x00;
const JEQ: u8 = 0x10;
const JGT: u8 = 0x20;
const JGE: u8 = 0x30;
const JNE: u8 = 0x50;
const JLT: u8 = 0xa0;
const JLE: u8 = 0xb0;
const CALL: u8 = 0x80;
const EXIT: u8 = 0x90;

/// Access sizes.
#[derive(Debug, Clone, Copy)]
enum Size {
    DW = 0x18,
    B = 0x10,
    H = 0x08,
    W = 0x00,
}

/// A place in the program, bound later.
#[derive(Debug, Clone, Copy)]
struct Label(usize);

#[derive(Debug, Default)]
struct Asm {
    insns: Vec<Insn>,
    labels: Vec<Option<usize>>,
    jumps: Vec<(usize, Label)>,
}

impl Asm {
    fn push(&mut self, code: u8, dst: u8, src: u8, off: i16, imm: i32) {
        self.insns.push(Insn {
            code,
            regs: (src << 4) | dst,
            off,
            imm,
        });
    }

    fn label(&mut self) -> Label {
        self.labels.push(None);
        Label(self.labels.len() - 1)
    }

    fn bind(&mut self, label: Label) {
        self.labels[label.0] = Some(self.insns.len());
    }

    fn mov(&mut self, dst: u8, src: u8) {
        self.push(ALU64 | MOV | X, dst, src, 0, 0);
    }

    /// `dst = (u32) dst`: the upper half cleared.
    fn zext32(&mut self, dst: u8) {
        self.push(ALU | MOV | X, dst, dst, 0, 0);
    }

    fn movi(&mut self, dst: u8, imm: i32) {
        self.push(ALU64 | MOV | K, dst, 0, 0, imm);
    }

    fn alui(&mut self, op: u8, dst: u8, imm: i32) {
        self.push(ALU64 | op | K, dst, 0, 0, imm);
    }

    fn alu(&mut self, op: u8, dst: u8, src: u8) {
        self.push(ALU64 | op | X, dst, src, 0, 0);
    }

    /// Network to host order of the low 16 bits (the rest cleared); the
    /// same instruction turns host into network order.
    fn swap16(&mut self, dst: u8) {
        self.push(ALU | END | TO_BE, dst, 0, 0, 16);
    }

    fn ldx(&mut self, size: Size, dst: u8, src: u8, off: i16) {
        self.push(LDX | MEM | size as u8, dst, src, off, 0);
    }

    fn stx(&mut self, size: Size, dst: u8, off: i16, src: u8) {
        self.push(STX | MEM | size as u8, dst, src, off, 0);
    }

    fn sti(&mut self, size: Size, dst: u8, off: i16, imm: i32) {
        self.push(ST | MEM | size as u8, dst, 0, off, imm);
    }

    fn jmpi(&mut self, op: u8, dst: u8, imm: i32, to: Label) {
        self.jumps.push((self.insns.len(), to));
        self.push(JMP | op | K, dst, 0, 0, imm);
    }

    fn jmp(&mut self, op: u8, dst: u8, src: u8, to: Label) {
        self.jumps.push((self.insns.len(), to));
        self.push(JMP | op | X, dst, src, 0, 0);
    }

    fn ja(&mut self, to: Label) {
        self.jumps.push((self.insns.len(), to));
        self.push(JMP | JA, 0, 0, 0, 0);
    }

    fn call(&mut self, helper: i32) {
        self.push(JMP | CALL, 0, 0, 0, helper);
    }

    fn exit(&mut self) {
        self.push(JMP | EXIT, 0, 0, 0, 0);
    }

    /// The instructions, jumps resolved.
    fn finish(mut self) -> Vec<Insn> {
        for (at, label) in std::mem::take(&mut self.jumps) {
            let target = self.labels[label.0].unwrap_or(self.insns.len());
            let off = i64::try_from(target).unwrap_or(0) - i64::try_from(at).unwrap_or(0) - 1;
            self.insns[at].off = i16::try_from(off).unwrap_or(i16::MAX);
        }
        self.insns
    }
}

// Fields of `struct __sk_buff`.
const SKB_LEN: i16 = 0;
const SKB_PROTOCOL: i16 = 16;
const SKB_IFINDEX: i16 = 40;
const SKB_GSO_SEGS: i16 = 164;
const SKB_DATA: i16 = 76;
const SKB_DATA_END: i16 = 80;
// Helpers.
const SKB_STORE_BYTES: i32 = 9;
const CLONE_REDIRECT: i32 = 13;
const REDIRECT: i32 = 23;
const SKB_LOAD_BYTES: i32 = 26;
const CSUM_DIFF: i32 = 28;
const SKB_CHANGE_TAIL: i32 = 38;
const SKB_PULL_DATA: i32 = 39;
const SKB_ADJUST_ROOM: i32 = 50;
// Return values.
const TC_ACT_OK: i32 = 0;
const TC_ACT_SHOT: i32 = 2;
/// `bpf_redirect` to the ingress of the interface.
const BPF_F_INGRESS: i32 = 1;
/// `bpf_skb_adjust_room` right after the Ethernet header.
const BPF_ADJ_ROOM_MAC: i32 = 1;
/// The IPv4 header on the stack (8-byte aligned; every field naturally).
const HDR: i16 = -24;
/// The UDP checksum on the stack.
const UDP_CHECK: i16 = -32;
/// Ethernet header in front of the IP header (the VLAN tag is not in the
/// frame here).
const ETH: i32 = 14;
const IP: i32 = 20;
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

/// Loads `len` bytes of the frame at `at` onto the stack at `to`; jumps to
/// `failed` if that fails.
fn load_frame(a: &mut Asm, at: i32, to: i16, len: i32, failed: Label) {
    a.mov(R1, R6);
    a.movi(R2, at);
    a.mov(R3, R10);
    a.alui(ADD, R3, i32::from(to));
    a.movi(R4, len);
    a.call(SKB_LOAD_BYTES);
    a.jmpi(JNE, R0, 0, failed);
}

/// The IPv6 branch (see the module doc): the frame becomes a Packet Too Big
/// to its sender, or stays as it is (`ok`).
fn ipv6(a: &mut Asm, l: i32, ok: Label, drop: Label) {
    let not_icmp = a.label();
    let tcp = a.label();
    let l4 = a.label();
    let answer = a.label();
    // Not to multicast, not from multicast or nobody.
    load_frame(a, 0, S6_ETH_IN, ETH, ok);
    a.ldx(Size::B, R2, R10, S6_ETH_IN);
    a.alui(AND, R2, 1);
    a.jmpi(JNE, R2, 0, ok);
    load_frame(a, ETH, S6_HDR, IP6, ok);
    a.ldx(Size::B, R2, R10, S6_HDR);
    a.alui(RSH, R2, 4);
    a.jmpi(JNE, R2, 6, ok);
    a.ldx(Size::B, R2, R10, S6_HDR + 8);
    a.jmpi(JEQ, R2, 0xff, ok);
    a.ldx(Size::DW, R2, R10, S6_HDR + 8);
    a.ldx(Size::DW, R3, R10, S6_HDR + 16);
    a.alu(OR, R2, R3);
    a.jmpi(JEQ, R2, 0, ok);
    // r7: the next header. No error answers an error.
    a.ldx(Size::B, R7, R10, S6_HDR + 6);
    a.jmpi(JNE, R7, 58, not_icmp);
    load_frame(a, ETH + IP6, S6_L4, 1, ok);
    a.ldx(Size::B, R2, R10, S6_L4);
    a.jmpi(JLT, R2, 128, ok);
    a.ja(answer);
    // UDP or TCP whose checksum the card still computes: as it is.
    a.bind(not_icmp);
    a.jmpi(JEQ, R7, 6, tcp);
    a.jmpi(JNE, R7, 17, answer);
    a.movi(R8, ETH + IP6 + 6);
    a.ja(l4);
    a.bind(tcp);
    a.movi(R8, ETH + IP6 + 16);
    a.bind(l4);
    a.mov(R1, R6);
    a.mov(R2, R8);
    a.mov(R3, R10);
    a.alui(ADD, R3, i32::from(S6_L4));
    a.movi(R4, 2);
    a.call(SKB_LOAD_BYTES);
    a.jmpi(JNE, R0, 0, ok);
    copy8(a, S6_HDR + 8, S6_PSEUDO, 32);
    a.sti(Size::W, R10, S6_PSEUDO + 32, 0);
    a.ldx(Size::H, R2, R10, S6_HDR + 4);
    a.stx(Size::H, R10, S6_PSEUDO + 34, R2);
    a.mov(R2, R7);
    a.alui(LSH, R2, 24);
    a.stx(Size::W, R10, S6_PSEUDO + 36, R2);
    csum_stack(a, S6_PSEUDO, 40, None);
    a.zext32(R0);
    fold16(a, R0, R1);
    a.ldx(Size::H, R3, R10, S6_L4);
    a.jmp(JEQ, R0, R3, ok);

    // The answer: its pseudo header (from the original destination to its
    // sender, ICMPv6 of 1240 bytes) and its sum.
    a.bind(answer);
    copy8(a, S6_HDR + 24, S6_PSEUDO, 16);
    copy8(a, S6_HDR + 8, S6_PSEUDO + 16, 16);
    let message = u16::try_from(ICMP6 + QUOTE)
        .unwrap_or_default()
        .to_be_bytes();
    a.sti(
        Size::W,
        R10,
        S6_PSEUDO + 32,
        i32::from_ne_bytes([0, 0, message[0], message[1]]),
    );
    a.sti(
        Size::W,
        R10,
        S6_PSEUDO + 36,
        i32::from_ne_bytes([0, 0, 0, 58]),
    );
    csum_stack(a, S6_PSEUDO, 40, None);
    a.mov(R9, R0);
    // Its headers: IPv6 (hop limit 64), ICMPv6 Packet Too Big with the
    // limit, Ethernet back to the sender.
    a.sti(Size::W, R10, S6_HDR, i32::from_ne_bytes([0x60, 0, 0, 0]));
    a.sti(
        Size::W,
        R10,
        S6_HDR + 4,
        i32::from_ne_bytes([message[0], message[1], 58, 64]),
    );
    copy8(a, S6_PSEUDO, S6_HDR + 8, 32);
    a.sti(Size::W, R10, S6_ICMP, i32::from_ne_bytes([2, 0, 0, 0]));
    let mtu = u32::try_from(l).unwrap_or_default().to_be_bytes();
    a.sti(Size::W, R10, S6_ICMP + 4, i32::from_ne_bytes(mtu));
    for k in (0..6).step_by(2) {
        a.ldx(Size::H, R2, R10, S6_ETH_IN + 6 + k);
        a.stx(Size::H, R10, S6_ETH_OUT + k, R2);
        a.ldx(Size::H, R2, R10, S6_ETH_IN + k);
        a.stx(Size::H, R10, S6_ETH_OUT + 6 + k, R2);
    }
    a.sti(
        Size::H,
        R10,
        S6_ETH_OUT + 12,
        i32::from(i16::from_ne_bytes([0x86, 0xdd])),
    );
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
    // The checksum over the message, read from the frame (512 bytes at a
    // time, what csum_diff takes).
    let total = ETH + IP6 + ICMP6 + QUOTE;
    a.mov(R1, R6);
    a.movi(R2, total);
    a.call(SKB_PULL_DATA);
    a.jmpi(JNE, R0, 0, drop);
    a.ldx(Size::W, R2, R6, SKB_DATA);
    a.ldx(Size::W, R3, R6, SKB_DATA_END);
    a.mov(R7, R2);
    a.mov(R4, R2);
    a.alui(ADD, R4, total);
    a.jmp(JGT, R4, R3, drop);
    let mut at = ETH + IP6;
    while at < total {
        let len = (total - at).min(512);
        a.movi(R1, 0);
        a.movi(R2, 0);
        a.mov(R3, R7);
        a.alui(ADD, R3, at);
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
    // Back to the sender, as if it came out of the tunnel.
    a.ldx(Size::W, R1, R6, SKB_IFINDEX);
    a.movi(R2, BPF_F_INGRESS);
    a.call(REDIRECT);
    a.exit();
}

/// `r` = `r` folded to 16 bits twice (ones' complement), with `tmp`.
fn fold16(a: &mut Asm, r: u8, tmp: u8) {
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

/// The program for packets larger than `limit` bytes (IP packet).
pub fn program(limit: u16) -> Vec<Insn> {
    let l = i32::from(limit.max(MIN_LIMIT));
    // The payload of every part but the last: a multiple of 8.
    let chunk = (l - IP) & !7;
    let mut a = Asm::default();
    let ok = a.label();
    let drop = a.label();
    let whole = a.label();
    let trailer = a.label();
    let split = a.label();
    let v6 = a.label();
    // IPv6 is answered only where the limit is not below its minimum.
    let with_v6 = l >= IPV6_MIN_MTU;

    // r6: the skb. A frame that fits leaves at once.
    a.mov(R6, R1);
    a.ldx(Size::W, R2, R6, SKB_LEN);
    a.jmpi(JLE, R2, ETH + l, ok);
    a.ldx(Size::W, R2, R6, SKB_GSO_SEGS);
    a.jmpi(JGT, R2, 1, ok);
    a.ldx(Size::W, R2, R6, SKB_PROTOCOL);
    if with_v6 {
        a.jmpi(JEQ, R2, i32::from(0x86ddu16.to_be()), v6);
    }
    a.jmpi(JNE, R2, i32::from(0x0800u16.to_be()), ok);
    // The IP header onto the stack.
    a.mov(R1, R6);
    a.movi(R2, ETH);
    a.mov(R3, R10);
    a.alui(ADD, R3, i32::from(HDR));
    a.movi(R4, IP);
    a.call(SKB_LOAD_BYTES);
    a.jmpi(JNE, R0, 0, ok);
    a.ldx(Size::B, R2, R10, HDR);
    a.jmpi(JNE, R2, 0x45, ok);
    // r7: the length of the packet; r8: flags and fragment offset.
    a.ldx(Size::H, R7, R10, HDR + 2);
    a.swap16(R7);
    a.ldx(Size::H, R8, R10, HDR + 6);
    a.swap16(R8);
    // A frame longer than its packet: a copy made below (its header says
    // the part, a fragment, whose payload is the end of the frame: the
    // payload before it goes), or a trailer (cut).
    a.mov(R2, R7);
    a.alui(ADD, R2, ETH);
    a.ldx(Size::W, R3, R6, SKB_LEN);
    a.jmp(JGE, R2, R3, whole);
    a.mov(R4, R8);
    a.alui(AND, R4, 0x3fff);
    a.jmpi(JEQ, R4, 0, trailer);
    a.alu(SUB, R2, R3);
    a.mov(R1, R6);
    a.movi(R3, 0);
    a.movi(R4, 0);
    a.call(SKB_ADJUST_ROOM);
    a.jmpi(JNE, R0, 0, drop);
    a.ja(ok);
    a.bind(trailer);
    a.mov(R1, R6);
    a.movi(R3, 0);
    a.call(SKB_CHANGE_TAIL);
    a.ja(ok);
    a.bind(whole);
    a.jmpi(JLE, R7, l, ok);
    a.mov(R2, R8);
    a.alui(AND, R2, 0x1fff);
    a.jmpi(JNE, R2, 0, split);
    // The first part (or the whole) of a datagram: by its protocol.
    a.ldx(Size::B, R3, R10, HDR + 9);
    a.jmpi(JEQ, R3, 6, ok);
    a.jmpi(JEQ, R3, 132, ok);
    a.jmpi(JNE, R3, 17, split);
    // UDP: its checksum still to be computed (the field holds the sum of
    // the pseudo header, as Linux and virtio leave it): as it is.
    a.mov(R1, R6);
    a.movi(R2, ETH + IP + 6);
    a.mov(R3, R10);
    a.alui(ADD, R3, i32::from(UDP_CHECK));
    a.movi(R4, 2);
    a.call(SKB_LOAD_BYTES);
    a.jmpi(JNE, R0, 0, ok);
    a.ldx(Size::W, R2, R10, HDR + 12);
    a.ldx(Size::W, R3, R10, HDR + 16);
    a.alu(ADD, R2, R3);
    // (protocol + UDP length) << 8, as Linux adds it on little-endian.
    a.mov(R3, R7);
    a.alui(ADD, R3, 17 - IP);
    a.alui(LSH, R3, 8);
    a.alu(ADD, R2, R3);
    for _ in 0..2 {
        a.mov(R3, R2);
        a.alui(RSH, R3, 32);
        a.zext32(R2);
        a.alu(ADD, R2, R3);
    }
    fold16(&mut a, R2, R3);
    a.ldx(Size::H, R3, R10, UDP_CHECK);
    a.jmp(JEQ, R2, R3, ok);

    // The parts from the last to the first: each a copy that leaves at
    // once (it loses the payload before its part, see above), then the
    // frame loses that part at its end. The frame itself is only ever cut
    // at its end, a copy only before its part: kernels before 6.6 cannot
    // cut the end of a frame that lost bytes before (its transport header
    // stays behind).
    a.bind(split);
    // At most what fits the tunnel interface (1500 bytes).
    let parts = (1500 - IP + chunk - 1) / chunk;
    a.mov(R2, R7);
    a.alui(ADD, R2, -IP);
    a.jmpi(JGT, R2, parts * chunk, ok);
    for k in (1..parts).rev() {
        let skip = a.label();
        let size = a.label();
        let more = a.label();
        // r3: the payload from this part on.
        a.mov(R3, R7);
        a.alui(ADD, R3, -IP);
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
        a.jmpi(JGT, R3, chunk, more);
        a.mov(R4, R8);
        a.alui(AND, R4, 0x2000);
        a.bind(more);
        a.mov(R2, R8);
        a.alui(AND, R2, 0x1fff);
        a.alui(ADD, R2, k * chunk / 8);
        a.alu(OR, R2, R4);
        a.swap16(R2);
        a.stx(Size::H, R10, HDR + 6, R2);
        store_header(&mut a, drop);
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
    store_header(&mut a, drop);
    a.ja(ok);

    if with_v6 {
        a.bind(v6);
        ipv6(&mut a, l, ok, drop);
    }

    // Parts left already: the rest with the wrong header is worth nothing.
    a.bind(drop);
    a.movi(R0, TC_ACT_SHOT);
    a.exit();
    a.bind(ok);
    a.movi(R0, TC_ACT_OK);
    a.exit();
    a.finish()
}

/// The program as bytes.
fn program_bytes(limit: u16) -> Vec<u8> {
    program(limit).into_iter().flat_map(Insn::bytes).collect()
}

// --- Loading ----------------------------------------------------------------

const BPF_PROG_LOAD: libc::c_long = 5;
const BPF_PROG_TYPE_SCHED_CLS: u32 = 3;
/// Size of the part of `union bpf_attr` passed (the kernel takes a shorter
/// or a longer one, the rest zero).
const ATTR_SIZE: usize = 128;
const LOG_SIZE: usize = 1 << 16;

/// Loads the program for `limit` into the kernel. The error says why not
/// (with the end of the verifier's log, where it refused).
pub fn load(limit: u16) -> Result<OwnedFd, String> {
    raise_memlock();
    let insns = program_bytes(limit);
    match prog_load(&insns, None) {
        Ok(fd) => Ok(fd),
        Err(e) => {
            let mut log = vec![0u8; LOG_SIZE];
            let _ = prog_load(&insns, Some(&mut log));
            let text = String::from_utf8_lossy(&log);
            let text = text.trim_end_matches('\0').trim();
            let tail: Vec<&str> = text.lines().rev().take(4).collect();
            if tail.is_empty() {
                Err(format!("load the BPF program: {e}"))
            } else {
                let tail: Vec<&str> = tail.into_iter().rev().collect();
                Err(format!("load the BPF program: {e} ({})", tail.join("; ")))
            }
        }
    }
}

#[allow(unsafe_code)]
fn prog_load(insns: &[u8], log: Option<&mut Vec<u8>>) -> std::io::Result<OwnedFd> {
    use std::os::fd::FromRawFd as _;
    let license = c"Dual MIT/GPL";
    let name = b"wl_frag";
    let mut attr = [0u8; ATTR_SIZE];
    let put32 = |attr: &mut [u8; ATTR_SIZE], at: usize, v: u32| {
        attr[at..at + 4].copy_from_slice(&v.to_ne_bytes());
    };
    let put64 = |attr: &mut [u8; ATTR_SIZE], at: usize, v: u64| {
        attr[at..at + 8].copy_from_slice(&v.to_ne_bytes());
    };
    put32(&mut attr, 0, BPF_PROG_TYPE_SCHED_CLS);
    put32(&mut attr, 4, u32::try_from(insns.len() / 8).unwrap_or(0));
    put64(&mut attr, 8, insns.as_ptr() as u64);
    put64(&mut attr, 16, license.as_ptr() as u64);
    if let Some(log) = log {
        put32(&mut attr, 24, 1);
        put32(&mut attr, 28, u32::try_from(log.len()).unwrap_or(0));
        put64(&mut attr, 32, log.as_mut_ptr() as u64);
    }
    attr[48..48 + name.len()].copy_from_slice(name);
    // SAFETY: `attr` is a zeroed `union bpf_attr` prefix of `ATTR_SIZE`
    // bytes for BPF_PROG_LOAD; the pointers in it (instructions, license,
    // log) refer to buffers that live for the duration of the call, with
    // their sizes.
    let fd = unsafe { libc::syscall(libc::SYS_bpf, BPF_PROG_LOAD, attr.as_ptr(), ATTR_SIZE) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let fd = i32::try_from(fd).map_err(std::io::Error::other)?;
    // SAFETY: the kernel just returned this descriptor; nobody else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Kernels before 5.11 count BPF programs against `RLIMIT_MEMLOCK`: up to
/// the hard limit (the service sets it).
#[allow(unsafe_code)]
fn raise_memlock() {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid rlimit for the calls.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_MEMLOCK, &raw mut limit) == 0
            && limit.rlim_cur < limit.rlim_max
        {
            limit.rlim_cur = limit.rlim_max;
            libc::setrlimit(libc::RLIMIT_MEMLOCK, &raw const limit);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_limit_follows_the_path() {
        assert_eq!(OVERHEAD, 54);
        assert_eq!(limit_for_pmtu(1500), Some(1446));
        assert_eq!(limit_for_pmtu(1400), Some(1346));
        assert_eq!(limit_for_pmtu(1554), None, "a full frame fits");
        assert_eq!(limit_for_pmtu(9000), None);
        assert_eq!(limit_for_pmtu(300), Some(MIN_LIMIT));
        assert_eq!(filter_name(1446), "wl-frag-1446");
        assert_eq!(limit_of("wl-frag-1446\0"), Some(1446));
        assert_eq!(limit_of("other"), None);
    }

    #[test]
    fn the_program_is_whole() {
        for limit in [MIN_LIMIT, 1346, 1446] {
            let insns = program(limit);
            assert!(insns.len() < 400, "{} instructions", insns.len());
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
        let first = program(1446)[0];
        assert_eq!(first.bytes()[..2], [ALU64 | MOV | X, (R1 << 4) | R6]);
    }

    /// The verifier of the running kernel takes it. Needs CAP_BPF, as root:
    /// `docker run --cap-add NET_ADMIN --cap-add BPF … wanderlan-base cargo
    /// test -p wanderlan-core frag -- --ignored` (with a target directory of
    /// its own, e.g. `-e CARGO_TARGET_DIR=/tmp/target`).
    #[test]
    #[ignore = "needs CAP_BPF"]
    fn the_kernel_takes_the_program() {
        for limit in [MIN_LIMIT, 1346, 1446] {
            if let Err(e) = load(limit) {
                panic!("limit {limit}: {e}");
            }
        }
    }

    /// Frames through a veth pair with the filter on one end (CAP_NET_ADMIN
    /// and CAP_BPF, see above).
    #[allow(unsafe_code)]
    mod kernel {
        use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};

        use crate::sys::netlink::Netlink;
        use crate::sys::tc::TcOps as _;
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
                    offset(p) == end,
                    "MF but on the last part"
                );
            }
            payload
        }

        #[tokio::test]
        #[ignore = "needs CAP_NET_ADMIN and CAP_BPF"]
        async fn large_packets_leave_in_parts() {
            let net = Netlink::connect().unwrap();
            net.create_veth("wlfa", "wlfb", [2, 0, 0, 0, 0, 1])
                .await
                .unwrap();
            let links = net.links().await.unwrap();
            let index = |n: &str| links.iter().find(|l| l.name == n).unwrap().index;
            let (a, b) = (index("wlfa"), index("wlfb"));
            for i in [a, b] {
                let up = LinkUpdate {
                    up: Some(true),
                    ..LinkUpdate::default()
                };
                net.update_link(i, &up).await.unwrap();
            }
            net.add_clsact(a).await.unwrap();
            net.set_frag(a, 1000).await.unwrap();
            assert_eq!(
                net.tc_state().await.unwrap().get(&a).and_then(|t| t.frag),
                Some(1000)
            );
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

            // A frame that fits passes as it is.
            let small = frame(1000, 17, true, None);
            send(&tx, &small);
            assert_eq!(receive(&rx), vec![small]);

            // TCP, and UDP whose checksum the card still computes: as they are.
            let tcp = frame(1500, 6, true, None);
            send(&tx, &tcp);
            assert_eq!(receive(&rx), vec![tcp]);
            let sum = u32::from_ne_bytes(SRC) + u32::from_ne_bytes(DST) + ((17 + 1480u32) << 8);
            let mut sum = u64::from(sum);
            while sum > 0xffff {
                sum = (sum & 0xffff) + (sum >> 16);
            }
            let partial = frame(1500, 17, false, Some((sum as u16).to_ne_bytes()));
            send(&tx, &partial);
            assert_eq!(receive(&rx), vec![partial]);

            // IPv6 too large: a Packet Too Big back to the sender, the
            // packet goes no further.
            net.set_frag(a, 1446).await.unwrap();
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
            // IPv6 that fits, and UDP whose checksum the card computes: on.
            let small = frame6(1400, 17, None);
            send(&tx, &small);
            assert_eq!(receive6(&rx, false), vec![small]);
            let partial = !checksum(&pseudo6(&SRC6, &DST6, 1460, 17));
            let partial = frame6(1500, 17, Some(partial.to_be_bytes()));
            send(&tx, &partial);
            assert_eq!(receive6(&rx, false), vec![partial]);
            assert!(receive6(&tx, true).is_empty());

            // A small limit: three parts, a fragment split again.
            net.set_frag(a, 600).await.unwrap();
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
            assert_eq!(parts.len(), 3, "{shape:?}");
            assert!(parts.iter().all(|p| p.len() <= 14 + 600), "{shape:?}");
            assert_eq!(reassemble(&parts), sent[34..]);

            net.del_frag(a).await.unwrap();
            assert_eq!(
                net.tc_state().await.unwrap().get(&a).and_then(|t| t.frag),
                None
            );
            net.delete_link(a).await.unwrap();
        }
    }
}
