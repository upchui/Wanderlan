//! A small eBPF assembler and the loader of the programs of wanderlan: one
//! per interface and direction ([`super::hook`], put together by
//! [`super::hookgen`] from blocks such as the VLAN mappings,
//! [`super::vlan`], splitting packets too large for the path,
//! [`super::frag`], the split horizon of the tunnels, [`super::split`],
//! broadcast DHCP replies, [`super::dhcp`], clamping the TCP MSS,
//! [`super::mss`], the source port of the tunnels through NAT,
//! [`super::nat`], learning where the clients behind NAT are,
//! [`super::learn`], and the bridge part of the local breakouts,
//! [`super::breakout_hook`]), the counter of a speed test
//! ([`super::speed`]) and the programs of the switch check
//! ([`super::switch_check`]). The programs
//! are assembled here, so no compiler for BPF is needed; their settings are
//! immediates, one program per spec, loaded once. The maps, of the learned
//! endpoints, of the IPv6 routers of the breakouts, of the counters of the
//! programs and of the DHCP watch, belong to the daemon, that of a speed
//! test to the test, that of a marker to its check ([`Map`]).
//! Little-endian hosts (x86-64, arm64).

use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd};

/// One eBPF instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Insn {
    pub(super) code: u8,
    pub(super) regs: u8,
    pub(super) off: i16,
    pub(super) imm: i32,
}

impl Insn {
    /// The instruction as the kernel reads it (little-endian hosts: the
    /// destination register in the low nibble).
    pub(super) fn bytes(self) -> [u8; 8] {
        let mut out = [0; 8];
        out[0] = self.code;
        out[1] = self.regs;
        out[2..4].copy_from_slice(&self.off.to_ne_bytes());
        out[4..8].copy_from_slice(&self.imm.to_ne_bytes());
        out
    }
}

pub(super) const R0: u8 = 0;
pub(super) const R1: u8 = 1;
pub(super) const R2: u8 = 2;
pub(super) const R3: u8 = 3;
pub(super) const R4: u8 = 4;
pub(super) const R5: u8 = 5;
pub(super) const R6: u8 = 6;
pub(super) const R7: u8 = 7;
pub(super) const R8: u8 = 8;
pub(super) const R9: u8 = 9;
pub(super) const R10: u8 = 10;

// Instruction classes, sizes, modes, operations.
pub(super) const LD: u8 = 0x00;
pub(super) const LDX: u8 = 0x01;
pub(super) const ST: u8 = 0x02;
pub(super) const STX: u8 = 0x03;
pub(super) const ALU: u8 = 0x04;
pub(super) const JMP: u8 = 0x05;
/// Jumps that compare the low 32 bits only (their immediate is a value of
/// 32 bits, not sign-extended).
pub(super) const JMP32: u8 = 0x06;
pub(super) const ALU64: u8 = 0x07;
pub(super) const IMM: u8 = 0x00;
pub(super) const MEM: u8 = 0x60;
// (The arithmetic, the atomic add and the fields of the departure time
// below are for the blocks of the controller per tunnel; until then the
// tests use them.)
/// The mode of an atomic operation on memory, the operation in the
/// immediate ([`Asm::atomic_add`]).
#[cfg_attr(not(test), allow(dead_code))]
pub(super) const ATOMIC: u8 = 0xc0;
pub(super) const K: u8 = 0x00;
pub(super) const X: u8 = 0x08;
pub(super) const ADD: u8 = 0x00;
pub(super) const SUB: u8 = 0x10;
/// `dst *= src`: the low 64 bits of the product.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) const MUL: u8 = 0x20;
/// `dst /= src`, unsigned. By a register that holds 0 the result is 0 (the
/// verifier puts that check in front of the division); an immediate 0 it
/// refuses. An immediate is sign-extended to 64 bits first.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) const DIV: u8 = 0x30;
pub(super) const OR: u8 = 0x40;
pub(super) const AND: u8 = 0x50;
pub(super) const LSH: u8 = 0x60;
pub(super) const RSH: u8 = 0x70;
pub(super) const XOR: u8 = 0xa0;
pub(super) const MOV: u8 = 0xb0;
pub(super) const END: u8 = 0xd0;
pub(super) const TO_BE: u8 = 0x08;
pub(super) const JA: u8 = 0x00;
pub(super) const JEQ: u8 = 0x10;
pub(super) const JGT: u8 = 0x20;
pub(super) const JGE: u8 = 0x30;
pub(super) const JNE: u8 = 0x50;
pub(super) const JLT: u8 = 0xa0;
pub(super) const JLE: u8 = 0xb0;
pub(super) const CALL: u8 = 0x80;
pub(super) const EXIT: u8 = 0x90;
/// The source register of a load of 64 bits (two instructions) whose
/// immediate is the descriptor of a map: the kernel puts the map there.
pub(super) const PSEUDO_MAP_FD: u8 = 1;
/// The placeholders of the maps in the code ([`set_maps`]): the learned
/// endpoints ([`super::hook::LEARN_MAP`]), the IPv6 routers of the
/// breakouts ([`super::hook::ROUTERS6_MAP`]), the counter of a speed test
/// ([`super::speed`]), the counters of the programs
/// ([`super::hook::COUNT_MAP`]), the marker and the DHCP watch of the
/// switch check ([`super::switch_check`]).
pub(super) const MAP_LEARN: i32 = 0;
pub(super) const MAP_ROUTERS6: i32 = 1;
pub(super) const MAP_COUNT: i32 = 2;
pub(super) const MAP_COUNTERS: i32 = 3;
pub(super) const MAP_SEEN: i32 = 4;
pub(super) const MAP_DHCP: i32 = 5;
/// The windows of the broadcast limits of the tunnels
/// ([`super::storm::STORM_MAP`]).
pub(super) const MAP_STORM: i32 = 8;
/// The maps of the devices ([`super::neigh`]): their IP addresses
/// ([`super::hook::NEIGH_MAP`]), their DHCP requests
/// ([`super::hook::DHCP_MAP`]) and where one is put together
/// ([`super::hook::DHCP_SCRATCH_MAP`]).
pub(super) const MAP_NEIGH: i32 = 10;
pub(super) const MAP_DHCP_SEEN: i32 = 11;
pub(super) const MAP_DHCP_SCRATCH: i32 = 12;

/// Access sizes.
#[derive(Debug, Clone, Copy)]
pub(super) enum Size {
    DW = 0x18,
    B = 0x10,
    H = 0x08,
    W = 0x00,
}

/// A place in the program, bound later.
#[derive(Debug, Clone, Copy)]
pub(super) struct Label(usize);

#[derive(Debug, Default)]
pub(super) struct Asm {
    insns: Vec<Insn>,
    labels: Vec<Option<usize>>,
    jumps: Vec<(usize, Label)>,
}

impl Asm {
    pub(super) fn push(&mut self, code: u8, dst: u8, src: u8, off: i16, imm: i32) {
        self.insns.push(Insn {
            code,
            regs: (src << 4) | dst,
            off,
            imm,
        });
    }

    pub(super) fn label(&mut self) -> Label {
        self.labels.push(None);
        Label(self.labels.len() - 1)
    }

    pub(super) fn bind(&mut self, label: Label) {
        self.labels[label.0] = Some(self.insns.len());
    }

    pub(super) fn mov(&mut self, dst: u8, src: u8) {
        self.push(ALU64 | MOV | X, dst, src, 0, 0);
    }

    /// `dst = (u32) dst`: the upper half cleared.
    pub(super) fn zext32(&mut self, dst: u8) {
        self.push(ALU | MOV | X, dst, dst, 0, 0);
    }

    pub(super) fn movi(&mut self, dst: u8, imm: i32) {
        self.push(ALU64 | MOV | K, dst, 0, 0, imm);
    }

    pub(super) fn alui(&mut self, op: u8, dst: u8, imm: i32) {
        self.push(ALU64 | op | K, dst, 0, 0, imm);
    }

    pub(super) fn alu(&mut self, op: u8, dst: u8, src: u8) {
        self.push(ALU64 | op | X, dst, src, 0, 0);
    }

    /// Network to host order of the low 16 bits (the rest cleared); the
    /// same instruction turns host into network order.
    pub(super) fn swap16(&mut self, dst: u8) {
        self.push(ALU | END | TO_BE, dst, 0, 0, 16);
    }

    /// The same for the low 32 bits.
    pub(super) fn swap32(&mut self, dst: u8) {
        self.push(ALU | END | TO_BE, dst, 0, 0, 32);
    }

    /// The same for all 64 bits.
    pub(super) fn swap64(&mut self, dst: u8) {
        self.push(ALU | END | TO_BE, dst, 0, 0, 64);
    }

    /// `dst` = the map with the descriptor `fd` (two instructions; see
    /// [`set_map`]).
    pub(super) fn ld_map_fd(&mut self, dst: u8, fd: i32) {
        self.push(LD | IMM | Size::DW as u8, dst, PSEUDO_MAP_FD, 0, fd);
        self.push(0, 0, 0, 0, 0);
    }

    /// `dst` = `v`, all 64 bits (two instructions; an immediate of one is
    /// sign-extended from 32).
    pub(super) fn ld_imm64(&mut self, dst: u8, v: u64) {
        let [l0, l1, l2, l3, h0, h1, h2, h3] = v.to_le_bytes();
        self.push(
            LD | IMM | Size::DW as u8,
            dst,
            0,
            0,
            i32::from_le_bytes([l0, l1, l2, l3]),
        );
        self.push(0, 0, 0, 0, i32::from_le_bytes([h0, h1, h2, h3]));
    }

    pub(super) fn ldx(&mut self, size: Size, dst: u8, src: u8, off: i16) {
        self.push(LDX | MEM | size as u8, dst, src, off, 0);
    }

    pub(super) fn stx(&mut self, size: Size, dst: u8, off: i16, src: u8) {
        self.push(STX | MEM | size as u8, dst, src, off, 0);
    }

    pub(super) fn sti(&mut self, size: Size, dst: u8, off: i16, imm: i32) {
        self.push(ST | MEM | size as u8, dst, 0, off, imm);
    }

    /// `lock *(size *)(dst + off) += src`, of 32 bits ([`Size::W`]) or 64
    /// ([`Size::DW`]): an atomic add (`BPF_ATOMIC` with `BPF_ADD`, the
    /// `BPF_XADD` of older headers), for a sum that programs on several
    /// CPUs add to. Without `BPF_FETCH`: the JIT of arm64 in 5.15 takes no
    /// other atomic operation. The verifier wants `dst + off` aligned to the
    /// size also where the CPU would not: the fields of a map value laid out
    /// so.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn atomic_add(&mut self, size: Size, dst: u8, off: i16, src: u8) {
        debug_assert!(
            matches!(size, Size::W | Size::DW),
            "an atomic add is of 32 or 64 bits"
        );
        self.push(STX | ATOMIC | size as u8, dst, src, off, i32::from(ADD));
    }

    pub(super) fn jmpi(&mut self, op: u8, dst: u8, imm: i32, to: Label) {
        self.jumps.push((self.insns.len(), to));
        self.push(JMP | op | K, dst, 0, 0, imm);
    }

    pub(super) fn jmp(&mut self, op: u8, dst: u8, src: u8, to: Label) {
        self.jumps.push((self.insns.len(), to));
        self.push(JMP | op | X, dst, src, 0, 0);
    }

    /// A jump on the low 32 bits of `dst` against `imm` (unsigned for the
    /// comparisons of order).
    pub(super) fn jmp32i(&mut self, op: u8, dst: u8, imm: u32, to: Label) {
        self.jumps.push((self.insns.len(), to));
        self.push(
            JMP32 | op | K,
            dst,
            0,
            0,
            i32::from_ne_bytes(imm.to_ne_bytes()),
        );
    }

    /// A jump on all 64 bits of `dst` against `v`: one instruction where
    /// `v` fits an immediate (positive), else three (`v` into `tmp`).
    pub(super) fn jmp64(&mut self, op: u8, dst: u8, v: u64, tmp: u8, to: Label) {
        match i32::try_from(v) {
            Ok(imm) => self.jmpi(op, dst, imm, to),
            Err(_) => {
                self.ld_imm64(tmp, v);
                self.jmp(op, dst, tmp, to);
            }
        }
    }

    pub(super) fn ja(&mut self, to: Label) {
        self.jumps.push((self.insns.len(), to));
        self.push(JMP | JA, 0, 0, 0, 0);
    }

    pub(super) fn call(&mut self, helper: i32) {
        self.push(JMP | CALL, 0, 0, 0, helper);
    }

    pub(super) fn exit(&mut self) {
        self.push(JMP | EXIT, 0, 0, 0, 0);
    }

    /// A decision tree over `ranges` (from, to: both included; sorted, none
    /// overlapping another) for the value in `reg`: jumps to the label of
    /// the range that holds it, else to `none`. Two comparisons per level,
    /// a few also for many ranges; up to three in a row.
    pub(super) fn tree(&mut self, reg: u8, ranges: &[(i32, i32, Label)], none: Label) {
        let ranges: Vec<(u64, u64, Label)> = ranges
            .iter()
            .map(|&(from, to, leaf)| (i64::from(from) as u64, i64::from(to) as u64, leaf))
            .collect();
        self.tree_by(&ranges, none, &mut |a, op, v, to| {
            a.jmpi(op, reg, v as i64 as i32, to);
        });
    }

    /// [`Asm::tree`] over values of 32 bits (all of them: the comparisons
    /// are of 32 bits, unsigned).
    pub(super) fn tree32(&mut self, reg: u8, ranges: &[(u32, u32, Label)], none: Label) {
        let ranges: Vec<(u64, u64, Label)> = ranges
            .iter()
            .map(|&(from, to, leaf)| (u64::from(from), u64::from(to), leaf))
            .collect();
        self.tree_by(&ranges, none, &mut |a, op, v, to| {
            a.jmp32i(op, reg, v as u32, to);
        });
    }

    /// [`Asm::tree`] over values of 64 bits (a comparison with a value that
    /// is no immediate puts it into `tmp` first).
    pub(super) fn tree64(&mut self, reg: u8, tmp: u8, ranges: &[(u64, u64, Label)], none: Label) {
        self.tree_by(ranges, none, &mut |a, op, v, to| {
            a.jmp64(op, reg, v, tmp, to);
        });
    }

    /// The trees: `cmp(asm, op, v, to)` jumps to `to` where the value
    /// compares to `v` as `op` says.
    fn tree_by(
        &mut self,
        ranges: &[(u64, u64, Label)],
        none: Label,
        cmp: &mut impl FnMut(&mut Self, u8, u64, Label),
    ) {
        if ranges.len() <= 3 {
            for &(from, to, leaf) in ranges {
                if from == to {
                    cmp(self, JEQ, from, leaf);
                } else {
                    // (Below it: below every range after it too.)
                    cmp(self, JLT, from, none);
                    cmp(self, JLE, to, leaf);
                }
            }
            self.ja(none);
            return;
        }
        let mid = ranges.len() / 2;
        let (from, to, leaf) = ranges[mid];
        let right = self.label();
        if from == to {
            cmp(self, JEQ, from, leaf);
            cmp(self, JGT, from, right);
        } else {
            cmp(self, JGT, to, right);
            cmp(self, JGE, from, leaf);
        }
        self.tree_by(&ranges[..mid], none, cmp);
        self.bind(right);
        self.tree_by(&ranges[mid + 1..], none, cmp);
    }

    /// True if a jump goes to `label` (the verifier takes no code that is
    /// never reached).
    pub(super) fn is_used(&self, label: Label) -> bool {
        self.jumps.iter().any(|(_, l)| l.0 == label.0)
    }

    /// The instructions, jumps resolved, of a program whose size the config
    /// does not decide: a jump too far or to a place never bound is a
    /// mistake of the code, which the tests find ([`Asm::try_finish`] for
    /// the others).
    pub(super) fn finish(mut self) -> Vec<Insn> {
        let resolved = self.resolve();
        debug_assert!(resolved.is_ok(), "{resolved:?}");
        self.insns
    }

    /// The instructions, jumps resolved; an error where a jump does not
    /// reach its place (an offset of 16 bits: the programs of some configs
    /// are that large) or goes to a place never bound.
    pub(super) fn try_finish(mut self) -> Result<Vec<Insn>, String> {
        self.resolve()?;
        Ok(self.insns)
    }

    /// Puts the offsets into the jumps (one too far as far as it goes, one
    /// to nowhere to the end): the first that does not fit.
    fn resolve(&mut self) -> Result<(), String> {
        let mut wrong = None;
        let len = self.insns.len();
        for (at, label) in std::mem::take(&mut self.jumps) {
            let target = self.labels[label.0].unwrap_or_else(|| {
                wrong.get_or_insert_with(|| {
                    format!("the jump at instruction {at} goes to a place never set")
                });
                len
            });
            let off = i64::try_from(target).unwrap_or(0) - i64::try_from(at).unwrap_or(0) - 1;
            self.insns[at].off = i16::try_from(off).unwrap_or_else(|_| {
                wrong.get_or_insert_with(|| {
                    format!(
                        "the program has {len} instructions, too many for BPF: a jump over {off} of them (at most {})",
                        i16::MAX
                    )
                });
                i16::MAX
            });
        }
        wrong.map_or(Ok(()), Err)
    }
}

/// How a program gets at the bytes of the frame: the variants of every
/// program, the same verdict and frame either way.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Access {
    /// Through helpers: `bpf_skb_load_bytes` onto the stack,
    /// `bpf_skb_store_bytes`. Every kernel takes it, also without
    /// `CAP_PERFMON`.
    #[default]
    Helper,
    /// The headers at constant offsets read directly in the frame (`data`,
    /// `data_end`) where its bytes are in the linear part of the skb (else
    /// through the helper, as above); every write through the helpers, as
    /// above (a program that wrote the frame directly would get a prologue
    /// from the verifier that copies every cloned frame, a flood of the
    /// bridge, a tap, before it runs). 5.15 and 6.1 before its later stable
    /// releases take it only with `CAP_PERFMON` (a packet pointer compared
    /// with `data_end`), which the daemon never uses ([`super::caps`]).
    Direct,
}

impl Access {
    /// Both variants, the helper first.
    pub const ALL: [Self; 2] = [Self::Helper, Self::Direct];
}

/// Where a block finds the bytes of the frame a [`read`] took: what it adds
/// to a register (r10: they are on the stack; else a pointer into the frame,
/// or to the stack where the frame was not linear that far).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Bytes {
    reg: u8,
    off: i16,
}

impl Bytes {
    /// The bytes on the stack at `at`.
    pub(super) const fn stack(at: i16) -> Self {
        Self { reg: R10, off: at }
    }

    /// `dst` = the `size` bytes at `at` of them.
    pub(super) fn ldx(self, a: &mut Asm, size: Size, dst: u8, at: i16) {
        a.ldx(size, dst, self.reg, self.off + at);
    }

    /// From here on they are on the stack at `at` (a way that loaded them
    /// there with a helper): the register points there.
    pub(super) fn now_on_stack(self, a: &mut Asm, at: i16) {
        if self.reg != R10 {
            a.mov(self.reg, R10);
            a.alui(ADD, self.reg, i32::from(at));
        }
    }
}

/// The Ethernet header in front of the IP header (a VLAN tag is in the
/// metadata of the skb there, not in the frame).
pub(super) const ETH: i32 = 14;
/// The protocol number of UDP.
pub(super) const PROTO_UDP: i32 = 17;

/// A 16-bit value (an Ethernet type, a port) as `__sk_buff` and the frame
/// hold it.
pub(super) fn be16(v: u16) -> i32 {
    i32::from(v.to_be())
}

/// On to `hit`, bound right after, where the port in `reg` (as on the
/// wire) is one of `ports` (as on the wire, sorted), else to `miss`: one
/// comparison for one port, a tree for more.
pub(super) fn port_of(a: &mut Asm, reg: u8, ports: &[i32], hit: Label, miss: Label) {
    if let [port] = ports {
        a.jmpi(JNE, reg, *port, miss);
    } else {
        let ranges: Vec<(i32, i32, Label)> = ports.iter().map(|&p| (p, p, hit)).collect();
        a.tree(reg, &ranges, miss);
    }
    a.bind(hit);
}

/// Two registers of r2 to r5 other than `not`, for a bounds check.
fn scratch(not: u8) -> (u8, u8) {
    let mut free = [R2, R3, R4, R5].into_iter().filter(|r| *r != not);
    (free.next().unwrap_or(R4), free.next().unwrap_or(R5))
}

/// The bounds check of a direct access: `ptr` = `data` + `at`; on to `ok`
/// where `len` bytes from there are in the linear part of the frame (a
/// packet pointer compared with `data_end`, 64 bits), else on after it
/// (`end` and `last` used). The verifier proves every access through `ptr`
/// within `len` bytes from this.
pub(super) fn bounds(a: &mut Asm, ptr: u8, at: i32, len: i32, (end, last): (u8, u8), ok: Label) {
    a.ldx(Size::W, ptr, R6, SKB_DATA);
    a.ldx(Size::W, end, R6, SKB_DATA_END);
    if at != 0 {
        a.alui(ADD, ptr, at);
    }
    a.mov(last, ptr);
    a.alui(ADD, last, len);
    a.jmp(JLE, last, end, ok);
}

/// True if `insns` get at the frame directly: they load `data` or
/// `data_end` of the skb in r6 (only [`bounds`] does). The direct variant
/// of a spec without a block that does is the code of the helper one, which
/// every verifier takes without `CAP_PERFMON`.
#[cfg(test)]
pub(super) fn reads_direct(insns: &[Insn]) -> bool {
    insns.iter().any(|i| {
        i.code == LDX | MEM | Size::W as u8
            && i.regs >> 4 == R6
            && (i.off == SKB_DATA || i.off == SKB_DATA_END)
    })
}

/// `bpf_skb_load_bytes` of `len` bytes from `at` of the frame onto the
/// stack at `to`; on to `failed` where the frame is shorter (the helper
/// clears the bytes then). r0 to r4 used.
pub(super) fn load_bytes(a: &mut Asm, at: i32, len: i32, to: i16, failed: Label) {
    a.movi(R2, at);
    load_at(a, to, len, failed);
}

/// [`load_bytes`] from the offset in r2 (one that varies: behind IP
/// options, IPv6 extension headers, in the TCP options).
pub(super) fn load_at(a: &mut Asm, to: i16, len: i32, failed: Label) {
    a.mov(R1, R6);
    a.mov(R3, R10);
    a.alui(ADD, R3, i32::from(to));
    a.movi(R4, len);
    a.call(SKB_LOAD_BYTES);
    a.jmpi(JNE, R0, 0, failed);
}

/// Reads `len` bytes of the frame from `at` (r6 the skb; both constants:
/// a variable offset, behind IP options, IPv6 extension headers or in the
/// TCP options, stays with the helper) for loads at constant offsets
/// ([`Bytes::ldx`]); on to `failed` where the frame is shorter. Through
/// the helper ([`load_bytes`]) onto the stack at `to`. Directly: `base`
/// points to them in the frame where it is linear that far, else to the
/// stack, where the helper loaded them; a register the block keeps while
/// it reads (and no helper that changes the frame comes before: that
/// makes every packet pointer invalid).
pub(super) fn read(
    a: &mut Asm,
    access: Access,
    (at, len): (i32, i32),
    to: i16,
    base: u8,
    failed: Label,
) -> Bytes {
    if access == Access::Helper {
        load_bytes(a, at, len, to, failed);
        return Bytes::stack(to);
    }
    let direct = a.label();
    bounds(a, base, at, len, scratch(base), direct);
    load_bytes(a, at, len, to, failed);
    let bytes = Bytes { reg: base, off: 0 };
    bytes.now_on_stack(a, to);
    a.bind(direct);
    bytes
}

/// Writes the 6 bytes of `mac` at the start of the frame (a destination
/// MAC), r6 the skb, then on to `next`: with `bpf_skb_store_bytes` from the
/// stack at `at` (a slot of 8 bytes, written with one store), in both
/// variants. Directly, the verifier would put a prologue before the
/// program that copies every cloned frame (a flood of the bridge, a tap)
/// before it runs, also those it never writes; the helper copies only a
/// frame it writes. Where the helper fails, nothing could write it. r0 to
/// r5 used.
pub(super) fn write_mac(a: &mut Asm, mac: [u8; 6], at: i16, next: Label) {
    let [m0, m1, m2, m3, m4, m5] = mac;
    a.ld_imm64(R2, u64::from_le_bytes([m0, m1, m2, m3, m4, m5, 0, 0]));
    a.stx(Size::DW, R10, at, R2);
    a.mov(R1, R6);
    a.movi(R2, 0);
    a.mov(R3, R10);
    a.alui(ADD, R3, i32::from(at));
    a.movi(R4, 6);
    a.movi(R5, 0);
    a.call(SKB_STORE_BYTES);
    a.ja(next);
}

/// Puts the map `fd` into every load of the map of the learned endpoints in
/// `insns` (placeholder [`MAP_LEARN`]): how many there are (the tests).
#[cfg(test)]
pub(super) fn set_map(insns: &mut [Insn], fd: i32) -> usize {
    set_maps(insns, &[(MAP_LEARN, fd)])
}

/// Puts the maps `fds` (placeholder, descriptor) into the loads of maps in
/// `insns` ([`Asm::ld_map_fd`]; all in one pass, so a descriptor that
/// equals another placeholder stays): how many there are.
pub(super) fn set_maps(insns: &mut [Insn], fds: &[(i32, i32)]) -> usize {
    let mut n = 0;
    for insn in insns {
        if insn.code == LD | IMM | Size::DW as u8
            && insn.regs >> 4 == PSEUDO_MAP_FD
            && let Some(&(_, fd)) = fds.iter().find(|(placeholder, _)| *placeholder == insn.imm)
        {
            insn.imm = fd;
            n += 1;
        }
    }
    n
}

// Fields of `struct __sk_buff`.
pub(super) const SKB_LEN: i16 = 0;
/// Whom the frame is for (`PACKET_HOST`, `PACKET_OTHERHOST` …).
pub(super) const SKB_PKT_TYPE: i16 = 4;
/// `skb->pkt_type` of broadcast and multicast frames.
pub(super) const PACKET_BROADCAST: i32 = 1;
pub(super) const PACKET_MULTICAST: i32 = 2;
/// `skb->pkt_type` of a frame for another host (to another MAC address).
pub(super) const PACKET_OTHERHOST: i32 = 3;
pub(super) const SKB_PROTOCOL: i16 = 16;
/// The VLAN tag in the metadata (outgoing, the bridge's): whether there is
/// one, its TCI, its protocol (network order).
pub(super) const SKB_VLAN_PRESENT: i16 = 20;
pub(super) const SKB_VLAN_TCI: i16 = 24;
pub(super) const SKB_VLAN_PROTO: i16 = 28;
/// The priority of the frame (`skb->priority`; a program of tc may write
/// it): with the major number of a qdisc, its class (the tin of cake,
/// [`super::prio`]).
pub(super) const SKB_PRIORITY: i16 = 32;
/// The interface the frame came in on (`skb_iif`); 0 for a frame of the box
/// itself.
pub(super) const SKB_INGRESS_IFINDEX: i16 = 36;
pub(super) const SKB_IFINDEX: i16 = 40;
/// The size of the segments of a GSO packet (0: none; Linux 5.7 on).
pub(super) const SKB_GSO_SIZE: i16 = 176;
/// The departure time of the frame (`skb->tstamp`, ns; read and written
/// whole, 64 bits, by a program of tc): fq sends the frame not before it. A
/// store sets the time alone, [`SKB_SET_TSTAMP`] its clock as well.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) const SKB_TSTAMP: i16 = 152;
/// The bytes of the frame on the wire (`qdisc_skb_cb(skb)->pkt_len`; of a
/// GSO packet with the headers of every segment), read only.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) const SKB_WIRE_LEN: i16 = 160;
/// The segments of a GSO packet (`skb_shinfo(skb)->gso_segs`; 0 or 1 for a
/// frame that is none).
#[cfg_attr(not(test), allow(dead_code))]
pub(super) const SKB_GSO_SEGS: i16 = 164;
/// The frame itself: where its linear part starts and ends (`data`,
/// `data_end`; [`Access::Direct`]).
pub(super) const SKB_DATA: i16 = 76;
pub(super) const SKB_DATA_END: i16 = 80;
// Helpers.
pub(super) const MAP_LOOKUP_ELEM: i32 = 1;
pub(super) const MAP_UPDATE_ELEM: i32 = 2;
pub(super) const KTIME_GET_NS: i32 = 5;
pub(super) const GET_PRANDOM_U32: i32 = 7;
pub(super) const SKB_STORE_BYTES: i32 = 9;
pub(super) const L3_CSUM_REPLACE: i32 = 10;
pub(super) const L4_CSUM_REPLACE: i32 = 11;
pub(super) const CLONE_REDIRECT: i32 = 13;
pub(super) const SKB_VLAN_PUSH: i32 = 18;
pub(super) const SKB_VLAN_POP: i32 = 19;
pub(super) const REDIRECT: i32 = 23;
pub(super) const SKB_LOAD_BYTES: i32 = 26;
pub(super) const CSUM_DIFF: i32 = 28;
pub(super) const GET_HASH_RECALC: i32 = 34;
pub(super) const SKB_CHANGE_TAIL: i32 = 38;
pub(super) const SET_HASH_INVALID: i32 = 41;
pub(super) const SET_HASH: i32 = 48;
pub(super) const SKB_ADJUST_ROOM: i32 = 50;
/// `bpf_skb_set_tstamp(skb, time, clock)` (5.18 on): the departure time of
/// the frame with its clock ([`BPF_SKB_CLOCK_MONOTONIC`]); `-EOPNOTSUPP`
/// for a frame the kernel does not take for IP (`skb->protocol`: one with
/// its VLAN tag in the frame). Without it a store to [`SKB_TSTAMP`] sets
/// the time alone ([`super::caps::tstamp`]).
pub(super) const SKB_SET_TSTAMP: i32 = 192;
/// The clock of [`SKB_SET_TSTAMP`] that the departure times of TCP and
/// `bpf_ktime_get_ns` use (`BPF_SKB_CLOCK_MONOTONIC`;
/// `BPF_SKB_TSTAMP_DELIVERY_MONO` in the headers up to 6.10).
pub(super) const BPF_SKB_CLOCK_MONOTONIC: i32 = 1;
// Return values.
/// The frame passes, and no filter after this one sees it (the programs of
/// older versions; the tests).
#[cfg(test)]
pub(super) const TC_ACT_OK: i32 = 0;
pub(super) const TC_ACT_SHOT: i32 = 2;
/// Nothing to say: the filters after this one (of other software) see the
/// frame, then it passes.
pub(super) const TC_ACT_UNSPEC: i32 = -1;
/// `bpf_redirect` to the ingress of the interface.
pub(super) const BPF_F_INGRESS: i32 = 1;
/// `bpf_skb_adjust_room` right after the Ethernet header.
pub(super) const BPF_ADJ_ROOM_MAC: i32 = 1;

// --- Loading ----------------------------------------------------------------

const BPF_MAP_CREATE: libc::c_long = 0;
const BPF_MAP_LOOKUP_ELEM: libc::c_long = 1;
const BPF_MAP_DELETE_ELEM: libc::c_long = 3;
const BPF_MAP_GET_NEXT_KEY: libc::c_long = 4;
const BPF_PROG_LOAD: libc::c_long = 5;
const BPF_OBJ_GET_INFO_BY_FD: libc::c_long = 15;
const BPF_MAP_TYPE_PERCPU_HASH: u32 = 5;
const BPF_MAP_TYPE_PERCPU_ARRAY: u32 = 6;
const BPF_MAP_TYPE_LRU_HASH: u32 = 9;
const BPF_PROG_TYPE_SCHED_CLS: u32 = 3;
/// Size of the part of `union bpf_attr` passed (the kernel takes a shorter
/// or a longer one, the rest zero).
pub(super) const ATTR_SIZE: usize = 128;
const LOG_SIZE: usize = 1 << 16;
/// The verifier's log with its messages and statistics only: the reason
/// it refused a program, on every kernel (with the trace of every
/// instruction, level 1, the log of 6.1 lacks it).
const BPF_LOG_STATS: u32 = 4;
/// The lines of its statistics.
const STATS: [&str; 3] = ["verification time", "stack depth", "processed "];

/// The entries of a map: (key, value).
pub type Entries = Vec<(Vec<u8>, Vec<u8>)>;

/// A map of the daemon or of a speed test (not pinned: it goes with the
/// last descriptor, of its owner or of a program that uses it).
#[derive(Debug)]
pub struct Map {
    fd: OwnedFd,
    key_size: usize,
    value_size: usize,
    max: u32,
    /// A map with a value per CPU: how many CPUs the kernel copies a value
    /// for ([`possible_cpus`]).
    cpus: Option<usize>,
}

impl Map {
    /// Creates an LRU hash map named `name` (at most 15 characters) with
    /// keys and values of these sizes and at most `max` entries.
    pub fn lru_hash(name: &str, key_size: u32, value_size: u32, max: u32) -> Result<Self, String> {
        Self::create(
            BPF_MAP_TYPE_LRU_HASH,
            name,
            (key_size, value_size, max),
            None,
        )
    }

    /// Creates an array with a value per CPU (`BPF_MAP_TYPE_PERCPU_ARRAY`)
    /// named `name` (at most 15 characters): `max` entries (keys `0..max`,
    /// u32) of values of `value_size` bytes, all zero. A program adds to the
    /// value of the CPU it runs on, without atomic operations.
    pub fn percpu_array(name: &str, value_size: u32, max: u32) -> Result<Self, String> {
        let cpus = possible_cpus().map_err(|e| format!("create the BPF map {name}: {e}"))?;
        Self::create(
            BPF_MAP_TYPE_PERCPU_ARRAY,
            name,
            (4, value_size, max),
            Some(cpus),
        )
    }

    /// Creates a hash with a value per CPU (`BPF_MAP_TYPE_PERCPU_HASH`)
    /// named `name` (at most 15 characters), keys and values of these sizes,
    /// at most `max` entries. A program adds to the value of the CPU it runs
    /// on; a new entry is zero on the others.
    pub fn percpu_hash(
        name: &str,
        key_size: u32,
        value_size: u32,
        max: u32,
    ) -> Result<Self, String> {
        let cpus = possible_cpus().map_err(|e| format!("create the BPF map {name}: {e}"))?;
        Self::create(
            BPF_MAP_TYPE_PERCPU_HASH,
            name,
            (key_size, value_size, max),
            Some(cpus),
        )
    }

    #[allow(unsafe_code)]
    fn create(
        kind: u32,
        name: &str,
        (key_size, value_size, max): (u32, u32, u32),
        cpus: Option<usize>,
    ) -> Result<Self, String> {
        let fail = |e: &dyn std::fmt::Display| format!("create the BPF map {name}: {e}");
        raise_memlock();
        let mut attr = [0u8; ATTR_SIZE];
        put32(&mut attr, 0, kind);
        put32(&mut attr, 4, key_size);
        put32(&mut attr, 8, value_size);
        put32(&mut attr, 12, max);
        let bytes = &name.as_bytes()[..name.len().min(15)];
        attr[28..28 + bytes.len()].copy_from_slice(bytes);
        let fd = sys_bpf(BPF_MAP_CREATE, &mut attr).map_err(|e| fail(&e))?;
        let fd = i32::try_from(fd).map_err(|e| fail(&e))?;
        // SAFETY: the kernel just returned this descriptor; nobody else owns it.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        Ok(Self {
            fd,
            key_size: usize::try_from(key_size).map_err(|e| fail(&e))?,
            value_size: usize::try_from(value_size).map_err(|e| fail(&e))?,
            max,
            cpus,
        })
    }

    /// The bytes the kernel copies for the value of a key: of a map with a
    /// value per CPU those of every possible CPU, each padded to 8 bytes.
    fn value_len(&self) -> usize {
        match self.cpus {
            Some(cpus) => cpus * self.value_size.next_multiple_of(8),
            None => self.value_size,
        }
    }

    /// Its descriptor, for [`super::hookgen::load`].
    pub fn fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    /// The attributes of a command on an element: the map, `key` (none: 0)
    /// and the buffer `out` (the value, or the next key).
    fn elem(&self, key: Option<&[u8]>, out: Option<&mut [u8]>) -> [u8; ATTR_SIZE] {
        let mut attr = [0u8; ATTR_SIZE];
        put32(
            &mut attr,
            0,
            u32::try_from(self.fd.as_raw_fd()).unwrap_or(u32::MAX),
        );
        put64(&mut attr, 8, key.map_or(0, |k| k.as_ptr() as u64));
        put64(&mut attr, 16, out.map_or(0, |o| o.as_mut_ptr() as u64));
        attr
    }

    /// All entries: (key, value; of a map with a value per CPU those of
    /// every CPU, see [`Map::value_len`]). One that comes or goes meanwhile
    /// may be missing; none is listed twice.
    pub fn entries(&self) -> Result<Entries, String> {
        // (The caller names the map.)
        let fail = |e: std::io::Error| e.to_string();
        let mut seen = std::collections::BTreeSet::new();
        let mut out = Vec::new();
        let mut key: Option<Vec<u8>> = None;
        // (Where the last key is deleted meanwhile, the kernel starts again
        // from the first: a bound for a map that keeps changing.)
        for _ in 0..u64::from(self.max) * 2 + 16 {
            let mut next = vec![0u8; self.key_size];
            let mut attr = self.elem(key.as_deref(), Some(&mut next));
            match sys_bpf(BPF_MAP_GET_NEXT_KEY, &mut attr) {
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => break,
                other => other.map_err(fail)?,
            };
            if seen.insert(next.clone()) {
                let mut value = vec![0u8; self.value_len()];
                let mut attr = self.elem(Some(&next), Some(&mut value));
                match sys_bpf(BPF_MAP_LOOKUP_ELEM, &mut attr) {
                    Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {}
                    other => {
                        other.map_err(fail)?;
                        out.push((next.clone(), value));
                    }
                }
            }
            key = Some(next);
        }
        Ok(out)
    }

    /// Deletes the entry of `key` (none there: no error).
    pub fn delete(&self, key: &[u8]) -> Result<(), String> {
        if key.len() != self.key_size {
            return Err(format!("a key of {} bytes for the BPF map", key.len()));
        }
        let mut attr = self.elem(Some(key), None);
        match sys_bpf(BPF_MAP_DELETE_ELEM, &mut attr) {
            Err(e) if e.raw_os_error() != Some(libc::ENOENT) => {
                Err(format!("delete from the BPF map: {e}"))
            }
            _ => Ok(()),
        }
    }

    /// The values of `key` of every possible CPU, of a map with a value per
    /// CPU.
    pub fn per_cpu(&self, key: &[u8]) -> Result<Vec<Vec<u8>>, String> {
        if self.cpus.is_none() || key.len() != self.key_size {
            return Err("no such key in a BPF map with a value per CPU".into());
        }
        let mut values = vec![0u8; self.value_len()];
        let mut attr = self.elem(Some(key), Some(&mut values));
        sys_bpf(BPF_MAP_LOOKUP_ELEM, &mut attr).map_err(|e| format!("read the BPF map: {e}"))?;
        Ok(values
            .chunks(self.value_size.next_multiple_of(8))
            .map(|v| v[..self.value_size].to_vec())
            .collect())
    }

    /// Sets the entry of `key` to `value` (the tests: an entry of their
    /// own).
    #[cfg(test)]
    pub(super) fn update(&self, key: &[u8], value: &[u8]) -> Result<(), String> {
        const BPF_MAP_UPDATE_ELEM: libc::c_long = 2;
        if key.len() != self.key_size || value.len() != self.value_len() {
            return Err("a key or value of the wrong size for the BPF map".into());
        }
        let mut value = value.to_vec();
        let mut attr = self.elem(Some(key), Some(&mut value));
        sys_bpf(BPF_MAP_UPDATE_ELEM, &mut attr)
            .map(drop)
            .map_err(|e| format!("update the BPF map: {e}"))
    }
}

/// The id of a loaded program (as `tc filter show` and `bpftool` say it).
pub fn prog_id(fd: BorrowedFd<'_>) -> Result<u32, String> {
    // The start of `struct bpf_prog_info`: its type, its id.
    let mut info = [0u8; 8];
    let mut attr = [0u8; ATTR_SIZE];
    put32(
        &mut attr,
        0,
        u32::try_from(fd.as_raw_fd()).map_err(|e| e.to_string())?,
    );
    put32(&mut attr, 4, 8);
    put64(&mut attr, 8, info.as_mut_ptr() as u64);
    sys_bpf(BPF_OBJ_GET_INFO_BY_FD, &mut attr)
        .map_err(|e| format!("read the id of a BPF program: {e}"))?;
    Ok(u32::from_ne_bytes([info[4], info[5], info[6], info[7]]))
}

/// How many CPUs the kernel copies a value for in a map with a value per
/// CPU: those that are possible (`/sys/devices/system/cpu/possible`, such
/// as `0-3`), counted up to the highest (more than the kernel copies only
/// where there are gaps, which it leaves zero).
pub fn possible_cpus() -> Result<usize, String> {
    let path = "/sys/devices/system/cpu/possible";
    let text = std::fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
    cpus_up_to(&text).ok_or_else(|| format!("{path} says {text:?}"))
}

/// One more than the highest CPU of a list such as `0-3,8`.
fn cpus_up_to(list: &str) -> Option<usize> {
    let mut highest = None;
    for part in list.trim().split(',') {
        let (from, to) = part.split_once('-').unwrap_or((part, part));
        let (from, to): (usize, usize) = (from.parse().ok()?, to.parse().ok()?);
        if from > to {
            return None;
        }
        highest = highest.max(Some(to));
    }
    highest.map(|h| h + 1)
}

/// The system call `bpf(cmd, attr)`: what it returned.
#[allow(unsafe_code)]
pub(super) fn sys_bpf(
    cmd: libc::c_long,
    attr: &mut [u8; ATTR_SIZE],
) -> std::io::Result<libc::c_long> {
    // SAFETY: `attr` is a zeroed `union bpf_attr` prefix of `ATTR_SIZE`
    // bytes for `cmd`; the pointers in it refer to buffers of the caller
    // that live for the duration of the call, of the sizes the command
    // expects (those of the keys and values of the map, of the info).
    let rc = unsafe { libc::syscall(libc::SYS_bpf, cmd, attr.as_mut_ptr(), ATTR_SIZE) };
    if rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(rc)
}

/// Why a program was not loaded ([`load_program`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadError {
    /// The error of `BPF_PROG_LOAD` (`None`: not called, e.g. the program
    /// lacks a map it needs).
    pub errno: Option<i32>,
    /// What happened, in the verifier's words where it said something.
    pub message: String,
}

impl LoadError {
    /// A failure before the kernel was asked.
    pub(super) fn other(message: String) -> Self {
        Self {
            errno: None,
            message,
        }
    }

    /// A program too large for the jumps of BPF (an offset of 16 bits), or
    /// one with a jump to a place never set: never asked for, it is refused
    /// as the verifier refuses one too complex for it (`E2BIG`), so that a
    /// smaller variant is tried ([`LoadError::refused`]).
    pub(super) fn too_large(message: String) -> Self {
        Self {
            errno: Some(libc::E2BIG),
            message,
        }
    }

    /// A failure of the moment: no memory (`ENOMEM`), a signal while the
    /// verifier ran or a busy kernel (`EAGAIN`, `EBUSY`, `EINTR`). The same
    /// program may pass the next time.
    pub fn transient(&self) -> bool {
        self.errno.is_some_and(|errno| {
            matches!(
                errno,
                libc::ENOMEM | libc::EAGAIN | libc::EBUSY | libc::EINTR
            )
        })
    }

    /// The kernel refused the program (the verifier: `EACCES`, `EINVAL`,
    /// `E2BIG` where it is too complex for it, [`LoadError::too_large`];
    /// or else, e.g. a JIT that cannot compile it): it refuses it again,
    /// another program may pass. None of that: a failure of the moment
    /// ([`LoadError::transient`]), `EPERM` (before 5.11 `RLIMIT_MEMLOCK`,
    /// or a capability), or the kernel not asked at all.
    pub fn refused(&self) -> bool {
        self.errno.is_some_and(|errno| errno != libc::EPERM) && !self.transient()
    }
}

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

/// Loads a program of the type of tc classifiers (`SCHED_CLS`) into the
/// kernel, named `name` (at most 15 characters). The error says why not, in
/// the verifier's words (from a second attempt with its log on).
pub fn load(insns: &[Insn], name: &str) -> Result<OwnedFd, String> {
    load_program(insns, name).map_err(|e| e.message)
}

/// [`load`], with an error that tells a refusal of the verifier from other
/// failures ([`LoadError::refused`]).
pub fn load_program(insns: &[Insn], name: &str) -> Result<OwnedFd, LoadError> {
    raise_memlock();
    let code: Vec<u8> = insns.iter().copied().flat_map(Insn::bytes).collect();
    let e = match prog_load(&code, name, None) {
        Ok(fd) => return Ok(fd),
        Err(e) => e,
    };
    let mut log = vec![0u8; LOG_SIZE];
    let again = prog_load(&code, name, Some((&mut log, BPF_LOG_STATS)));
    let text = String::from_utf8_lossy(&log);
    let lines: Vec<&str> = text
        .trim_end_matches('\0')
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !STATS.iter().any(|s| l.starts_with(s)))
        .collect();
    let mut out = format!("load the BPF program: {e}");
    if !lines.is_empty() {
        let reason = lines[lines.len().saturating_sub(3)..].join("; ");
        out.push_str(&format!(" ({reason})"));
    }
    if again.is_ok() {
        // Not used: a program the kernel takes only with the log on is a
        // quirk to be found out.
        out.push_str("; with the verifier's log on it was taken");
    }
    Err(LoadError {
        errno: e.raw_os_error(),
        message: out,
    })
}

/// Whether this kernel runs BPF programs of wanderlan at all, with the
/// capabilities of the caller: loads the smallest (`r0 = -1; exit`). The
/// error says why not, and whether it may pass the next time
/// ([`LoadError::transient`]).
pub fn probe() -> Result<(), LoadError> {
    probe_program().map(drop)
}

/// The smallest program (`r0 = -1; exit`: every frame goes on), loaded.
pub fn probe_program() -> Result<OwnedFd, LoadError> {
    let mut a = Asm::default();
    a.movi(R0, TC_ACT_UNSPEC);
    a.exit();
    load_program(&a.finish(), "wl_probe")
}

/// A program with the direct access of [`Access::Direct`]: a [`read`]
/// (its bounds check against `data_end`, its fallback to the helper).
pub(super) fn direct_probe_program() -> Vec<Insn> {
    let mut a = Asm::default();
    let next = a.label();
    a.mov(R6, R1);
    let bytes = read(&mut a, Access::Direct, (14, 20), -24, R9, next);
    bytes.ldx(&mut a, Size::B, R2, 9);
    a.jmpi(JNE, R2, 17, next);
    a.bind(next);
    a.movi(R0, TC_ACT_UNSPEC);
    a.exit();
    a.finish()
}

/// Whether this kernel takes programs that read the frame directly
/// ([`Access::Direct`]) with the capabilities of the caller. The error says
/// why not, in the verifier's words.
pub fn probe_direct() -> Result<(), String> {
    load(&direct_probe_program(), "wl_probe_direct").map(drop)
}

/// A program that gives the frame a departure time with its clock
/// ([`SKB_SET_TSTAMP`]): now.
pub(super) fn tstamp_probe_program() -> Vec<Insn> {
    let mut a = Asm::default();
    a.mov(R6, R1);
    a.call(KTIME_GET_NS);
    a.mov(R1, R6);
    a.mov(R2, R0);
    a.movi(R3, BPF_SKB_CLOCK_MONOTONIC);
    a.call(SKB_SET_TSTAMP);
    a.movi(R0, TC_ACT_UNSPEC);
    a.exit();
    a.finish()
}

/// Whether this kernel takes `bpf_skb_set_tstamp` in the programs of tc
/// (5.18 on) with the capabilities of the caller: loads a program that
/// calls it ([`super::caps::Tstamp::of`] tells what follows).
pub fn probe_tstamp() -> Result<(), LoadError> {
    load_program(&tstamp_probe_program(), "wl_probe_tstamp").map(drop)
}

pub(super) fn put32(attr: &mut [u8; ATTR_SIZE], at: usize, v: u32) {
    attr[at..at + 4].copy_from_slice(&v.to_ne_bytes());
}

pub(super) fn put64(attr: &mut [u8; ATTR_SIZE], at: usize, v: u64) {
    attr[at..at + 8].copy_from_slice(&v.to_ne_bytes());
}

#[allow(unsafe_code)]
fn prog_load(
    insns: &[u8],
    name: &str,
    log: Option<(&mut Vec<u8>, u32)>,
) -> std::io::Result<OwnedFd> {
    let license = c"Dual MIT/GPL";
    let name = &name.as_bytes()[..name.len().min(15)];
    let mut attr = [0u8; ATTR_SIZE];
    put32(&mut attr, 0, BPF_PROG_TYPE_SCHED_CLS);
    put32(&mut attr, 4, u32::try_from(insns.len() / 8).unwrap_or(0));
    put64(&mut attr, 8, insns.as_ptr() as u64);
    put64(&mut attr, 16, license.as_ptr() as u64);
    if let Some((log, level)) = log {
        put32(&mut attr, 24, level);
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

// --- For the tests ----------------------------------------------------------

/// The destination MAC address of a frame for this host in a test run: that
/// of the loopback device, all zero. `BPF_PROG_TEST_RUN` sets `pkt_type` as
/// for a frame coming in on that device (`eth_type_trans`): a frame to any
/// other unicast address is for another host (`PACKET_OTHERHOST`), which
/// the blocks of ECN, the flow hash and learning leave alone.
#[cfg(test)]
pub(super) const TEST_RUN_HOST: [u8; 6] = [0; 6];

/// Runs the program `prog` once on `frame` (`BPF_PROG_TEST_RUN`: a frame of
/// its own, as if it came in on no interface; `ingress_ifindex` 0; for this
/// host where its destination is [`TEST_RUN_HOST`]): what it returned, and
/// the frame as it left.
#[cfg(test)]
pub(super) fn test_run(prog: &OwnedFd, frame: &[u8]) -> Result<(u32, Vec<u8>), String> {
    test_run_from(prog, frame, 0)
}

/// [`test_run`], the frame as if it came in on the interface `came_in_on`
/// (`ingress_ifindex`: a frame the bridge forwards; 0: none). Kernels
/// before 6.1 do not take that (`EINVAL`).
#[cfg(test)]
pub(super) fn test_run_from(
    prog: &OwnedFd,
    frame: &[u8],
    came_in_on: u32,
) -> Result<(u32, Vec<u8>), String> {
    test_run_repeat(prog, frame, came_in_on, 1).map(|run| (run.ret, run.out))
}

/// What [`test_run_repeat`] saw.
#[cfg(test)]
#[derive(Debug)]
pub(super) struct TestRun {
    /// What the last run returned.
    pub ret: u32,
    /// The frame as the last run left it.
    pub out: Vec<u8>,
    /// The mean time of a run in ns, as the kernel measured it
    /// (`duration`: the runs and its loop around them, not the call).
    pub ns: u32,
}

/// [`test_run_from`] `repeat` times in one call. The kernel runs the
/// program again on the same skb, as the run before left it: a frame the
/// program changes (an MSS clamped, a packet split) is changed only in the
/// first run.
#[cfg(test)]
#[allow(unsafe_code)]
pub(super) fn test_run_repeat(
    prog: &OwnedFd,
    frame: &[u8],
    came_in_on: u32,
    repeat: u32,
) -> Result<TestRun, String> {
    const BPF_PROG_TEST_RUN: libc::c_long = 10;
    let mut out = vec![0u8; frame.len() + 512];
    let size = |n: usize| u32::try_from(n).map_err(|e| e.to_string());
    // The start of `struct __sk_buff`, up to `ingress_ifindex`.
    let mut ctx = [0u8; 40];
    ctx[usize::try_from(SKB_INGRESS_IFINDEX).unwrap_or(36)..]
        .copy_from_slice(&came_in_on.to_ne_bytes());
    let mut attr = [0u8; ATTR_SIZE];
    put32(
        &mut attr,
        0,
        u32::try_from(prog.as_raw_fd()).map_err(|e| e.to_string())?,
    );
    put32(&mut attr, 8, size(frame.len())?);
    put32(&mut attr, 12, size(out.len())?);
    put64(&mut attr, 16, frame.as_ptr() as u64);
    put64(&mut attr, 24, out.as_mut_ptr() as u64);
    put32(&mut attr, 32, repeat);
    if came_in_on != 0 {
        put32(&mut attr, 40, size(ctx.len())?);
        put64(&mut attr, 48, ctx.as_ptr() as u64);
    }
    // SAFETY: `attr` is a zeroed `union bpf_attr` prefix for
    // BPF_PROG_TEST_RUN; the frame, the buffer for the result and the
    // context live for the duration of the call, with their sizes (the
    // context only read). The kernel writes the return
    // value, the size of the result and the duration back into `attr`.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_PROG_TEST_RUN,
            attr.as_mut_ptr(),
            ATTR_SIZE,
        )
    };
    if rc < 0 {
        return Err(format!(
            "BPF_PROG_TEST_RUN: {}",
            std::io::Error::last_os_error()
        ));
    }
    let get32 =
        |at: usize| u32::from_ne_bytes([attr[at], attr[at + 1], attr[at + 2], attr[at + 3]]);
    out.truncate(usize::try_from(get32(12)).map_err(|e| e.to_string())?);
    Ok(TestRun {
        ret: get32(4),
        out,
        ns: get32(36),
    })
}

/// Runs `f` in a thread of its own that has only the capabilities of the
/// service (`CAP_NET_ADMIN`, `CAP_NET_RAW`, `CAP_BPF`; capabilities belong
/// to a thread): the verifier is stricter without `CAP_PERFMON` and
/// `CAP_SYS_ADMIN` (no variable offsets on the stack or added to a packet
/// pointer, no uninitialised stack; before 6.1.y and on 5.15 no comparison
/// of a packet pointer with `data_end`, so no direct packet access), also
/// where the tests run as root with all of them (the kernels in QEMU).
#[cfg(test)]
pub(super) fn restricted<T: Send>(f: impl FnOnce() -> T + Send) -> T {
    super::caps::with_caps(super::caps::SERVICE, f)
        .unwrap_or_else(|e| panic!("keep only CAP_NET_ADMIN, CAP_NET_RAW and CAP_BPF: {e}"))
}

/// [`restricted`] with `CAP_PERFMON` as well, for the direct variants of the
/// programs on kernels that take them only so (5.15, early 6.1: the daemon
/// takes the helpers there, [`super::caps`]; the tests compare both
/// variants all the same). The test process needs it
/// (`scripts/kernel-tests.sh` adds it).
#[cfg(test)]
pub(super) fn restricted_perfmon<T: Send>(f: impl FnOnce() -> T + Send) -> T {
    let caps = super::caps::SERVICE | 1 << super::caps::CAP_PERFMON;
    super::caps::with_caps(caps, f).unwrap_or_else(|e| {
        panic!("keep only CAP_NET_ADMIN, CAP_NET_RAW, CAP_BPF and CAP_PERFMON: {e}")
    })
}

/// [`restricted_async`], with what the future gives.
#[cfg(test)]
pub(super) fn restricted_async_out<T: Send, F: std::future::Future<Output = T>>(
    test: impl FnOnce() -> F + Send,
) -> T {
    restricted(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(test())
    })
}

/// [`restricted`] for a test of tokio: the future of `test` on a runtime
/// of its own, in that thread.
#[cfg(test)]
pub(super) fn restricted_async<F: std::future::Future<Output = ()>>(
    test: impl FnOnce() -> F + Send,
) {
    restricted(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(test());
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The instructions of the controller per tunnel as the kernel defines
    /// them (`include/uapi/linux/bpf.h`, `bpf_common.h`; the destination
    /// register in the low nibble of the second byte, the offset and the
    /// immediate little-endian).
    #[test]
    fn the_arithmetic_and_the_atomic_add_are_encoded_as_the_kernel_reads_them() {
        let one = |emit: &dyn Fn(&mut Asm)| {
            let mut a = Asm::default();
            emit(&mut a);
            let insns = a.finish();
            assert_eq!(insns.len(), 1);
            insns[0].bytes()
        };
        // BPF_ALU64 | BPF_MUL | BPF_X (0x07 | 0x20 | 0x08), r2 *= r3.
        assert_eq!(one(&|a| a.alu(MUL, R2, R3)), [0x2f, 0x32, 0, 0, 0, 0, 0, 0]);
        // BPF_ALU64 | BPF_MUL | BPF_K, r2 *= 1000.
        assert_eq!(
            one(&|a| a.alui(MUL, R2, 1000)),
            [0x27, 0x02, 0, 0, 0xe8, 0x03, 0, 0]
        );
        // BPF_ALU64 | BPF_DIV | BPF_X (0x07 | 0x30 | 0x08), r4 /= r5.
        assert_eq!(one(&|a| a.alu(DIV, R4, R5)), [0x3f, 0x54, 0, 0, 0, 0, 0, 0]);
        // BPF_ALU64 | BPF_DIV | BPF_K, r4 /= 1024.
        assert_eq!(
            one(&|a| a.alui(DIV, R4, 1024)),
            [0x37, 0x04, 0, 0, 0, 0x04, 0, 0]
        );
        // BPF_STX | BPF_ATOMIC | BPF_W (0x03 | 0xc0 | 0x00), imm BPF_ADD:
        // lock *(u32 *)(r9 + 8) += r8.
        assert_eq!(
            one(&|a| a.atomic_add(Size::W, R9, 8, R8)),
            [0xc3, 0x89, 8, 0, 0, 0, 0, 0]
        );
        // BPF_STX | BPF_ATOMIC | BPF_DW (0x03 | 0xc0 | 0x18): lock *(u64 *)(r9 + 16) += r7.
        assert_eq!(
            one(&|a| a.atomic_add(Size::DW, R9, 16, R7)),
            [0xdb, 0x79, 16, 0, 0, 0, 0, 0]
        );
        // The fields of `struct __sk_buff` (the same in 5.15 and 6.18):
        // tstamp read and written whole (BPF_LDX/BPF_STX | BPF_MEM | BPF_DW),
        // wire_len and gso_segs read (BPF_W).
        assert_eq!(
            one(&|a| a.ldx(Size::DW, R3, R6, SKB_TSTAMP)),
            [0x79, 0x63, 152, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            one(&|a| a.stx(Size::DW, R6, SKB_TSTAMP, R3)),
            [0x7b, 0x36, 152, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            one(&|a| a.ldx(Size::W, R7, R6, SKB_WIRE_LEN)),
            [0x61, 0x67, 160, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            one(&|a| a.ldx(Size::W, R8, R6, SKB_GSO_SEGS)),
            [0x61, 0x68, 164, 0, 0, 0, 0, 0]
        );
        // bpf_skb_set_tstamp (`FN(skb_set_tstamp, 192, …)`) with the clock
        // BPF_SKB_CLOCK_MONOTONIC (1): BPF_JMP | BPF_CALL, imm 192, and
        // BPF_ALU64 | BPF_MOV | BPF_K, r3 = 1.
        assert_eq!(
            one(&|a| a.call(SKB_SET_TSTAMP)),
            [0x85, 0, 0, 0, 0xc0, 0, 0, 0]
        );
        assert_eq!(
            one(&|a| a.movi(R3, BPF_SKB_CLOCK_MONOTONIC)),
            [0xb7, 0x03, 0, 0, 1, 0, 0, 0]
        );
        // The comparison of sequence numbers (a before b: (s32)(a - b) < 0)
        // needs no signed jump: BPF_JMP32 | BPF_JGE | BPF_K on a - b against
        // 0x80000000, an immediate of 32 bits that JMP32 compares as it is.
        let mut a = Asm::default();
        let before = a.label();
        a.jmp32i(JGE, R2, 0x8000_0000, before);
        a.bind(before);
        assert_eq!(a.finish()[0].bytes(), [0x36, 0x02, 0, 0, 0, 0, 0, 0x80]);
    }

    /// The buffer for the values of every CPU is never too small (the
    /// kernel writes one value per possible CPU into it).
    #[test]
    fn the_possible_cpus_are_counted_up_to_the_highest() {
        assert_eq!(cpus_up_to("0-3\n"), Some(4));
        assert_eq!(cpus_up_to("0"), Some(1));
        assert_eq!(cpus_up_to("0-1,4-5"), Some(6));
        assert_eq!(cpus_up_to(""), None);
        assert_eq!(cpus_up_to("3-1"), None);
    }
}
