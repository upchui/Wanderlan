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

    /// The most instructions the kernel makes of this one while it loads the
    /// program (Linux 6.12 to 7.3): a field of the skb read or written as it
    /// lies in there (`convert_ctx_accesses`), a lookup of a map inlined, a
    /// division guarded, a sum that may be a pointer masked
    /// (`do_misc_fixups`), a barrier behind a store to the stack
    /// (`BPF_ST_NOSPEC`), and with `net.core.bpf_jit_harden = 2` every
    /// constant hidden in two more (`bpf_jit_blind_constants`). r6 is the
    /// skb ([`super::hookgen`]). (A barrier before an instruction is not in
    /// it: newer kernels put one where Linux 6.12 refuses the program.)
    pub(super) fn most(self) -> usize {
        let (class, op) = (self.code & 0x07, self.code & 0xf0);
        let (dst, src) = (self.regs & 0x0f, self.regs >> 4);
        let by_register = self.code & X != 0;
        let hidden = if by_register { 1 } else { 3 };
        match class {
            // (A value of 64 bits: its second half has the code 0.)
            LD if self.code == 0 => 3,
            LD => 4,
            LDX if src == R6 => match self.off {
                SKB_TSTAMP => 8,
                SKB_VLAN_PRESENT => 7,
                SKB_GSO_SIZE | SKB_GSO_SEGS | SKB_PKT_TYPE => 4,
                SKB_IFINDEX => 2,
                _ => 1,
            },
            LDX => 1,
            STX if dst == R6 && self.off == SKB_TSTAMP => 6,
            STX => 2,
            ST => 4,
            ALU | ALU64 => match op {
                DIV | MOD if by_register => 6,
                ADD | SUB if by_register && class == ALU64 => 13,
                LSH | RSH | ARSH | END => 1,
                _ => hidden,
            },
            _ => match (class, op) {
                (JMP, CALL) if self.imm == MAP_LOOKUP_ELEM => 16,
                (JMP, CALL | EXIT | JA) => 1,
                _ => hidden,
            },
        }
    }
}

/// How many instructions a jump reaches over: its offset has 16 bits.
pub(super) const REACH: usize = i16::MAX as usize;
/// What [`Asm::step_jumps`] keeps free of [`REACH`] for the steps that come
/// into the way of a jump later (and so the most steps of a program).
const SPARE: usize = 1024;

/// Before each instruction (and behind the last) how many the kernel may
/// have made of those before it ([`Insn::most`]).
pub(super) fn grown(insns: &[Insn]) -> Vec<usize> {
    let mut sum = 0;
    let mut out = Vec::with_capacity(insns.len() + 1);
    out.push(0);
    for insn in insns {
        sum += insn.most();
        out.push(sum);
    }
    out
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
/// The mode of an atomic operation on memory, the operation in the
/// immediate ([`Asm::atomic_add`]).
pub(super) const ATOMIC: u8 = 0xc0;
/// `BPF_FETCH`: the atomic gives the value there before
/// ([`Asm::atomic_fetch_add`]).
const FETCH: i32 = 0x01;
/// `BPF_XCHG` (with `BPF_FETCH`), the immediate of [`Asm::atomic_xchg`].
pub(super) const XCHG: i32 = 0xe0 | 0x01;
/// The atomic compare and exchange (it always gives the value before).
const CMPXCHG: i32 = 0xf0 | FETCH;
pub(super) const K: u8 = 0x00;
pub(super) const X: u8 = 0x08;
pub(super) const ADD: u8 = 0x00;
pub(super) const SUB: u8 = 0x10;
/// `dst *= src`: the low 64 bits of the product.
pub(super) const MUL: u8 = 0x20;
/// `dst /= src`, unsigned. By a register that holds 0 the result is 0 (the
/// verifier puts that check in front of the division); an immediate 0 it
/// refuses. An immediate is sign-extended to 64 bits first.
pub(super) const DIV: u8 = 0x30;
pub(super) const OR: u8 = 0x40;
pub(super) const AND: u8 = 0x50;
pub(super) const LSH: u8 = 0x60;
pub(super) const RSH: u8 = 0x70;
/// `dst %= src`, unsigned; an immediate 0 the verifier refuses.
pub(super) const MOD: u8 = 0x90;
pub(super) const XOR: u8 = 0xa0;
pub(super) const MOV: u8 = 0xb0;
/// A right shift that keeps the sign.
pub(super) const ARSH: u8 = 0xc0;
pub(super) const END: u8 = 0xd0;
pub(super) const TO_BE: u8 = 0x08;
pub(super) const JA: u8 = 0x00;
pub(super) const JEQ: u8 = 0x10;
pub(super) const JGT: u8 = 0x20;
pub(super) const JGE: u8 = 0x30;
pub(super) const JNE: u8 = 0x50;
/// Greater, and less or equal, both values signed (the in flight of a
/// tunnel less its correction may be below 0; a difference of 32 bits).
pub(super) const JSGT: u8 = 0x60;
pub(super) const JLT: u8 = 0xa0;
pub(super) const JLE: u8 = 0xb0;
pub(super) const JSLE: u8 = 0xd0;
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
/// The claims of the spanning trees ([`super::spantree::CLAIM_MAP`]).
pub(super) const MAP_CLAIMS: i32 = 57;
/// The maps of the pacer of the tunnels ([`super::pacer`]): the
/// connections ([`super::pacer::CONN_MAP`]), what the daemon says to the
/// programs of a tunnel ([`super::pacer::CTL_MAP`]), their counters
/// ([`super::pacer::STAT_MAP`]), the zeros new entries are made from
/// ([`super::pacer::ZEROS_MAP`]) and what they share between CPUs
/// ([`super::pacer::FLY_MAP`]: the latest departure time, the cut, the sums
/// in flight).
pub(super) const MAP_CONN: i32 = 6;
pub(super) const MAP_TUN_CTL: i32 = 7;
pub(super) const MAP_TUN_STAT: i32 = 9;
pub(super) const MAP_TUN_ZEROS: i32 = 13;
pub(super) const MAP_TUN_FLY: i32 = 14;
/// The maps of the WireGuard lanes ([`super::lanes`]): the pins of the
/// flows ([`super::lanes::PINS_MAP`]), the counts of the port trials
/// ([`super::lanes::TRIAL_MAP`]), the weights of the lanes
/// ([`super::lanes::WEIGHTS_MAP`]).
pub(super) const MAP_LANES: i32 = 15;
pub(super) const MAP_LANE_TRIAL: i32 = 16;
pub(super) const MAP_LANE_W: i32 = 17;
/// The maps of the resequencing of striped lanes (an experiment,
/// [`super::lanes::reseq`]): the clock offset per tunnel
/// ([`super::lanes::reseq::STATE_MAP`]) and its counters
/// ([`super::lanes::reseq::STAT_MAP`]).
pub(super) const MAP_RESEQ: i32 = 18;
pub(super) const MAP_RESEQ_ST: i32 = 19;
/// The maps of the lane relay's interception ([`super::relay_hook`]): the
/// flows diverted into its namespace, those it hands back to a tunnel, the
/// peers ready for new splits, the veth of each network VLAN, the counters
/// of the rare ways.
pub(super) const MAP_RL_DIV: i32 = 20;
pub(super) const MAP_RL_INJ: i32 = 21;
pub(super) const MAP_RL_READY: i32 = 22;
pub(super) const MAP_RL_VETH: i32 = 23;
pub(super) const MAP_RL_CNT: i32 = 24;
/// The mirror of the bridges' FDBs for B1 ([`super::relay_hook::FDB_MAP`]).
pub(super) const MAP_RL_FDB: i32 = 25;
/// The lane relay's maps of IPv6: the flows into its namespace and out of
/// it, the peers ready for new splits of IPv6
/// ([`super::relay_hook::DIV6_MAP`], [`super::relay_hook::INJ6_MAP`],
/// [`super::relay_hook::READY6_MAP`]).
pub(super) const MAP_RL_DIV6: i32 = 34;
pub(super) const MAP_RL_INJ6: i32 = 35;
pub(super) const MAP_RL_READY6: i32 = 36;
/// The devices whose connections go past the lane relay
/// ([`super::relay_hook::PAST_MAP`]).
pub(super) const MAP_RL_PAST: i32 = 56;
/// The maps of the breakout check ([`super::fwcheck_hook`]): the gateways
/// of the devices ([`crate::fwcheck::GW_MAP`]), the tests waiting for an
/// answer ([`crate::fwcheck::PROBE_MAP`]) and how many wait
/// ([`crate::fwcheck::PENDING_MAP`]).
pub(super) const MAP_FW_GW: i32 = 26;
pub(super) const MAP_FW_PROBE: i32 = 27;
pub(super) const MAP_FW_PEND: i32 = 28;
/// The maps of the table of the compression ([`super::ctable`]): the
/// entries a box sends by ([`super::ctable::TX_MAP`]), their states
/// ([`super::ctable::STATE_MAP`]), the conversations without one
/// ([`super::ctable::WANT_MAP`]), the entries it decodes by
/// ([`super::ctable::RX_MAP`]), the counters per peer
/// ([`super::ctable::COUNT_MAP`]).
pub(super) const MAP_CT_TX: i32 = 29;
pub(super) const MAP_CT_ST: i32 = 30;
pub(super) const MAP_CT_WANT: i32 = 31;
pub(super) const MAP_CT_RX: i32 = 32;
pub(super) const MAP_CT_CNT: i32 = 33;
/// The maps of the bundling of the split packets ([`super::bundle`]): the
/// rests waiting per WireGuard device and peer ([`super::bundle::TX_MAP`]),
/// the parts waiting for their other one ([`super::bundle::RX_MAP`]), the
/// flows sent through the detour last ([`super::bundle::FLOW_MAP`]), the
/// peers nothing is bundled to for now ([`super::bundle::EASE_MAP`]), the
/// room of each CPU for the rest of a frame it cuts on its own
/// ([`super::bundle::CUT_MAP`]). (41 and 42: [`MAP_HDR`].)
pub(super) const MAP_BU_TX: i32 = 37;
pub(super) const MAP_BU_RX: i32 = 38;
pub(super) const MAP_BU_FLOW: i32 = 39;
pub(super) const MAP_BU_EASE: i32 = 40;
pub(super) const MAP_BU_CUT: i32 = 43;
/// The maps of the legs' packets without the MPTCP option
/// ([`super::headers`]): the subflows
/// ([`super::headers::SUBFLOW_MAP`]), the MSS of the peers
/// ([`super::headers::MSS_MAP`]).
pub(super) const MAP_HDR: i32 = 41;
pub(super) const MAP_HDR_MSS: i32 = 42;
/// The maps of the send limit of the encrypted tunnels ([`super::limit`]):
/// what the daemon says ([`super::limit::CTL_MAP`]), the clocks
/// ([`super::limit::CLOCK_MAP`]), the flows ([`super::limit::FLOW_MAP`]),
/// the counters ([`super::limit::COUNT_MAP`]), what left and what arrived of
/// each round ([`super::limit::SENT_MAP`], [`super::limit::GOT_MAP`]).
pub(super) const MAP_LIM_CTL: i32 = 50;
pub(super) const MAP_LIM_CLOCK: i32 = 51;
pub(super) const MAP_LIM_FLOW: i32 = 52;
pub(super) const MAP_LIM_CNT: i32 = 53;
pub(super) const MAP_LIM_SENT: i32 = 54;
pub(super) const MAP_LIM_GOT: i32 = 55;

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

    /// `dst op= src` on the low 32 bits, the upper half cleared (sequence
    /// numbers of TCP, which wrap).
    pub(super) fn alu32(&mut self, op: u8, dst: u8, src: u8) {
        self.push(ALU | op | X, dst, src, 0, 0);
    }

    /// `dst op= imm` on the low 32 bits, the upper half cleared: a value of
    /// 32 bits as it is (not sign-extended, as an immediate of
    /// [`Asm::alui`] is).
    pub(super) fn alu32i(&mut self, op: u8, dst: u8, imm: u32) {
        self.push(
            ALU | op | K,
            dst,
            0,
            0,
            i32::from_ne_bytes(imm.to_ne_bytes()),
        );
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
    /// CPUs add to. Without `BPF_FETCH`: nobody reads the sum before. The
    /// verifier wants `dst + off` aligned to the size also where the CPU
    /// would not: the fields of a map value laid out so.
    pub(super) fn atomic_add(&mut self, size: Size, dst: u8, off: i16, src: u8) {
        debug_assert!(
            matches!(size, Size::W | Size::DW),
            "an atomic add is of 32 or 64 bits"
        );
        self.push(STX | ATOMIC | size as u8, dst, src, off, i32::from(ADD));
    }

    /// [`Asm::atomic_add`] that gives the value there before, into `src`
    /// (`BPF_FETCH`; the kernels that take [`Asm::atomic_xchg`] take it).
    pub(super) fn atomic_fetch_add(&mut self, size: Size, dst: u8, off: i16, src: u8) {
        debug_assert!(
            matches!(size, Size::W | Size::DW),
            "an atomic add is of 32 or 64 bits"
        );
        let op = i32::from(ADD) | FETCH;
        self.push(STX | ATOMIC | size as u8, dst, src, off, op);
    }

    /// `src = xchg(*(size *)(dst + off), src)`, of 32 bits ([`Size::W`]) or
    /// 64: the value there before into `src` (`BPF_XCHG`), for a lock and
    /// for what one program of several CPUs may take.
    pub(super) fn atomic_xchg(&mut self, size: Size, dst: u8, off: i16, src: u8) {
        debug_assert!(
            matches!(size, Size::W | Size::DW),
            "an atomic exchange is of 32 or 64 bits"
        );
        self.push(STX | ATOMIC | size as u8, dst, src, off, XCHG);
    }

    /// `r0 = cmpxchg((u64 *)(dst + off), r0, src)`: `src` goes there where
    /// it holds what r0 does; r0 gets what it held (`BPF_CMPXCHG`).
    pub(super) fn cmpxchg(&mut self, dst: u8, off: i16, src: u8) {
        self.push(STX | ATOMIC | Size::DW as u8, dst, src, off, CMPXCHG);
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

    /// The instructions, jumps resolved, those of a large program with steps
    /// on the way ([`Asm::step_jumps`]); an error where a jump does not
    /// reach its place even so (an offset of 16 bits, and no place for a
    /// step) or goes to a place never bound (a mistake of the code, which
    /// the tests find).
    pub(super) fn finish(mut self) -> Result<Vec<Insn>, String> {
        self.step_jumps();
        self.resolve()?;
        Ok(self.insns)
    }

    /// [`Asm::finish`] without the steps.
    #[cfg(test)]
    pub(super) fn without_steps(mut self) -> Result<Vec<Insn>, String> {
        self.resolve()?;
        Ok(self.insns)
    }

    /// Gives every jump that would not reach its place once the kernel has
    /// put its own instructions into the program ([`Insn::most`]) a step on
    /// the way: a `ja` that goes on from there. Without it the kernel refuses
    /// the whole program ("insn … cannot be patched due to 16-bit range",
    /// [`PATCHED_TOO_FAR`]). A step lies behind a jump or an exit, where no
    /// other way comes by; it costs the packets that take it one instruction
    /// and no other packet anything. A program whose jumps all reach stays as
    /// it is.
    fn step_jumps(&mut self) {
        let mut steps = 0;
        loop {
            let grown = grown(&self.insns);
            let over = |at: usize, to: usize| grown[to].saturating_sub(grown[at + 1]);
            let far: Vec<usize> = (0..self.jumps.len())
                .filter(|&i| {
                    let (at, to) = self.jumps[i];
                    self.labels[to.0].is_some_and(|to| to > at && over(at, to) > REACH)
                })
                .collect();
            // The last place the first of them reaches with room to spare,
            // at least half as far as it could (one that only gets a little
            // further is none: the jump stays, the kernel decides).
            let place = far.iter().find_map(|&i| {
                let at = self.jumps[i].0;
                let last = grown.partition_point(|g| *g <= grown[at + 1] + REACH - SPARE) - 1;
                (at + 2..=last)
                    .rev()
                    .take_while(|to| over(at, *to) >= REACH / 2)
                    .find(|to| [JMP | JA, JMP | EXIT].contains(&self.insns[to - 1].code))
            });
            let Some(place) = place else {
                return;
            };
            // One step for all that go to the same place (those close to it
            // get a later one).
            let mut new: Vec<(Label, Label)> = Vec::new();
            for i in far {
                let (at, to) = self.jumps[i];
                if at < place && (REACH / 2..=REACH - SPARE).contains(&over(at, place)) {
                    let step = match new.iter().find(|(there, _)| there.0 == to.0) {
                        Some((_, step)) => *step,
                        None => {
                            let step = self.label();
                            new.push((to, step));
                            step
                        }
                    };
                    self.jumps[i].1 = step;
                }
            }
            steps += new.len();
            for at in self.labels.iter_mut().flatten().filter(|at| **at >= place) {
                *at += new.len();
            }
            for (at, _) in self.jumps.iter_mut().filter(|(at, _)| *at >= place) {
                *at += new.len();
            }
            let ja = Insn {
                code: JMP | JA,
                regs: 0,
                off: 0,
                imm: 0,
            };
            self.insns
                .splice(place..place, std::iter::repeat_n(ja, new.len()));
            for (i, (to, step)) in new.into_iter().enumerate() {
                self.labels[step.0] = Some(place + i);
                self.jumps.push((place + i, to));
            }
            self.jumps.sort_unstable_by_key(|(at, _)| *at);
            if steps > SPARE {
                return;
            }
        }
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
    /// `CAP_PERFMON`. For what the direct variant cannot: a program of it
    /// the verifier refuses (too complex, [`super::netlink_tc`]), a kernel
    /// whose verifier does not take it, `WANDERLAN_BPF_ACCESS=helper`
    /// ([`super::caps`]).
    #[default]
    Helper,
    /// The headers at constant offsets read directly in the frame (`data`,
    /// `data_end`) where its bytes are in the linear part of the skb (else
    /// through the helper, as above); every write through the helpers, as
    /// above (a program that wrote the frame directly would get a prologue
    /// from the verifier that copies every cloned frame, a flood of the
    /// bridge, a tap, before it runs). Every Linux from 6.12 on takes it
    /// without `CAP_PERFMON`, which the daemon never uses ([`super::caps`]).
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

    /// The same bytes from `by` on (the header after a header read with
    /// it): a register that points to them moves on, one instruction; on
    /// the stack the offset does. Those before stay at negative offsets.
    pub(super) fn advance(self, a: &mut Asm, by: i16) -> Self {
        if self.reg == R10 {
            return Self {
                reg: R10,
                off: self.off + by,
            };
        }
        a.alui(ADD, self.reg, i32::from(by));
        self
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
    set_maps(insns, &[(MAP_LEARN, fd)]).unwrap_or_else(|e| panic!("{e}"))
}

/// Puts the maps `fds` (placeholder, descriptor) into the loads of maps in
/// `insns` ([`Asm::ld_map_fd`]; all in one pass, so a descriptor that
/// equals another placeholder stays): how many there are. A load whose
/// placeholder is not in `fds` is an error (the kernel would take the
/// placeholder for a descriptor of the process).
pub(super) fn set_maps(insns: &mut [Insn], fds: &[(i32, i32)]) -> Result<usize, String> {
    let mut n = 0;
    for insn in insns {
        if insn.code == LD | IMM | Size::DW as u8 && insn.regs >> 4 == PSEUDO_MAP_FD {
            let Some(&(_, fd)) = fds.iter().find(|(placeholder, _)| *placeholder == insn.imm)
            else {
                return Err(format!(
                    "the program loads the map {} without its descriptor",
                    insn.imm
                ));
            };
            insn.imm = fd;
            n += 1;
        }
    }
    Ok(n)
}

// Fields of `struct __sk_buff`.
pub(super) const SKB_LEN: i16 = 0;
/// Whom the frame is for (`PACKET_HOST`, `PACKET_OTHERHOST` …).
pub(super) const SKB_PKT_TYPE: i16 = 4;
/// `skb->pkt_type` of a frame for this host (to its own MAC address).
pub(super) const PACKET_HOST: i32 = 0;
/// `skb->pkt_type` of broadcast and multicast frames.
pub(super) const PACKET_BROADCAST: i32 = 1;
pub(super) const PACKET_MULTICAST: i32 = 2;
/// `skb->pkt_type` of a frame for another host (to another MAC address).
pub(super) const PACKET_OTHERHOST: i32 = 3;
/// The mark of the frame (`skb->mark`; a program of tc may write it).
pub(super) const SKB_MARK: i16 = 8;
pub(super) const SKB_PROTOCOL: i16 = 16;
/// `__sk_buff.cb[0]` to `cb[2]` (a program of tc may write them; the
/// detour carries its marks there, [`super::detour`]).
pub(super) const SKB_CB0: i16 = 48;
pub(super) const SKB_CB1: i16 = 52;
/// `__sk_buff.cb[3]` (a program of tc may write it): at tc ingress it lies
/// over `IPCB(skb)->flags`, which the socket lookups of the helpers read
/// (`inet_sdif`) before the IP layer set them ([`super::relay_hook`]).
pub(super) const SKB_CB3: i16 = 60;
/// `__sk_buff.cb[2]`: at tc ingress it lies over `IP6CB(skb)->flags`,
/// which the socket lookups of IPv6 read (`inet6_sdif`) before the IP
/// layer set them ([`super::relay_hook`]); the detour's third mark.
pub(super) const SKB_CB2: i16 = 56;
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
/// `skb->tc_index` (a program of tc may write it): the kernel hands it on with
/// the packet and reads it in no path of wanderlan; WireGuard clears it in what
/// it decrypts ([`super::limit::COUNTED`]).
pub(super) const SKB_TC_INDEX: i16 = 44;
/// The size of the segments of a GSO packet (0: none; Linux 5.7 on).
pub(super) const SKB_GSO_SIZE: i16 = 176;
/// The departure time of the frame (`skb->tstamp`, ns; read and written
/// whole, 64 bits, by a program of tc): fq sends the frame not before it. A
/// store sets the time alone, [`SKB_SET_TSTAMP`] its clock as well.
pub(super) const SKB_TSTAMP: i16 = 152;
/// The bytes of the frame on the wire (`qdisc_skb_cb(skb)->pkt_len`; of a
/// GSO packet with the headers of every segment), read only. (For the
/// departure times of the pacer, which come later; until then the tests use
/// it.)
#[cfg_attr(not(test), allow(dead_code))]
pub(super) const SKB_WIRE_LEN: i16 = 160;
/// The segments of a GSO packet (`skb_shinfo(skb)->gso_segs`; 0 or 1 for a
/// frame that is none).
pub(super) const SKB_GSO_SEGS: i16 = 164;
/// The socket of the frame (`skb->sk`, 64 bits, a pointer that may be
/// null; read only and compared with 0): a frame the box forwards carries
/// none, but in a container or a namespace whose veth keeps it.
pub(super) const SKB_SK: i16 = 168;
/// The frame itself: where its linear part starts and ends (`data`,
/// `data_end`; [`Access::Direct`]).
pub(super) const SKB_DATA: i16 = 76;
pub(super) const SKB_DATA_END: i16 = 80;
// Helpers.
pub(super) const MAP_LOOKUP_ELEM: i32 = 1;
pub(super) const MAP_UPDATE_ELEM: i32 = 2;
pub(super) const MAP_DELETE_ELEM: i32 = 3;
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
/// `bpf_skb_change_type(skb, type)`: `skb->pkt_type` (only from and to
/// `PACKET_HOST` up to `PACKET_OTHERHOST`).
pub(super) const SKB_CHANGE_TYPE: i32 = 32;
pub(super) const GET_HASH_RECALC: i32 = 34;
pub(super) const SKB_CHANGE_TAIL: i32 = 38;
pub(super) const SET_HASH_INVALID: i32 = 41;
/// `bpf_skb_change_head(skb, len, 0)`: `len` zero bytes in front of the
/// frame as its MAC header (an IP packet of a WireGuard device on its way
/// to a device of Ethernet, the ifb of the resequencing).
pub(super) const SKB_CHANGE_HEAD: i32 = 43;
/// `bpf_tcp_sock(sk)`: the TCP state of a socket ([`super::resume`]).
pub(super) const TCP_SOCK: i32 = 96;
pub(super) const SET_HASH: i32 = 48;
pub(super) const SKB_ADJUST_ROOM: i32 = 50;
/// `bpf_skb_set_tstamp(skb, time, clock)`: the departure time of the frame
/// with its clock ([`BPF_SKB_CLOCK_MONOTONIC`]); `-EOPNOTSUPP` for a frame
/// the kernel does not take for IP (`skb->protocol`: one with its VLAN tag
/// in the frame): a store to [`SKB_TSTAMP`] sets the time of that, without
/// its clock.
pub(super) const SKB_SET_TSTAMP: i32 = 192;
/// `bpf_ktime_get_coarse_ns()`: the time of [`KTIME_GET_NS`] at the last
/// tick (1 to 10 ms ago). It is read from memory, not from the clock: for
/// what counts seconds, once per frame.
pub(super) const KTIME_GET_COARSE_NS: i32 = 160;
/// The clock of [`SKB_SET_TSTAMP`] that the departure times of TCP and
/// `bpf_ktime_get_ns` use (`BPF_SKB_CLOCK_MONOTONIC`).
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
const BPF_MAP_UPDATE_ELEM: libc::c_long = 2;
const BPF_MAP_DELETE_ELEM: libc::c_long = 3;
const BPF_MAP_GET_NEXT_KEY: libc::c_long = 4;
const BPF_PROG_LOAD: libc::c_long = 5;
const BPF_OBJ_GET_INFO_BY_FD: libc::c_long = 15;
/// (5.6 on.)
const BPF_MAP_LOOKUP_BATCH: libc::c_long = 24;
const BPF_MAP_TYPE_HASH: u32 = 1;
const BPF_MAP_TYPE_ARRAY: u32 = 2;
const BPF_MAP_TYPE_PERCPU_HASH: u32 = 5;
const BPF_MAP_TYPE_PERCPU_ARRAY: u32 = 6;
const BPF_MAP_TYPE_LRU_HASH: u32 = 9;
const BPF_MAP_TYPE_HASH_OF_MAPS: u32 = 13;
/// A map flag: entries allocated when made, not with the map.
const BPF_F_NO_PREALLOC: u32 = 1;
/// The flags of an update: an entry whether there is one or not, only a
/// new one.
const BPF_ANY: u64 = 0;
const BPF_NOEXIST: u64 = 1;
/// A program's type and the attach type the kernel expects at its load
/// (`BPF_PROG_TYPE_*`, `BPF_*`).
pub(super) type Kind = (u32, u32);
/// The programs on the interfaces (tc, TCX).
const SCHED_CLS: Kind = (3, 0);
/// Size of the part of `union bpf_attr` passed (the kernel takes a shorter
/// or a longer one, the rest zero).
pub(super) const ATTR_SIZE: usize = 128;
const LOG_SIZE: usize = 1 << 16;
/// The verifier's log with its messages and statistics only: the reason
/// it refused a program, without the trace of every instruction (level 1),
/// which would fill the log before the reason.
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
    /// keys and values of these sizes and at most `max` entries. One list
    /// of the least recently used for all CPUs (not
    /// `BPF_F_NO_COMMON_LRU`: with a list per CPU, a CPU gets `max` / CPUs
    /// entries, and the one that creates them all, that of the receive of
    /// a LAN, evicts while the others' stay free).
    pub fn lru_hash(name: &str, key_size: u32, value_size: u32, max: u32) -> Result<Self, String> {
        Self::create(
            BPF_MAP_TYPE_LRU_HASH,
            name,
            (key_size, value_size, max),
            None,
        )
    }

    /// Opens the hash map pinned at `path`, where its keys and values have
    /// these sizes (another layout: an error, it is not touched).
    pub fn pinned(
        path: &std::path::Path,
        key_size: usize,
        value_size: usize,
        max: u32,
    ) -> Result<Self, String> {
        let fd = super::tcx::get(path).map_err(|e| format!("{}: {e}", path.display()))?;
        // The start of `struct bpf_map_info`: type, id, key size, value
        // size, entries.
        let mut info = [0u8; 20];
        let mut attr = [0u8; ATTR_SIZE];
        put32(
            &mut attr,
            0,
            u32::try_from(fd.as_raw_fd()).map_err(|e| e.to_string())?,
        );
        put32(&mut attr, 4, 20);
        put64(&mut attr, 8, info.as_mut_ptr() as u64);
        sys_bpf(BPF_OBJ_GET_INFO_BY_FD, &mut attr)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let at = |i: usize| u32::from_ne_bytes([info[i], info[i + 1], info[i + 2], info[i + 3]]);
        let sizes = (at(8) as usize, at(12) as usize);
        if at(0) != BPF_MAP_TYPE_HASH || sizes != (key_size, value_size) {
            return Err(format!("{}: another kind of map", path.display()));
        }
        Ok(Self {
            fd,
            key_size,
            value_size,
            max: at(16).min(max),
            cpus: None,
        })
    }

    /// Creates a hash map (`BPF_MAP_TYPE_HASH`) named `name` (at most 15
    /// characters), keys and values of these sizes, at most `max` entries,
    /// all allocated with it. An update ([`Map::update`]) links a new
    /// element in the place of the old one, which a program that looked it
    /// up keeps reading, but only until the next update of the map on that
    /// CPU, of any key: the old element is that CPU's spare, which the next
    /// update fills (`htab_map_update_elem`; `BPF_F_NO_PREALLOC` is no
    /// help: its allocator hands a freed element out again as soon). So a value the programs must read
    /// whole has a map of its own, written again only after every program
    /// that may still read its old element is done ([`membarrier`]). A value the programs add to is created
    /// once ([`Map::insert`]) and never updated: their adds would go to the
    /// old element.
    pub fn hash(name: &str, key_size: u32, value_size: u32, max: u32) -> Result<Self, String> {
        Self::create(BPF_MAP_TYPE_HASH, name, (key_size, value_size, max), None)
    }

    /// [`Map::hash`], each element allocated when it is made
    /// (`BPF_F_NO_PREALLOC`), not all with the map: for a map whose entries
    /// only the daemon makes and few of `max` are ever used. A deleted
    /// element is handed out again as soon as with [`Map::hash`].
    pub fn hash_sparse(
        name: &str,
        key_size: u32,
        value_size: u32,
        max: u32,
    ) -> Result<Self, String> {
        Self::create_with(
            BPF_MAP_TYPE_HASH,
            name,
            (key_size, value_size, max),
            None,
            (BPF_F_NO_PREALLOC, None),
        )
    }

    /// Creates a hash of maps (`BPF_MAP_TYPE_HASH_OF_MAPS`) named `name`,
    /// keys of `key_size` bytes, at most `max` entries, whose values are
    /// maps like `inner` (its kind, sizes and entries): a program looks the
    /// outer map up and gets the inner map, which it looks up in turn. An
    /// entry is set with the descriptor of a map ([`Map::insert_map`]).
    /// Each inner map has spare elements of its own: an update of one
    /// never reuses an element of another (see [`Map::hash`]).
    pub fn hash_of_maps(name: &str, key_size: u32, inner: &Map, max: u32) -> Result<Self, String> {
        let fd = u32::try_from(inner.fd.as_raw_fd()).unwrap_or(u32::MAX);
        Self::create_with(
            BPF_MAP_TYPE_HASH_OF_MAPS,
            name,
            (key_size, 4, max),
            None,
            (0, Some(fd)),
        )
    }

    /// Puts the map `inner` into the hash of maps at `key` where there is
    /// none: whether it did.
    pub fn insert_map(&self, key: &[u8], inner: &Map) -> Result<bool, String> {
        let fd = u32::try_from(inner.fd.as_raw_fd()).unwrap_or(u32::MAX);
        self.insert(key, &fd.to_ne_bytes())
    }

    /// Creates an array (`BPF_MAP_TYPE_ARRAY`) named `name` (at most 15
    /// characters): `max` entries (keys `0..max`, u32) of values of
    /// `value_size` bytes, all zero. An update copies into the entry in
    /// place, so a program may read part of the old value and part of the
    /// new: for values only the programs write, the daemon reads.
    pub fn array(name: &str, value_size: u32, max: u32) -> Result<Self, String> {
        Self::create(BPF_MAP_TYPE_ARRAY, name, (4, value_size, max), None)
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

    /// [`Map::percpu_hash`], each entry allocated when it is made
    /// (`BPF_F_NO_PREALLOC`), not all with the map: for a map whose entries
    /// are made by the daemon and few of `max` are ever used.
    pub fn percpu_hash_sparse(
        name: &str,
        key_size: u32,
        value_size: u32,
        max: u32,
    ) -> Result<Self, String> {
        let cpus = possible_cpus().map_err(|e| format!("create the BPF map {name}: {e}"))?;
        Self::create_with(
            BPF_MAP_TYPE_PERCPU_HASH,
            name,
            (key_size, value_size, max),
            Some(cpus),
            (BPF_F_NO_PREALLOC, None),
        )
    }

    fn create(
        kind: u32,
        name: &str,
        sizes: (u32, u32, u32),
        cpus: Option<usize>,
    ) -> Result<Self, String> {
        Self::create_with(kind, name, sizes, cpus, (0, None))
    }

    /// [`Map::create`] with flags, and of a map of maps the descriptor of the
    /// map its inner maps are like.
    #[allow(unsafe_code)]
    fn create_with(
        kind: u32,
        name: &str,
        (key_size, value_size, max): (u32, u32, u32),
        cpus: Option<usize>,
        (flags, inner): (u32, Option<u32>),
    ) -> Result<Self, String> {
        let fail = |e: &dyn std::fmt::Display| format!("create the BPF map {name}: {e}");
        let mut attr = [0u8; ATTR_SIZE];
        put32(&mut attr, 0, kind);
        put32(&mut attr, 4, key_size);
        put32(&mut attr, 8, value_size);
        put32(&mut attr, 12, max);
        put32(&mut attr, 16, flags);
        if let Some(inner) = inner {
            put32(&mut attr, 20, inner);
        }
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
    pub(super) fn value_len(&self) -> usize {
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

    /// The value of `key` (of a map with a value per CPU those of every
    /// CPU, see [`Map::value_len`]); `None`: no entry.
    pub fn lookup(&self, key: &[u8]) -> Result<Option<Vec<u8>>, String> {
        if key.len() != self.key_size {
            return Err(format!("a key of {} bytes for the BPF map", key.len()));
        }
        let mut value = vec![0u8; self.value_len()];
        let mut attr = self.elem(Some(key), Some(&mut value));
        match sys_bpf(BPF_MAP_LOOKUP_ELEM, &mut attr) {
            Ok(_) => Ok(Some(value)),
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(None),
            Err(e) => Err(format!("read the BPF map: {e}")),
        }
    }

    /// [`Map::lookup`] into `value`, a buffer the caller keeps (of
    /// [`Map::value_len`] bytes): whether there is an entry.
    pub fn lookup_into(&self, key: &[u8], value: &mut [u8]) -> Result<bool, String> {
        if key.len() != self.key_size || value.len() != self.value_len() {
            return Err(format!(
                "a key of {} or a value of {} bytes for the BPF map",
                key.len(),
                value.len()
            ));
        }
        let mut attr = self.elem(Some(key), Some(value));
        match sys_bpf(BPF_MAP_LOOKUP_ELEM, &mut attr) {
            Ok(_) => Ok(true),
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(false),
            Err(e) => Err(format!("read the BPF map: {e}")),
        }
    }

    /// The keys of all entries, without their values (one system call
    /// each, where [`Map::entries`] takes two and copies the values). One
    /// that comes or goes meanwhile may be missing; none is listed twice.
    pub fn keys(&self) -> Result<Vec<Vec<u8>>, String> {
        let mut seen = std::collections::BTreeSet::new();
        let mut key: Option<Vec<u8>> = None;
        // (As in [`Map::entries`]: a bound for a map that keeps changing.)
        for _ in 0..u64::from(self.max) * 2 + 16 {
            let mut next = vec![0u8; self.key_size];
            let mut attr = self.elem(key.as_deref(), Some(&mut next));
            match sys_bpf(BPF_MAP_GET_NEXT_KEY, &mut attr) {
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => break,
                other => other.map_err(|e| e.to_string())?,
            };
            seen.insert(next.clone());
            key = Some(next);
        }
        Ok(seen.into_iter().collect())
    }

    /// Sets the entry of `key` to `value`, whether there is one or not (of
    /// a hash a new element, see [`Map::hash`]).
    pub fn update(&self, key: &[u8], value: &[u8]) -> Result<(), String> {
        self.put(key, value, BPF_ANY)
            .map_err(|e| format!("update the BPF map: {e}"))
    }

    /// Creates the entry of `key` with `value` where there is none: whether
    /// it did. One that is there stays as it is, with what the programs
    /// added to it meanwhile. (An array has all its entries from the
    /// start.)
    pub fn insert(&self, key: &[u8], value: &[u8]) -> Result<bool, String> {
        match self.put(key, value, BPF_NOEXIST) {
            Ok(()) => Ok(true),
            Err(e) if e.raw_os_error() == Some(libc::EEXIST) => Ok(false),
            Err(e) => Err(format!("add to the BPF map: {e}")),
        }
    }

    /// `BPF_MAP_UPDATE_ELEM` with `flags`.
    fn put(&self, key: &[u8], value: &[u8], flags: u64) -> std::io::Result<()> {
        if key.len() != self.key_size || value.len() != self.value_len() {
            return Err(std::io::Error::other(format!(
                "a key of {} or a value of {} bytes for a map of {} and {}",
                key.len(),
                value.len(),
                self.key_size,
                self.value_len()
            )));
        }
        let mut value = value.to_vec();
        let mut attr = self.elem(Some(key), Some(&mut value));
        put64(&mut attr, 24, flags);
        sys_bpf(BPF_MAP_UPDATE_ELEM, &mut attr).map(drop)
    }

    /// All entries, read in batches of up to 1024 (`BPF_MAP_LOOKUP_BATCH`,
    /// 5.6 on: one system call for many, where [`Map::entries`] takes two
    /// per entry), of a map without a value per CPU. Of a hash bucket by
    /// bucket, each whole as it was: an entry that comes or goes meanwhile
    /// may be missing; none is listed twice.
    pub fn lookup_batch(&self) -> Result<Entries, String> {
        self.lookup_batch_by(self.max.clamp(1, 1024))
    }

    /// [`Map::lookup_batch`], at first `count` entries per call.
    fn lookup_batch_by(&self, mut count: u32) -> Result<Entries, String> {
        let fail = |e: &dyn std::fmt::Display| format!("read the BPF map in batches: {e}");
        if self.cpus.is_some() {
            return Err(fail(&"a map with a value per CPU"));
        }
        let map_fd = u32::try_from(self.fd.as_raw_fd()).map_err(|e| fail(&e))?;
        // Where a call ended and the next goes on: of a hash a bucket (u32),
        // of an array a key.
        let token = self.key_size.max(4);
        let mut from: Option<Vec<u8>> = None;
        let mut out = Vec::new();
        // (Each call but the last gives at least one entry.)
        for _ in 0..u64::from(self.max) * 2 + 16 {
            let n = usize::try_from(count).map_err(|e| fail(&e))?;
            let mut keys = vec![0u8; n * self.key_size];
            let mut values = vec![0u8; n * self.value_size];
            let mut next = vec![0u8; token];
            let mut attr = [0u8; ATTR_SIZE];
            put64(&mut attr, 0, from.as_ref().map_or(0, |f| f.as_ptr() as u64));
            put64(&mut attr, 8, next.as_mut_ptr() as u64);
            put64(&mut attr, 16, keys.as_mut_ptr() as u64);
            put64(&mut attr, 24, values.as_mut_ptr() as u64);
            put32(&mut attr, 32, count);
            put32(&mut attr, 36, map_fd);
            let done = match sys_bpf(BPF_MAP_LOOKUP_BATCH, &mut attr) {
                Ok(_) => false,
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => true,
                // A bucket with more entries than `count`: again, with room
                // for more.
                Err(e) if e.raw_os_error() == Some(libc::ENOSPC) && count < self.max => {
                    count = count.saturating_mul(2).min(self.max);
                    continue;
                }
                Err(e) => return Err(fail(&e)),
            };
            let got = u32::from_ne_bytes([attr[32], attr[33], attr[34], attr[35]]);
            let got = usize::try_from(got).map_err(|e| fail(&e))?.min(n);
            out.extend(
                keys.chunks(self.key_size)
                    .zip(values.chunks(self.value_size))
                    .take(got)
                    .map(|(k, v)| (k.to_vec(), v.to_vec())),
            );
            if done {
                return Ok(out);
            }
            from = Some(next);
        }
        Err(fail(&"it does not end"))
    }

    /// The values of the keys `start..start + count` of an array (one
    /// system call, `BPF_MAP_LOOKUP_BATCH` from the key before `start`), in
    /// the order of their keys; fewer where the array ends before.
    pub fn array_range(&self, start: u32, count: u32) -> Result<Vec<Vec<u8>>, String> {
        let fail = |e: &dyn std::fmt::Display| format!("read the BPF array in a batch: {e}");
        if self.cpus.is_some() || self.key_size != 4 {
            return Err(fail(&"not an array without a value per CPU"));
        }
        let count = count.min(self.max.saturating_sub(start));
        if count == 0 {
            return Ok(Vec::new());
        }
        let n = usize::try_from(count).map_err(|e| fail(&e))?;
        let map_fd = u32::try_from(self.fd.as_raw_fd()).map_err(|e| fail(&e))?;
        // (Of an array the token is the last key given: the one before.)
        let before = start.checked_sub(1).map(u32::to_ne_bytes);
        let mut keys = vec![0u8; n * 4];
        let mut values = vec![0u8; n * self.value_size];
        let mut next = [0u8; 4];
        let mut attr = [0u8; ATTR_SIZE];
        put64(
            &mut attr,
            0,
            before.as_ref().map_or(0, |b| b.as_ptr() as u64),
        );
        put64(&mut attr, 8, next.as_mut_ptr() as u64);
        put64(&mut attr, 16, keys.as_mut_ptr() as u64);
        put64(&mut attr, 24, values.as_mut_ptr() as u64);
        put32(&mut attr, 32, count);
        put32(&mut attr, 36, map_fd);
        match sys_bpf(BPF_MAP_LOOKUP_BATCH, &mut attr) {
            Ok(_) => {}
            // (The last batch of the array: as many as there are.)
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {}
            Err(e) => return Err(fail(&e)),
        }
        let got = u32::from_ne_bytes([attr[32], attr[33], attr[34], attr[35]]);
        let got = usize::try_from(got).map_err(|e| fail(&e))?.min(n);
        Ok(values
            .chunks(self.value_size)
            .take(got)
            .map(<[u8]>::to_vec)
            .collect())
    }
}

/// The id of a loaded program (as `tc filter show` and `bpftool` say it).
pub fn prog_id(fd: BorrowedFd<'_>) -> Result<u32, String> {
    // Its type, its id.
    let mut info = [0u8; 8];
    prog_info(fd, &mut info).map_err(|e| format!("read the id of a BPF program: {e}"))?;
    Ok(u32::from_ne_bytes([info[4], info[5], info[6], info[7]]))
}

/// The start of `struct bpf_prog_info` of a loaded program, as much of it as
/// `info` has room for.
fn prog_info(fd: BorrowedFd<'_>, info: &mut [u8]) -> Result<(), String> {
    let mut attr = [0u8; ATTR_SIZE];
    let fd = u32::try_from(fd.as_raw_fd()).map_err(|e| e.to_string())?;
    put32(&mut attr, 0, fd);
    let len = u32::try_from(info.len()).map_err(|e| e.to_string())?;
    put32(&mut attr, 4, len);
    put64(&mut attr, 8, info.as_mut_ptr() as u64);
    sys_bpf(BPF_OBJ_GET_INFO_BY_FD, &mut attr).map_err(|e| e.to_string())?;
    Ok(())
}

/// How many instructions a loaded program has with those the kernel put into
/// it (`xlated_prog_len` of `struct bpf_prog_info`).
#[cfg(test)]
pub(super) fn loaded_insns(fd: BorrowedFd<'_>) -> Result<usize, String> {
    let mut info = [0u8; 24];
    prog_info(fd, &mut info).map_err(|e| format!("read the size of a BPF program: {e}"))?;
    let bytes = u32::from_ne_bytes([info[20], info[21], info[22], info[23]]);
    Ok(usize::try_from(bytes).map_err(|e| e.to_string())? / 8)
}

/// Waits until every BPF program that runs now has ended
/// (`membarrier(MEMBARRIER_CMD_GLOBAL)`: `synchronize_rcu`, and every
/// program of tc runs inside an RCU read section): an element of a hash a
/// program may have looked up before this call is no longer read after it.
/// `Ok(false)` where the kernel refuses (`nohz_full`: `EINVAL`; a seccomp
/// filter without it: `EPERM`; before 4.3: `ENOSYS`).
#[allow(unsafe_code)]
pub fn membarrier() -> Result<bool, String> {
    const MEMBARRIER_CMD_GLOBAL: libc::c_long = 1;
    // SAFETY: membarrier takes two integers and touches no memory of ours.
    let r = unsafe { libc::syscall(libc::SYS_membarrier, MEMBARRIER_CMD_GLOBAL, 0, 0) };
    if r == 0 {
        return Ok(true);
    }
    let e = std::io::Error::last_os_error();
    match e.raw_os_error() {
        Some(libc::EINVAL | libc::EPERM | libc::ENOSYS) => Ok(false),
        _ => Err(format!("membarrier: {e}")),
    }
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

/// What the verifier says where a jump no longer reaches its place with the
/// instructions the kernel puts into the program.
const PATCHED_TOO_FAR: &str = "cannot be patched due to 16-bit range";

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

    /// The kernel said `errno`, its verifier `log`. A program that got too
    /// large for its jumps while the kernel loaded it is refused, though the
    /// kernel says `ENOMEM`: it would say so each time.
    fn refusal(errno: Option<i32>, log: &str, message: String) -> Self {
        if log.contains(PATCHED_TOO_FAR) {
            return Self::too_large(message);
        }
        Self { errno, message }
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
    /// ([`LoadError::transient`]), `EPERM` (a capability), or the kernel
    /// not asked at all.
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
    load_kind(insns, name, SCHED_CLS)
}

/// [`load_program`] for a program of another `kind`.
pub(super) fn load_kind(insns: &[Insn], name: &str, kind: Kind) -> Result<OwnedFd, LoadError> {
    let code: Vec<u8> = insns.iter().copied().flat_map(Insn::bytes).collect();
    let e = match prog_load(&code, name, kind, None) {
        Ok(fd) => return Ok(fd),
        Err(e) => e,
    };
    let mut log = vec![0u8; LOG_SIZE];
    let again = prog_load(&code, name, kind, Some((&mut log, BPF_LOG_STATS)));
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
    Err(LoadError::refusal(e.raw_os_error(), &text, out))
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
    let insns = a
        .finish()
        .map_err(|e| LoadError::other(format!("load the BPF program: {e}")))?;
    load_program(&insns, "wl_probe")
}

/// A program with the direct access of [`Access::Direct`]: a [`read`]
/// (its bounds check against `data_end`, its fallback to the helper).
pub(super) fn direct_probe_program() -> Result<Vec<Insn>, String> {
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
    load(&direct_probe_program()?, "wl_probe_direct").map(drop)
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
    (prog_type, attach_type): Kind,
    log: Option<(&mut Vec<u8>, u32)>,
) -> std::io::Result<OwnedFd> {
    let license = c"Dual MIT/GPL";
    let name = &name.as_bytes()[..name.len().min(15)];
    let mut attr = [0u8; ATTR_SIZE];
    put32(&mut attr, 0, prog_type);
    put32(&mut attr, 4, u32::try_from(insns.len() / 8).unwrap_or(0));
    put64(&mut attr, 8, insns.as_ptr() as u64);
    put64(&mut attr, 16, license.as_ptr() as u64);
    if let Some((log, level)) = log {
        put32(&mut attr, 24, level);
        put32(&mut attr, 28, u32::try_from(log.len()).unwrap_or(0));
        put64(&mut attr, 32, log.as_mut_ptr() as u64);
    }
    attr[48..48 + name.len()].copy_from_slice(name);
    put32(&mut attr, 68, attach_type);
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

// --- For the tests ----------------------------------------------------------

/// [`load`], with what the verifier says of a program it takes: how many
/// instructions it went through, the depth of the stack and its time
/// (`processed 1234; stack 416; 2345 µs`).
#[cfg(test)]
pub(super) fn load_stats(insns: &[Insn], name: &str) -> Result<(OwnedFd, String), String> {
    let code: Vec<u8> = insns.iter().copied().flat_map(Insn::bytes).collect();
    let mut log = vec![0u8; LOG_SIZE];
    let fd = prog_load(&code, name, SCHED_CLS, Some((&mut log, BPF_LOG_STATS)))
        .map_err(|e| format!("load the BPF program: {e}"))?;
    let text = String::from_utf8_lossy(&log);
    // The rest of the line after `prefix`, and its first word.
    let rest = |prefix: &str| {
        text.lines()
            .find_map(|l| l.trim().strip_prefix(prefix))
            .map(|rest| rest.trim_end_matches('\0').trim().to_string())
            .unwrap_or_else(|| "?".into())
    };
    let after = |prefix: &str| {
        rest(prefix)
            .split_whitespace()
            .next()
            .unwrap_or("?")
            .to_string()
    };
    // (The depth of the stack as the kernel says it: of each function, or
    // with more words on some kernels.)
    let stats = format!(
        "processed {}; stack {}; {} µs",
        after("processed "),
        rest("stack depth "),
        after("verification time ")
    );
    Ok((fd, stats))
}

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
/// (`ingress_ifindex`: a frame the bridge forwards; 0: none).
#[cfg(test)]
pub(super) fn test_run_from(
    prog: &OwnedFd,
    frame: &[u8],
    came_in_on: u32,
) -> Result<(u32, Vec<u8>), String> {
    test_run_repeat(prog, frame, came_in_on, 1).map(|run| (run.ret, run.out))
}

/// What a run of a program ([`test_run_ctx`]) gave.
#[derive(Debug)]
pub(super) struct TestRun {
    /// What the last run returned.
    pub ret: u32,
    /// The frame as the last run left it.
    pub out: Vec<u8>,
    /// The mean time of a run in ns, as the kernel measured it
    /// (`duration`: the runs and its loop around them, not the call).
    #[cfg_attr(not(test), allow(dead_code))]
    pub ns: u32,
}

/// Runs the program `prog` once on `frame` in the network namespace of this
/// thread, at no device and for no packet: what it returned, and the frame
/// as it left. For a program that answers a question of the daemon
/// ([`super::resume`]).
pub(super) fn run_once(prog: &OwnedFd, frame: &[u8]) -> Result<(u32, Vec<u8>), String> {
    test_run_ctx(prog, frame, None, None, 1).map(|run| (run.ret, run.out))
}

/// [`test_run_from`] `repeat` times in one call. The kernel runs the
/// program again on the same skb, as the run before left it: a frame the
/// program changes (an MSS clamped, a packet split) is changed only in the
/// first run.
#[cfg(test)]
pub(super) fn test_run_repeat(
    prog: &OwnedFd,
    frame: &[u8],
    came_in_on: u32,
    repeat: u32,
) -> Result<TestRun, String> {
    // The start of `struct __sk_buff`, up to `ingress_ifindex`.
    let mut ctx = [0u8; 40];
    ctx[usize::try_from(SKB_INGRESS_IFINDEX).unwrap_or(36)..]
        .copy_from_slice(&came_in_on.to_ne_bytes());
    test_run_ctx(
        prog,
        frame,
        (came_in_on != 0).then_some(&ctx[..]),
        None,
        repeat,
    )
}

/// The size of `struct __sk_buff` up to `hwtstamp`.
#[cfg(test)]
pub(super) const SKB_SIZE: usize = 192;

/// [`test_run_repeat`] on a frame whose metadata `skb` gives (`struct
/// __sk_buff`, of the fields the kernel takes: `mark`, `priority`,
/// `ingress_ifindex`, `ifindex`, `cb`, `tstamp`, `wire_len`, `gso_segs`,
/// `gso_size`, `hwtstamp`; the rest zero), and its metadata as the last run
/// left it.
#[cfg(test)]
pub(super) fn test_run_skb(
    prog: &OwnedFd,
    frame: &[u8],
    skb: &[u8; SKB_SIZE],
    repeat: u32,
) -> Result<(TestRun, [u8; SKB_SIZE]), String> {
    let mut out = [0u8; SKB_SIZE];
    let run = test_run_ctx(prog, frame, Some(skb), Some(&mut out), repeat)?;
    Ok((run, out))
}

/// `BPF_PROG_TEST_RUN` of `prog` on `frame`, `repeat` times, with the
/// context `ctx_in` and its state after into `ctx_out`.
#[allow(unsafe_code)]
fn test_run_ctx(
    prog: &OwnedFd,
    frame: &[u8],
    ctx_in: Option<&[u8]>,
    ctx_out: Option<&mut [u8]>,
    repeat: u32,
) -> Result<TestRun, String> {
    const BPF_PROG_TEST_RUN: libc::c_long = 10;
    let mut out = vec![0u8; frame.len() + 512];
    let size = |n: usize| u32::try_from(n).map_err(|e| e.to_string());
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
    if let Some(ctx) = ctx_in {
        put32(&mut attr, 40, size(ctx.len())?);
        put64(&mut attr, 48, ctx.as_ptr() as u64);
    }
    if let Some(ctx) = ctx_out {
        put32(&mut attr, 44, size(ctx.len())?);
        put64(&mut attr, 56, ctx.as_mut_ptr() as u64);
    }
    // SAFETY: `attr` is a zeroed `union bpf_attr` prefix for
    // BPF_PROG_TEST_RUN; the frame, the buffer for the result and the
    // contexts live for the duration of the call, with their sizes. The
    // kernel writes the return value, the size of the result and the
    // duration back into `attr`.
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
/// pointer, no uninitialised stack), also where the tests run as root with
/// all of them (the kernels in QEMU).
#[cfg(test)]
pub(super) fn restricted<T: Send>(f: impl FnOnce() -> T + Send) -> T {
    super::caps::with_caps(super::caps::SERVICE, f)
        .unwrap_or_else(|e| panic!("keep only CAP_NET_ADMIN, CAP_NET_RAW and CAP_BPF: {e}"))
}

/// [`restricted`] with `CAP_PERFMON` as well: what the verifier makes of a
/// program without its hardening against Spectre (what that costs,
/// [`super::pace`]). The test process needs it (`scripts/kernel-tests.sh`
/// adds it).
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
            let insns = a.finish().unwrap();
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
        // The fields of `struct __sk_buff`:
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
        assert_eq!(
            a.finish().unwrap()[0].bytes(),
            [0x36, 0x02, 0, 0, 0, 0, 0, 0x80]
        );
    }

    /// Every load of a map gets its descriptor, or the program none: a
    /// placeholder is no descriptor.
    #[test]
    fn a_map_without_its_descriptor_is_an_error() {
        let mut a = Asm::default();
        a.ld_map_fd(R1, MAP_LEARN);
        a.ld_map_fd(R1, MAP_COUNTERS);
        a.movi(R0, 0);
        a.exit();
        let insns = a.finish().unwrap();
        let mut one = insns.clone();
        assert_eq!(
            set_maps(&mut one, &[(MAP_LEARN, 5)]),
            Err(format!(
                "the program loads the map {MAP_COUNTERS} without its descriptor"
            ))
        );
        let mut both = insns;
        assert_eq!(
            set_maps(&mut both, &[(MAP_LEARN, 5), (MAP_COUNTERS, 6)]),
            Ok(2)
        );
        assert_eq!((both[0].imm, both[2].imm), (5, 6));
        // More descriptors than loads: as many as there are.
        let mut a = Asm::default();
        a.movi(R0, 0);
        a.exit();
        assert_eq!(set_maps(&mut a.finish().unwrap(), &[(MAP_LEARN, 5)]), Ok(0));
    }

    /// Where the jump at `at` leads: past the steps on its way.
    fn lands(insns: &[Insn], at: usize) -> usize {
        let next = |at: usize| at + 1 + usize::try_from(insns[at].off).unwrap();
        let mut to = next(at);
        while insns[to].code == JMP | JA {
            to = next(to);
        }
        to
    }

    /// Far jumps of every kind (over the whole program, into its middle, a
    /// step that needs one itself) come where they should, and none reaches
    /// further than the kernel can put its instructions in between; without
    /// steps they would. The code between them, and a program that is small
    /// enough, stay as they are.
    #[test]
    fn a_far_jump_takes_steps_to_its_place() {
        // `n` blocks of 100 instructions, each with a jump to the block
        // `far` further on (the end at most) and one to the end.
        let program = |n: usize, far: usize| {
            let mut a = Asm::default();
            let blocks: Vec<Label> = (0..=n).map(|_| a.label()).collect();
            let mut jumps = Vec::new();
            for (k, block) in blocks[..n].iter().enumerate() {
                a.bind(*block);
                a.movi(R1, i32::try_from(k).unwrap());
                for to in [(k + far).min(n), n] {
                    a.jmpi(JEQ, R1, i32::try_from(1_000_000 + to).unwrap(), blocks[to]);
                    jumps.push(to);
                }
                for _ in 0..96 {
                    a.alui(ADD, R2, 1);
                }
                a.exit();
            }
            a.bind(blocks[n]);
            a.movi(R1, i32::try_from(n).unwrap());
            a.exit();
            (a, jumps)
        };
        for (n, far, steps) in [(20, 5, false), (300, 299, true), (600, 550, true)] {
            let plain = program(n, far).0.insns;
            let (a, jumps) = program(n, far);
            let insns = a.finish().unwrap();
            assert_eq!(insns.len() > plain.len(), steps, "{n} blocks");
            let without: Vec<Insn> = insns
                .iter()
                .filter(|i| i.code != JMP | JA)
                .map(|i| Insn { off: 0, ..*i })
                .collect();
            assert_eq!(without, plain, "{n} blocks");
            let grown = grown(&insns);
            let mut seen = Vec::new();
            for (at, insn) in insns.iter().enumerate() {
                if [JMP | JEQ | K, JMP | JA].contains(&insn.code) {
                    let to = at + 1 + usize::try_from(insn.off).unwrap();
                    assert!(grown[to] - grown[at + 1] <= REACH, "{n} blocks: at {at}");
                }
                if insn.code == JMP | JEQ | K {
                    let to = usize::try_from(insns[lands(&insns, at)].imm).unwrap();
                    assert_eq!(1_000_000 + to, usize::try_from(insn.imm).unwrap());
                    seen.push(to);
                }
            }
            assert_eq!(seen, jumps, "{n} blocks");
        }
    }

    /// The kernel says `ENOMEM` where a jump no longer reaches its place with
    /// what it put into the program: no lack of memory that passes, but a
    /// program it will not take.
    #[test]
    fn a_program_the_kernel_made_too_large_is_refused_for_good() {
        let log = "insn 26211 cannot be patched due to 16-bit range\nprocessed 382117 insns";
        let e = LoadError::refusal(Some(libc::ENOMEM), log, "why".into());
        assert!(e.refused() && !e.transient(), "{e:?}");
        assert_eq!(e.message, "why");
        let e = LoadError::refusal(Some(libc::ENOMEM), "", "why".into());
        assert!(e.transient() && !e.refused(), "{e:?}");
        let e = LoadError::refusal(Some(libc::EACCES), "R2 !read_ok", "why".into());
        assert_eq!(e.errno, Some(libc::EACCES));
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

    /// The tests that need a real kernel (see the tests of
    /// [`crate::sys::frag`]).
    mod in_kernel {
        use super::*;

        /// `__sk_buff.mark`.
        const SKB_MARK: i16 = 8;
        /// What the daemon gives a tunnel in `ctl`: a step of the departure
        /// time and a divisor.
        const DELTA: u64 = 1500;
        const DIVISOR: u64 = 3;
        /// The metadata of the frames of the runs.
        const T0: u64 = 1_000_000_000;
        const WIRE_LEN: u32 = 3000;
        const GSO_SEGS: u32 = 2;
        const RUNS: u32 = 10;

        /// The arithmetic, the atomic adds and the departure time of the
        /// controller per tunnel in one program: with `ctl[ifindex]` (the
        /// step, the divisor) into `stat[0]` the sums of `wire_len` (u64 at
        /// `sum_at`) and of `gso_segs` (u32 at 8), then `wire_len` × 10^6
        /// × `gso_segs` (16), that / the divisor (24), that / 1024 (32) and
        /// `wire_len` / `mark` (40); the departure time one step later,
        /// with the helper where `helper`, else by a store. TC_ACT_SHOT
        /// where an entry is missing or the helper fails.
        fn program(ctl: &Map, stat: &Map, helper: bool, sum_at: i16) -> Vec<Insn> {
            let mut a = Asm::default();
            let shot = a.label();
            a.mov(R6, R1);
            a.ldx(Size::W, R2, R6, SKB_IFINDEX);
            a.stx(Size::W, R10, -4, R2);
            a.ld_map_fd(R1, ctl.fd().as_raw_fd());
            a.mov(R2, R10);
            a.alui(ADD, R2, -4);
            a.call(MAP_LOOKUP_ELEM);
            a.jmpi(JEQ, R0, 0, shot);
            a.ldx(Size::DW, R7, R0, 0);
            a.ldx(Size::DW, R8, R0, 8);
            a.sti(Size::W, R10, -8, 0);
            a.ld_map_fd(R1, stat.fd().as_raw_fd());
            a.mov(R2, R10);
            a.alui(ADD, R2, -8);
            a.call(MAP_LOOKUP_ELEM);
            a.jmpi(JEQ, R0, 0, shot);
            a.mov(R9, R0);
            a.ldx(Size::W, R1, R6, SKB_WIRE_LEN);
            a.atomic_add(Size::DW, R9, sum_at, R1);
            a.ldx(Size::W, R2, R6, SKB_GSO_SEGS);
            a.atomic_add(Size::W, R9, 8, R2);
            a.alui(MUL, R1, 1_000_000);
            a.alu(MUL, R1, R2);
            a.stx(Size::DW, R9, 16, R1);
            a.mov(R3, R1);
            a.alu(DIV, R3, R8);
            a.stx(Size::DW, R9, 24, R3);
            a.mov(R3, R1);
            a.alui(DIV, R3, 1024);
            a.stx(Size::DW, R9, 32, R3);
            // By a register the verifier knows nothing of, which holds 0.
            a.ldx(Size::W, R3, R6, SKB_WIRE_LEN);
            a.ldx(Size::W, R4, R6, SKB_MARK);
            a.alu(DIV, R3, R4);
            a.stx(Size::DW, R9, 40, R3);
            a.ldx(Size::DW, R2, R6, SKB_TSTAMP);
            a.alu(ADD, R2, R7);
            if helper {
                a.mov(R1, R6);
                a.movi(R3, BPF_SKB_CLOCK_MONOTONIC);
                a.call(SKB_SET_TSTAMP);
                a.jmpi(JNE, R0, 0, shot);
            } else {
                a.stx(Size::DW, R6, SKB_TSTAMP, R2);
            }
            a.movi(R0, TC_ACT_OK);
            a.exit();
            a.bind(shot);
            a.movi(R0, TC_ACT_SHOT);
            a.exit();
            a.finish().unwrap()
        }

        /// An Ethernet frame with IPv4 and UDP, 100 bytes.
        fn frame() -> Vec<u8> {
            let mut f = [&TEST_RUN_HOST[..], &[2, 0, 0, 0, 0, 1, 8, 0]].concat();
            f.extend_from_slice(&[0x45, 0, 0, 86, 0, 0, 0x40, 0, 64, 17, 0, 0]);
            f.extend_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
            f.extend_from_slice(&[0x9c, 0x40, 0x12, 0xb5, 0, 66, 0, 0]);
            f.resize(100, 0x5a);
            f
        }

        fn u64_at(v: &[u8], at: usize) -> u64 {
            u64::from_ne_bytes(v[at..at + 8].try_into().unwrap())
        }

        fn u32_at(v: &[u8], at: usize) -> u32 {
            u32::from_ne_bytes(v[at..at + 4].try_into().unwrap())
        }

        /// With the capabilities of the service: the programs of the
        /// controller per tunnel multiply and divide in 64 bits (by a
        /// register that holds 0: 0), add atomically on fields aligned to
        /// their size (one that is not, the verifier refuses), read the
        /// length of a frame on the wire and its segments and move its
        /// departure time, with the helper and by a store; the daemon reads
        /// and writes their maps, also in batches.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn the_controller_s_instructions_and_maps_work() {
            restricted(|| {
                let ctl = Map::hash("wl_test_ctl", 4, 16, 64).unwrap();
                // The interface of the runs: loopback.
                let one = 1u32.to_ne_bytes();
                let value = [DELTA.to_ne_bytes(), DIVISOR.to_ne_bytes()].concat();
                assert_eq!(ctl.lookup(&one), Ok(None));
                ctl.update(&one, &value).unwrap();
                assert_eq!(ctl.lookup(&one), Ok(Some(value.clone())));
                let mut skb = [0u8; SKB_SIZE];
                skb[usize::try_from(SKB_TSTAMP).unwrap()..][..8].copy_from_slice(&T0.to_ne_bytes());
                skb[usize::try_from(SKB_WIRE_LEN).unwrap()..][..4]
                    .copy_from_slice(&WIRE_LEN.to_ne_bytes());
                skb[usize::try_from(SKB_GSO_SEGS).unwrap()..][..4]
                    .copy_from_slice(&GSO_SEGS.to_ne_bytes());
                for helper in [false, true] {
                    let stat = Map::array("wl_test_stat", 48, 1).unwrap();
                    let prog = load(&program(&ctl, &stat, helper, 0), "test_ctl").unwrap();
                    let (run, out) = test_run_skb(&prog, &frame(), &skb, RUNS).unwrap();
                    assert_eq!(run.ret, 0, "helper {helper}: TC_ACT_OK");
                    let at = |off: i16| usize::try_from(off).unwrap();
                    assert_eq!(
                        u64_at(&out, at(SKB_TSTAMP)),
                        T0 + u64::from(RUNS) * DELTA,
                        "helper {helper}"
                    );
                    let sums = stat.lookup(&0u32.to_ne_bytes()).unwrap().unwrap();
                    assert_eq!(u64_at(&sums, 0), u64::from(RUNS * WIRE_LEN));
                    assert_eq!(u32_at(&sums, 8), RUNS * GSO_SEGS);
                    let product = u64::from(WIRE_LEN) * 1_000_000 * u64::from(GSO_SEGS);
                    assert!(product > u64::from(u32::MAX));
                    assert_eq!(u64_at(&sums, 16), product);
                    assert_eq!(u64_at(&sums, 24), product / DIVISOR);
                    assert_eq!(u64_at(&sums, 32), product / 1024);
                    assert_eq!(u64_at(&sums, 40), 0, "divided by a register of 0");
                }
                // A u64 at 12 of the value: refused.
                let stat = Map::array("wl_test_stat", 48, 1).unwrap();
                let e = load_program(&program(&ctl, &stat, false, 12), "test_ctl").unwrap_err();
                assert!(e.message.contains("misaligned"), "{e}");
                // An entry is created once; the second time it stays.
                assert_eq!(stat.insert(&0u32.to_ne_bytes(), &[1; 48]), Ok(false));
                let seven = 7u32.to_ne_bytes();
                assert_eq!(ctl.insert(&seven, &[7; 16]), Ok(true));
                assert_eq!(ctl.insert(&seven, &[8; 16]), Ok(false));
                assert_eq!(ctl.lookup(&seven), Ok(Some(vec![7; 16])));

                // In batches as one by one: a hash with buckets of more
                // entries than a batch at first takes (41 keys in 64
                // buckets), an LRU hash in three batches, an array in two.
                for key in 2..42u32 {
                    ctl.insert(&key.to_ne_bytes(), &[0; 16]).unwrap();
                }
                let sorted = |mut entries: Entries| {
                    entries.sort();
                    entries
                };
                let all = sorted(ctl.entries().unwrap());
                assert_eq!(all.len(), 41);
                assert_eq!(sorted(ctl.lookup_batch().unwrap()), all);
                assert_eq!(sorted(ctl.lookup_batch_by(1).unwrap()), all);
                let conn = Map::lru_hash("wl_test_conn", 8, 8, 8192).unwrap();
                for key in 0..3000u64 {
                    conn.update(&key.to_ne_bytes(), &(key * 3).to_ne_bytes())
                        .unwrap();
                }
                let all = sorted(conn.entries().unwrap());
                assert_eq!(all.len(), 3000);
                assert_eq!(sorted(conn.lookup_batch().unwrap()), all);
                let array = Map::array("wl_test_array", 8, 3).unwrap();
                for key in 0..3u32 {
                    array
                        .update(&key.to_ne_bytes(), &u64::from(key + 10).to_ne_bytes())
                        .unwrap();
                }
                let want: Entries = (0..3u32)
                    .map(|k| {
                        (
                            k.to_ne_bytes().to_vec(),
                            u64::from(k + 10).to_ne_bytes().to_vec(),
                        )
                    })
                    .collect();
                assert_eq!(array.lookup_batch_by(2).unwrap(), want);
            });
        }
    }
}
