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
//! * IPv6 (only its sender may split it), frames with the VLAN tag in the
//!   frame, GSO packets;
//! * IPv4 with options;
//! * TCP and SCTP (TCP is clamped, and comes in GSO packets);
//! * UDP whose checksum the network card still has to compute (a packet of
//!   a VM or container on the box itself: the field holds the sum of the
//!   pseudo header): split, the card would compute it over one part only.
//!
//! The split: the header is made that of the first part (MF set), a copy
//! of the frame goes to the egress of the same interface
//! (`bpf_clone_redirect`), where the program cuts it to that length (it
//! leaves first); the frame itself loses the first part's payload
//! (`bpf_skb_adjust_room`) and gets the header of the rest. A rest still
//! too large goes round once more (`bpf_redirect`).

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
const JLE: u8 = 0xb0;
const CALL: u8 = 0x80;
const EXIT: u8 = 0x90;

/// Access sizes.
#[derive(Debug, Clone, Copy)]
enum Size {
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
// Helpers.
const SKB_STORE_BYTES: i32 = 9;
const CLONE_REDIRECT: i32 = 13;
const REDIRECT: i32 = 23;
const SKB_LOAD_BYTES: i32 = 26;
const CSUM_DIFF: i32 = 28;
const SKB_CHANGE_TAIL: i32 = 38;
const SKB_ADJUST_ROOM: i32 = 50;
// Return values.
const TC_ACT_OK: i32 = 0;
const TC_ACT_SHOT: i32 = 2;
/// The IPv4 header on the stack (8-byte aligned; every field naturally).
const HDR: i16 = -24;
/// The UDP checksum on the stack.
const UDP_CHECK: i16 = -32;
/// Ethernet header in front of the IP header (the VLAN tag is not in the
/// frame here).
const ETH: i32 = 14;
const IP: i32 = 20;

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
    let not_head = a.label();
    let split = a.label();
    let rest_failed = a.label();

    // r6: the skb. A frame that fits leaves at once.
    a.mov(R6, R1);
    a.ldx(Size::W, R2, R6, SKB_LEN);
    a.jmpi(JLE, R2, ETH + l, ok);
    a.ldx(Size::W, R2, R6, SKB_PROTOCOL);
    a.jmpi(JNE, R2, i32::from(0x0800u16.to_be()), ok);
    a.ldx(Size::W, R2, R6, SKB_GSO_SEGS);
    a.jmpi(JGT, R2, 1, ok);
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
    // r7: the length of the packet.
    a.ldx(Size::H, R7, R10, HDR + 2);
    a.swap16(R7);
    // The copy of a split frame (its header says the first part): cut.
    a.mov(R2, R7);
    a.alui(ADD, R2, ETH);
    a.ldx(Size::W, R3, R6, SKB_LEN);
    a.jmp(JGE, R2, R3, not_head);
    a.mov(R1, R6);
    a.movi(R3, 0);
    a.call(SKB_CHANGE_TAIL);
    a.ja(ok);
    a.bind(not_head);
    a.jmpi(JLE, R7, l, ok);
    // r8: flags and fragment offset.
    a.ldx(Size::H, R8, R10, HDR + 6);
    a.swap16(R8);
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

    // The first part: its length, MF, no DF.
    a.bind(split);
    a.movi(R2, IP + chunk);
    a.swap16(R2);
    a.stx(Size::H, R10, HDR + 2, R2);
    a.mov(R2, R8);
    a.alui(AND, R2, 0x1fff);
    a.alui(OR, R2, 0x2000);
    a.swap16(R2);
    a.stx(Size::H, R10, HDR + 6, R2);
    store_header(&mut a, ok);
    // A copy leaves first, cut to the first part.
    a.mov(R1, R6);
    a.ldx(Size::W, R2, R6, SKB_IFINDEX);
    a.movi(R3, 0);
    a.call(CLONE_REDIRECT);
    a.jmpi(JNE, R0, 0, drop);
    // The rest: without the first part's payload, its own header.
    a.mov(R1, R6);
    a.movi(R2, -chunk);
    a.movi(R3, 0);
    a.movi(R4, 0);
    a.call(SKB_ADJUST_ROOM);
    a.jmpi(JNE, R0, 0, drop);
    a.mov(R2, R7);
    a.alui(ADD, R2, -chunk);
    a.swap16(R2);
    a.stx(Size::H, R10, HDR + 2, R2);
    a.mov(R2, R8);
    a.alui(AND, R2, 0x1fff);
    a.alui(ADD, R2, chunk / 8);
    a.mov(R3, R8);
    a.alui(AND, R3, 0x2000);
    a.alu(OR, R2, R3);
    a.swap16(R2);
    a.stx(Size::H, R10, HDR + 6, R2);
    store_header(&mut a, rest_failed);
    // Still too large (a small path): once more.
    a.mov(R2, R7);
    a.alui(ADD, R2, -chunk);
    a.jmpi(JLE, R2, l, ok);
    a.ldx(Size::W, R1, R6, SKB_IFINDEX);
    a.movi(R2, 0);
    a.call(REDIRECT);
    a.exit();

    // The first part left: a rest with the wrong header is worth nothing.
    a.bind(rest_failed);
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
            assert!(insns.len() < 200, "{} instructions", insns.len());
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
            let last = parts.last().unwrap();
            assert_eq!(last[20] & 0x20, 0, "the last part without MF");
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
            assert_eq!(parts[0].len(), 14 + 20 + 976);
            assert_ne!(parts[0][20] & 0x20, 0, "the first part has MF");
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

            // A small limit: three parts, a fragment split again.
            net.set_frag(a, 600).await.unwrap();
            let sent = frame(1500, 1, false, None);
            send(&tx, &sent);
            let parts = receive(&rx);
            assert_eq!(parts.len(), 3);
            assert!(parts.iter().all(|p| p.len() <= 14 + 600));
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
