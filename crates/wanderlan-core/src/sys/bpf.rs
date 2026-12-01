//! A small eBPF assembler and the loader of the programs of wanderlan: one
//! per interface and direction ([`super::hook`], put together by
//! [`super::hookgen`] from blocks such as the VLAN mappings,
//! [`super::vlan`], splitting packets too large for the path,
//! [`super::frag`], the split horizon of the tunnels, [`super::split`],
//! broadcast DHCP replies, [`super::dhcp`], clamping the TCP MSS,
//! [`super::mss`], the source port of the tunnels through NAT,
//! [`super::nat`], and learning where the clients behind NAT are,
//! [`super::learn`]). The programs
//! are assembled here, so no compiler for BPF is needed; their settings are
//! immediates, one program per spec, loaded once. The one map, that of the
//! learned endpoints, belongs to the daemon ([`Map`]). Little-endian hosts
//! (x86-64, arm64).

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
pub(super) const ALU64: u8 = 0x07;
pub(super) const IMM: u8 = 0x00;
pub(super) const MEM: u8 = 0x60;
pub(super) const K: u8 = 0x00;
pub(super) const X: u8 = 0x08;
pub(super) const ADD: u8 = 0x00;
pub(super) const SUB: u8 = 0x10;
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

    /// `dst` = the map with the descriptor `fd` (two instructions; see
    /// [`set_map`]).
    pub(super) fn ld_map_fd(&mut self, dst: u8, fd: i32) {
        self.push(LD | IMM | Size::DW as u8, dst, PSEUDO_MAP_FD, 0, fd);
        self.push(0, 0, 0, 0, 0);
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

    pub(super) fn jmpi(&mut self, op: u8, dst: u8, imm: i32, to: Label) {
        self.jumps.push((self.insns.len(), to));
        self.push(JMP | op | K, dst, 0, 0, imm);
    }

    pub(super) fn jmp(&mut self, op: u8, dst: u8, src: u8, to: Label) {
        self.jumps.push((self.insns.len(), to));
        self.push(JMP | op | X, dst, src, 0, 0);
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
        if ranges.len() <= 3 {
            for &(from, to, leaf) in ranges {
                if from == to {
                    self.jmpi(JEQ, reg, from, leaf);
                } else {
                    // (Below it: below every range after it too.)
                    self.jmpi(JLT, reg, from, none);
                    self.jmpi(JLE, reg, to, leaf);
                }
            }
            self.ja(none);
            return;
        }
        let mid = ranges.len() / 2;
        let (from, to, leaf) = ranges[mid];
        let right = self.label();
        if from == to {
            self.jmpi(JEQ, reg, from, leaf);
            self.jmpi(JGT, reg, from, right);
        } else {
            self.jmpi(JGT, reg, to, right);
            self.jmpi(JGE, reg, from, leaf);
        }
        self.tree(reg, &ranges[..mid], none);
        self.bind(right);
        self.tree(reg, &ranges[mid + 1..], none);
    }

    /// True if a jump goes to `label` (the verifier takes no code that is
    /// never reached).
    pub(super) fn is_used(&self, label: Label) -> bool {
        self.jumps.iter().any(|(_, l)| l.0 == label.0)
    }

    /// The instructions, jumps resolved.
    pub(super) fn finish(mut self) -> Vec<Insn> {
        for (at, label) in std::mem::take(&mut self.jumps) {
            let target = self.labels[label.0].unwrap_or(self.insns.len());
            let off = i64::try_from(target).unwrap_or(0) - i64::try_from(at).unwrap_or(0) - 1;
            self.insns[at].off = i16::try_from(off).unwrap_or(i16::MAX);
        }
        self.insns
    }
}

/// Puts the map `fd` into every load of a map in `insns`
/// ([`Asm::ld_map_fd`]): how many there are.
pub(super) fn set_map(insns: &mut [Insn], fd: i32) -> usize {
    let mut n = 0;
    for insn in insns {
        if insn.code == LD | IMM | Size::DW as u8 && insn.regs >> 4 == PSEUDO_MAP_FD {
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
pub(super) const SKB_PROTOCOL: i16 = 16;
/// The VLAN tag in the metadata (outgoing, the bridge's): whether there is
/// one, its TCI, its protocol (network order).
pub(super) const SKB_VLAN_PRESENT: i16 = 20;
pub(super) const SKB_VLAN_TCI: i16 = 24;
pub(super) const SKB_VLAN_PROTO: i16 = 28;
/// The interface the frame came in on (`skb_iif`); 0 for a frame of the box
/// itself.
pub(super) const SKB_INGRESS_IFINDEX: i16 = 36;
pub(super) const SKB_IFINDEX: i16 = 40;
pub(super) const SKB_GSO_SEGS: i16 = 164;
/// The frame itself (`data`, `data_end`): for the tests that make sure no
/// program reads it directly (see [`restricted`]).
#[cfg(test)]
pub(super) const SKB_DATA: i16 = 76;
#[cfg(test)]
pub(super) const SKB_DATA_END: i16 = 80;
// Helpers.
pub(super) const MAP_UPDATE_ELEM: i32 = 2;
pub(super) const KTIME_GET_NS: i32 = 5;
pub(super) const SKB_STORE_BYTES: i32 = 9;
pub(super) const L4_CSUM_REPLACE: i32 = 11;
pub(super) const CLONE_REDIRECT: i32 = 13;
pub(super) const SKB_VLAN_PUSH: i32 = 18;
pub(super) const SKB_VLAN_POP: i32 = 19;
pub(super) const REDIRECT: i32 = 23;
pub(super) const SKB_LOAD_BYTES: i32 = 26;
pub(super) const CSUM_DIFF: i32 = 28;
pub(super) const GET_HASH_RECALC: i32 = 34;
pub(super) const SKB_CHANGE_TAIL: i32 = 38;
pub(super) const SET_HASH: i32 = 48;
pub(super) const SKB_ADJUST_ROOM: i32 = 50;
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
const BPF_MAP_TYPE_LRU_HASH: u32 = 9;
const BPF_PROG_TYPE_SCHED_CLS: u32 = 3;
/// Size of the part of `union bpf_attr` passed (the kernel takes a shorter
/// or a longer one, the rest zero).
const ATTR_SIZE: usize = 128;
const LOG_SIZE: usize = 1 << 16;
/// The verifier's log with its messages and statistics only: the reason
/// it refused a program, on every kernel (with the trace of every
/// instruction, level 1, the log of 6.1 lacks it).
const BPF_LOG_STATS: u32 = 4;
/// The lines of its statistics.
const STATS: [&str; 3] = ["verification time", "stack depth", "processed "];

/// The entries of a map: (key, value).
pub type Entries = Vec<(Vec<u8>, Vec<u8>)>;

/// A map of the daemon (not pinned: it goes with the last descriptor, of
/// the daemon or of a program that uses it).
#[derive(Debug)]
pub struct Map {
    fd: OwnedFd,
    key_size: usize,
    value_size: usize,
    max: u32,
}

impl Map {
    /// Creates an LRU hash map named `name` (at most 15 characters) with
    /// keys and values of these sizes and at most `max` entries.
    #[allow(unsafe_code)]
    pub fn lru_hash(name: &str, key_size: u32, value_size: u32, max: u32) -> Result<Self, String> {
        let fail = |e: &dyn std::fmt::Display| format!("create the BPF map {name}: {e}");
        raise_memlock();
        let mut attr = [0u8; ATTR_SIZE];
        put32(&mut attr, 0, BPF_MAP_TYPE_LRU_HASH);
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
        })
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

    /// All entries: (key, value). One that comes or goes meanwhile may be
    /// missing; none is listed twice.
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
                let mut value = vec![0u8; self.value_size];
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

/// The system call `bpf(cmd, attr)`: what it returned.
#[allow(unsafe_code)]
fn sys_bpf(cmd: libc::c_long, attr: &mut [u8; ATTR_SIZE]) -> std::io::Result<libc::c_long> {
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

/// Loads a program of the type of tc classifiers (`SCHED_CLS`) into the
/// kernel, named `name` (at most 15 characters). The error says why not, in
/// the verifier's words (from a second attempt with its log on).
pub fn load(insns: &[Insn], name: &str) -> Result<OwnedFd, String> {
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
    Err(out)
}

/// Whether this kernel runs BPF programs of wanderlan at all, with the
/// capabilities of the caller: loads the smallest (`r0 = -1; exit`). The
/// error says why not.
pub fn probe() -> Result<(), String> {
    let mut a = Asm::default();
    a.movi(R0, TC_ACT_UNSPEC);
    a.exit();
    load(&a.finish(), "wl_probe").map(drop)
}

fn put32(attr: &mut [u8; ATTR_SIZE], at: usize, v: u32) {
    attr[at..at + 4].copy_from_slice(&v.to_ne_bytes());
}

fn put64(attr: &mut [u8; ATTR_SIZE], at: usize, v: u64) {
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

/// Runs the program `prog` once on `frame` (`BPF_PROG_TEST_RUN`: a frame of
/// its own, as if it came in on no interface; `ingress_ifindex` 0): what it
/// returned, and the frame as it left.
#[cfg(test)]
#[allow(unsafe_code)]
pub(super) fn test_run(prog: &OwnedFd, frame: &[u8]) -> Result<(u32, Vec<u8>), String> {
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
    put32(&mut attr, 32, 1);
    // SAFETY: `attr` is a zeroed `union bpf_attr` prefix for
    // BPF_PROG_TEST_RUN; the frame and the buffer for the result live for the
    // duration of the call, with their sizes. The kernel writes the return
    // value and the size of the result back into `attr`.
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
    Ok((get32(4), out))
}

/// Runs `f` in a thread of its own that has only the capabilities of the
/// service (`CAP_NET_ADMIN`, `CAP_NET_RAW`, `CAP_BPF`; capabilities belong
/// to a thread): the verifier is stricter without `CAP_PERFMON` and
/// `CAP_SYS_ADMIN` (no variable offsets on the stack or added to a packet
/// pointer, no uninitialised stack; before 6.1.y and on 5.15 no comparison
/// of a packet pointer with `data_end`, so no direct packet access), also
/// where the tests run as root with all of them (the kernels in QEMU).
#[cfg(test)]
#[allow(unsafe_code)]
pub(super) fn restricted<T: Send>(f: impl FnOnce() -> T + Send) -> T {
    const VERSION_3: u32 = 0x2008_0522;
    const CAPS: u64 = 1 << 12 | 1 << 13 | 1 << 39;
    std::thread::scope(|scope| {
        let thread = scope.spawn(|| {
            let header = [VERSION_3, 0];
            // Effective, permitted, inheritable: the low 32 bits, the high.
            let (low, high) = ((CAPS & 0xffff_ffff) as u32, (CAPS >> 32) as u32);
            let data = [low, low, 0, high, high, 0];
            // SAFETY: a capability header and two data structs (version 3)
            // that live for the call; it changes this thread only (pid 0).
            let rc = unsafe { libc::syscall(libc::SYS_capset, header.as_ptr(), data.as_ptr()) };
            assert_eq!(
                rc,
                0,
                "keep only CAP_NET_ADMIN, CAP_NET_RAW and CAP_BPF: {}",
                std::io::Error::last_os_error()
            );
            f()
        });
        match thread.join() {
            Ok(out) => out,
            Err(panic) => std::panic::resume_unwind(panic),
        }
    })
}
