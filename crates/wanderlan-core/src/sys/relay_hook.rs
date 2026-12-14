//! The lane relay's interception at layer 2 ([`crate::relay`]; v0: IPv4,
//! x86_64 and aarch64 kernels from 6.12 on): a device's TCP
//! connection through a tunnel with lanes ends in the relay's network
//! namespace on its box, and the relay's replies go back to the device as
//! if they came out of the tunnel. Four blocks:
//!
//! * **B1** ([`emit_divert`]), the first of a tunnel's outgoing program
//!   ([`super::hookgen::assemble`]): a frame of a flow the relay has
//!   ([`DIV_MAP`]) leaves for the relay's veth of its VLAN instead (its tag
//!   popped, the destination MAC that of the veth's far end, `rv<k>`); a
//!   new SYN that passes the checks (a trunk port's, not a test of the
//!   breakout check, [`crate::fwcheck::PROBE_MARK`], ports, options,
//!   [`READY_MAP`] of the peer, its destination MAC behind this tunnel in
//!   [`FDB_MAP`]: not a copy of a flood) writes the entry of its flow and
//!   that of the replies ([`INJ_MAP`]) itself and goes the same way. Every
//!   other frame passes on to the blocks after it.
//! * **B2** ([`emit_skip`]), the first of a tunnel's incoming program: a
//!   frame the relay handed to the tunnel ([`crate::relay::RELAY_MARK`])
//!   loses the mark and skips the other blocks (the MSS clamping, the
//!   pacer's window).
//! * **B3** ([`inject_program`]), on every `wlr<k>` (incoming): a reply of
//!   the relay gets the MACs and the VLAN of its flow and goes to the
//!   ingress of the tunnel it belongs to, marked.
//! * **B4** ([`assign_program`]), on every `rv<k>` in the relay's
//!   namespace (incoming): a segment of a socket there passes; a SYN
//!   without one goes to the listener of its veth ([`crate::relay::LISTEN_PORT`],
//!   `bpf_sk_assign`).
//!
//! The maps are the daemon's ([`kernel_maps`]), pinned below
//! `/sys/fs/bpf/wanderlan/relay/` ([`pin_dir`]) while a network of it has
//! tunnels with lanes. No value is written per
//! packet: B1 writes two entries per new split, the counters
//! ([`CNT_MAP`], per CPU) count only the rare ways.

use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd as _, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use super::bpf::*;
use super::lanes::{SK_ASSIGN, SK_RELEASE};

/// The mark of the tests of the breakout check, as B1 compares it.
const PROBE_MARK: i32 = crate::fwcheck::PROBE_MARK as i32;
use crate::relay::{RELAY_MARK, TTL_MIN};

/// `bpf_sk_lookup_tcp`, `bpf_skc_lookup_tcp` (5.2 on).
pub(super) const SK_LOOKUP_TCP: i32 = 84;
pub(super) const SKC_LOOKUP_TCP: i32 = 99;
/// The network namespace of the packet (`BPF_F_CURRENT_NETNS`, -1).
const CURRENT_NETNS: i32 = -1;
/// `BPF_NOEXIST`.
const NOEXIST: i32 = 1;
/// `-EEXIST`, as a comparison of 32 bits takes it.
const EEXIST: u32 = 17u32.wrapping_neg();
/// `struct bpf_sock`: its `state`; `BPF_TCP_LISTEN`.
const SOCK_STATE: i16 = 72;
const TCP_LISTEN: i32 = 10;

/// IPv4 behind the Ethernet header (the VLAN tag in the metadata).
const IP: i32 = 14;
const PROTO_TCP: i32 = 6;
/// Version 4, a header of 20 bytes.
const V4_IHL5: i32 = 0x45;
/// TCP's FIN, SYN, RST, ACK; a SYN alone.
const FLAGS: i32 = 0x17;
const SYN: i32 = 0x02;
/// The kinds of the TCP options of a SYN the relay leaves alone: MD5
/// signatures, TCP-AO, the device's own MPTCP, a Fast Open cookie.
const OPT_NOT: [i32; 4] = [19, 29, 30, 34];
/// The steps of the walk over the options (40 bytes, one at least each).
const OPT_STEPS: usize = 40;

// The IP and TCP headers as read (from the IP header on).
const O_TOTLEN: i16 = 2;
const O_FRAG: i16 = 6;
const O_TTL: i16 = 8;
const O_PROTO: i16 = 9;
const O_SADDR: i16 = 12;
const O_DADDR: i16 = 16;
const O_PORTS: i16 = 20;
const O_DPORT: i16 = 22;
const O_DOFF: i16 = 32;
const O_FLAGS: i16 = 33;

// The stack (every field aligned to its size).
/// The IP and TCP headers (40 bytes).
const S_IP: i16 = -40;
/// The MACs of the frame (12 bytes).
const S_MAC: i16 = -56;
/// A key and a value of [`DIV_MAP`].
const S_DK: i16 = -80;
const S_DV: i16 = -104;
/// A key and a value of [`INJ_MAP`].
const S_IK: i16 = -120;
const S_IV: i16 = -152;
/// The key of [`READY_MAP`].
const S_PEER: i16 = -160;
/// The kind and length of a TCP option.
const S_OPT: i16 = -168;
/// The key of [`CNT_MAP`].
const S_CNT: i16 = -176;
/// A key of [`FDB_MAP`] (12 bytes).
const S_FDB: i16 = -192;
/// A socket tuple (B4).
const S_TUP: i16 = -56;
/// The 8-byte slots the divert block stores whole values into (its keys,
/// values and counter key: scalars only), for the test of spilled slots.
#[cfg(test)]
pub(super) const SPILLED: [i16; 18] = {
    let mut slots = [0; 18];
    let mut i = 0;
    while i < 18 {
        #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
        {
            slots[i] = S_FDB + 8 * i as i16;
        }
        i += 1;
    }
    slots
};

/// The flows the relay has, by the frames that go into it ([`DivKey`] →
/// [`DivValue`]): written by B1 for a split of this box, by the daemon for
/// the server's side of another's. A hash, never LRU: an entry goes when
/// the daemon removes it.
pub const DIV_MAP: &str = "wl_rl_div";
/// The replies of the relay, by the frames that come out of it ([`InjKey`]
/// → [`InjValue`]).
pub const INJ_MAP: &str = "wl_rl_inj";
/// The peers ready for new splits: inner address → until (ns of
/// `CLOCK_MONOTONIC`, [`now_ns`]).
pub const READY_MAP: &str = "wl_rl_ready";
/// The veth of each network VLAN ([`VethKey`] → [`VethValue`]).
pub const VETH_MAP: &str = "wl_rl_veth";
/// The counters of the rare ways ([`Counter`]), per CPU.
pub const CNT_MAP: &str = "wl_rl_cnt";
/// The MACs behind the tunnels the relay splits into, as the bridges'
/// FDBs have them ([`FdbKey`] → the index of the tunnel's VXLAN port): the
/// daemon mirrors them every second. A SYN whose destination is not there
/// for its tunnel is a copy of a flood (an unknown destination): no split.
pub const FDB_MAP: &str = "wl_rl_fdb";
/// The MACs of [`FDB_MAP`] at most.
pub const FDB_MAX: u32 = 16_384;
/// The flows at most (each way of a split one entry).
pub const FLOWS_MAX: u32 = 65_536;
/// The peers and the veths at most.
pub const PEERS_MAX: u32 = 256;
pub const VETHS_MAX: u32 = 256;

/// What B1 to B4 count ([`CNT_MAP`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Counter {
    /// A SYN split: its flow into the relay.
    Split = 0,
    /// A SYN whose flow another CPU wrote meanwhile: dropped.
    SynDup = 1,
    /// A SYN whose entries could not be written (a full map): passed on.
    Refused = 2,
    /// A SYN while the peer was not ready: passed on.
    NotReady = 3,
    /// A SYN of a VLAN without a veth: passed on.
    NoVeth = 4,
    /// A frame of a relayed flow through another tunnel (a copy of a
    /// flood): dropped.
    OtherVx = 5,
    /// A frame of the relay without an entry: dropped.
    InjMiss = 6,
    /// A SYN handed to its listener.
    AssignOk = 7,
    /// A SYN without a listener: dropped.
    AssignMiss = 8,
    /// A SYN whose destination MAC is not behind its tunnel (a copy of a
    /// flood, or the mirror of the FDB does not have it yet): passed on.
    Flood = 9,
}

impl Counter {
    /// All, in the order of their slots.
    pub const ALL: [Self; 10] = [
        Self::Split,
        Self::SynDup,
        Self::Refused,
        Self::NotReady,
        Self::NoVeth,
        Self::OtherVx,
        Self::InjMiss,
        Self::AssignOk,
        Self::AssignMiss,
        Self::Flood,
    ];

    /// Its name in the log.
    pub fn name(self) -> &'static str {
        match self {
            Self::Split => "split",
            Self::SynDup => "syn-dup",
            Self::Refused => "refused",
            Self::NotReady => "not-ready",
            Self::NoVeth => "no-veth",
            Self::OtherVx => "other-vx",
            Self::InjMiss => "inj-miss",
            Self::AssignOk => "assigned",
            Self::AssignMiss => "assign-miss",
            Self::Flood => "flood",
        }
    }
}

/// The 4-tuple of a TCP flow of IPv4, one way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Flow {
    pub saddr: Ipv4Addr,
    pub daddr: Ipv4Addr,
    pub sport: u16,
    pub dport: u16,
}

impl Flow {
    /// The other way.
    pub fn reversed(self) -> Self {
        Self {
            saddr: self.daddr,
            daddr: self.saddr,
            sport: self.dport,
            dport: self.sport,
        }
    }

    /// The 12 bytes of the addresses and ports as in the frame.
    fn bytes(self) -> [u8; 12] {
        let mut b = [0u8; 12];
        b[..4].copy_from_slice(&self.saddr.octets());
        b[4..8].copy_from_slice(&self.daddr.octets());
        b[8..10].copy_from_slice(&self.sport.to_be_bytes());
        b[10..12].copy_from_slice(&self.dport.to_be_bytes());
        b
    }

    fn of(b: &[u8]) -> Self {
        Self {
            saddr: Ipv4Addr::new(b[0], b[1], b[2], b[3]),
            daddr: Ipv4Addr::new(b[4], b[5], b[6], b[7]),
            sport: u16::from_be_bytes([b[8], b[9]]),
            dport: u16::from_be_bytes([b[10], b[11]]),
        }
    }
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_ne_bytes([b[at], b[at + 1]])
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    let mut v = [0u8; 8];
    v.copy_from_slice(&b[at..at + 8]);
    u64::from_ne_bytes(v)
}

fn mac_at(b: &[u8], at: usize) -> [u8; 6] {
    let mut m = [0u8; 6];
    m.copy_from_slice(&b[at..at + 6]);
    m
}

/// A key of [`DIV_MAP`] (24 bytes): the network (its bridge's index), the
/// network VLAN, the flow as its frames go into the relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct DivKey {
    pub net: u32,
    pub vlan: u16,
    pub flow: Flow,
}

impl DivKey {
    pub const SIZE: usize = 24;

    pub fn bytes(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[..4].copy_from_slice(&self.net.to_ne_bytes());
        b[4..6].copy_from_slice(&self.vlan.to_ne_bytes());
        b[8..20].copy_from_slice(&self.flow.bytes());
        b
    }

    pub fn of(b: &[u8]) -> Self {
        Self {
            net: u32_at(b, 0),
            vlan: u16_at(b, 4),
            flow: Flow::of(&b[8..20]),
        }
    }
}

/// A value of [`DIV_MAP`] (24 bytes): the veth (`wlr<k>`), the MAC of its
/// far end, the tunnel whose frames these are, when it was written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DivValue {
    pub wlr: u32,
    pub rv_mac: [u8; 6],
    pub vx: u32,
    pub t: u64,
}

impl DivValue {
    pub const SIZE: usize = 24;

    pub fn bytes(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[..4].copy_from_slice(&self.wlr.to_ne_bytes());
        b[4..10].copy_from_slice(&self.rv_mac);
        b[12..16].copy_from_slice(&self.vx.to_ne_bytes());
        b[16..24].copy_from_slice(&self.t.to_ne_bytes());
        b
    }

    pub fn of(b: &[u8]) -> Self {
        Self {
            wlr: u32_at(b, 0),
            rv_mac: mac_at(b, 4),
            vx: u32_at(b, 12),
            t: u64_at(b, 16),
        }
    }
}

/// A key of [`INJ_MAP`] (16 bytes): the veth the frame comes in on, its
/// flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct InjKey {
    pub wlr: u32,
    pub flow: Flow,
}

impl InjKey {
    pub const SIZE: usize = 16;

    pub fn bytes(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[..4].copy_from_slice(&self.wlr.to_ne_bytes());
        b[4..16].copy_from_slice(&self.flow.bytes());
        b
    }

    pub fn of(b: &[u8]) -> Self {
        Self {
            wlr: u32_at(b, 0),
            flow: Flow::of(&b[4..16]),
        }
    }
}

/// A value of [`INJ_MAP`] (32 bytes): the peer whose tunnel it is, the
/// network VLAN, the MACs the frame gets (destination, source), the tunnel
/// into whose ingress it goes, when it was written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InjValue {
    pub peer: Ipv4Addr,
    pub vlan: u16,
    pub dst: [u8; 6],
    pub src: [u8; 6],
    pub vx: u32,
    pub t: u64,
}

impl InjValue {
    pub const SIZE: usize = 32;

    pub fn bytes(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[..4].copy_from_slice(&self.peer.octets());
        b[4..6].copy_from_slice(&self.vlan.to_ne_bytes());
        b[8..14].copy_from_slice(&self.dst);
        b[14..20].copy_from_slice(&self.src);
        b[20..24].copy_from_slice(&self.vx.to_ne_bytes());
        b[24..32].copy_from_slice(&self.t.to_ne_bytes());
        b
    }

    pub fn of(b: &[u8]) -> Self {
        Self {
            peer: Ipv4Addr::new(b[0], b[1], b[2], b[3]),
            vlan: u16_at(b, 4),
            dst: mac_at(b, 8),
            src: mac_at(b, 14),
            vx: u32_at(b, 20),
            t: u64_at(b, 24),
        }
    }
}

/// A key of [`VETH_MAP`] (8 bytes): the network, the network VLAN (the
/// first 8 bytes of a [`DivKey`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct VethKey {
    pub net: u32,
    pub vlan: u16,
}

impl VethKey {
    pub const SIZE: usize = 8;

    pub fn bytes(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[..4].copy_from_slice(&self.net.to_ne_bytes());
        b[4..6].copy_from_slice(&self.vlan.to_ne_bytes());
        b
    }
}

/// A value of [`VETH_MAP`] (12 bytes): `wlr<k>`'s index, `rv<k>`'s MAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VethValue {
    pub wlr: u32,
    pub rv_mac: [u8; 6],
}

impl VethValue {
    pub const SIZE: usize = 12;

    pub fn bytes(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[..4].copy_from_slice(&self.wlr.to_ne_bytes());
        b[4..10].copy_from_slice(&self.rv_mac);
        b
    }
}

/// A key of [`FDB_MAP`] (12 bytes): the network (its bridge's index), the
/// network VLAN, a MAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct FdbKey {
    pub net: u32,
    pub vlan: u16,
    pub mac: [u8; 6],
}

impl FdbKey {
    pub const SIZE: usize = 12;

    pub fn bytes(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[..4].copy_from_slice(&self.net.to_ne_bytes());
        b[4..6].copy_from_slice(&self.vlan.to_ne_bytes());
        b[6..12].copy_from_slice(&self.mac);
        b
    }

    pub fn of(b: &[u8]) -> Self {
        Self {
            net: u32_at(b, 0),
            vlan: u16_at(b, 4),
            mac: mac_at(b, 6),
        }
    }
}

/// The key of a peer in [`READY_MAP`]: its address as in a frame.
fn peer_key(peer: Ipv4Addr) -> u32 {
    u32::from_ne_bytes(peer.octets())
}

/// The time of `bpf_ktime_get_ns` (`CLOCK_MONOTONIC`), ns.
#[allow(unsafe_code)]
pub fn now_ns() -> u64 {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: a timespec that lives for the call.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut t) };
    u64::try_from(t.tv_sec).unwrap_or(0) * 1_000_000_000 + u64::try_from(t.tv_nsec).unwrap_or(0)
}

/// What B1 needs of a tunnel's outgoing program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayDivert {
    /// The network: the index of the tunnel's bridge.
    pub net: u32,
    /// The inner address of the tunnel's peer.
    pub peer: Ipv4Addr,
    /// The trunk ports of the bridge (indexes, sorted): only their SYNs
    /// are split.
    pub trunks: Vec<u32>,
    /// The destination ports split (sorted); `None`: all.
    pub ports: Option<Vec<u16>>,
}

/// The relay's block of a tunnel's program ([`super::hook::HookSpec::relay`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayHook {
    /// Outgoing: B1.
    Divert(RelayDivert),
    /// Incoming: B2.
    Skip,
}

impl RelayHook {
    /// Its token in the name of the program.
    pub fn token(&self) -> String {
        match self {
            Self::Divert(d) => format!("relay={}", d.peer),
            Self::Skip => "relay".into(),
        }
    }

    /// What it does, for the log.
    pub fn describe(&self) -> String {
        match self {
            Self::Divert(d) => format!(
                "the TCP connections of the trunk ports to {} go through the lane relay where it is ready",
                d.peer
            ),
            Self::Skip => "the lane relay's replies skip the other blocks".into(),
        }
    }
}

/// `r0` = the value of `key` (on the stack) in `map`, or 0.
fn lookup(a: &mut Asm, map: i32, key: i16) {
    a.ld_map_fd(R1, map);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(key));
    a.call(MAP_LOOKUP_ELEM);
}

/// `r0` = the result of an update of `map` (key and value on the stack).
fn update(a: &mut Asm, map: i32, key: i16, value: i16, flags: i32) {
    a.ld_map_fd(R1, map);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(key));
    a.mov(R3, R10);
    a.alui(ADD, R3, i32::from(value));
    a.movi(R4, flags);
    a.call(MAP_UPDATE_ELEM);
}

/// One more in the counter `what` of this CPU (r0 to r5 used).
fn count(a: &mut Asm, what: Counter) {
    let done = a.label();
    a.sti(Size::W, R10, S_CNT, what as i32);
    lookup(a, MAP_RL_CNT, S_CNT);
    a.jmpi(JEQ, R0, 0, done);
    a.ldx(Size::DW, R2, R0, 0);
    a.alui(ADD, R2, 1);
    a.stx(Size::DW, R0, 0, R2);
    a.bind(done);
}

/// `bpf_skb_store_bytes` of `len` bytes from the stack at `from` to the
/// start of the frame; to `failed` where it fails.
fn store_front(a: &mut Asm, from: i16, len: i32, failed: Label) {
    a.mov(R1, R6);
    a.movi(R2, 0);
    a.mov(R3, R10);
    a.alui(ADD, R3, i32::from(from));
    a.movi(R4, len);
    a.movi(R5, 0);
    a.call(SKB_STORE_BYTES);
    a.jmpi(JNE, R0, 0, failed);
}

/// B1, r6 the skb: on to `next` with every frame it leaves alone, to
/// `drop` with one it drops; a frame it diverts leaves the program.
pub(super) fn emit_divert(a: &mut Asm, access: Access, d: &RelayDivert, next: Label, drop: Label) {
    let miss = a.label();
    let divert = a.label();
    // A tagged IPv4 packet of TCP, unfragmented, without IP options.
    a.ldx(Size::W, R2, R6, SKB_VLAN_PRESENT);
    a.jmpi(JEQ, R2, 0, next);
    a.ldx(Size::W, R2, R6, SKB_PROTOCOL);
    a.jmpi(JNE, R2, be16(0x0800), next);
    let h = read(a, access, (IP, 40), S_IP, R7, next);
    h.ldx(a, Size::B, R2, 0);
    a.jmpi(JNE, R2, V4_IHL5, next);
    h.ldx(a, Size::B, R2, O_PROTO);
    a.jmpi(JNE, R2, PROTO_TCP, next);
    h.ldx(a, Size::H, R2, O_FRAG);
    a.alui(AND, R2, be16(0x3fff));
    a.jmpi(JNE, R2, 0, next);
    // Its flow: the network, the VLAN, the addresses and ports.
    a.ldx(Size::W, R2, R6, SKB_VLAN_TCI);
    a.alui(AND, R2, 0x0fff);
    a.alui(LSH, R2, 32);
    a.alui(OR, R2, i32::try_from(d.net).unwrap_or(0));
    a.stx(Size::DW, R10, S_DK, R2);
    h.ldx(a, Size::W, R2, O_SADDR);
    h.ldx(a, Size::W, R3, O_DADDR);
    a.alui(LSH, R3, 32);
    a.alu(OR, R2, R3);
    a.stx(Size::DW, R10, S_DK + 8, R2);
    h.ldx(a, Size::W, R2, O_PORTS);
    a.stx(Size::DW, R10, S_DK + 16, R2);
    lookup(a, MAP_RL_DIV, S_DK);
    a.jmpi(JEQ, R0, 0, miss);
    // A flow of the relay: into its namespace, but a copy through another
    // tunnel (a flood) goes nowhere.
    let ours = a.label();
    a.ldx(Size::W, R2, R0, 12);
    a.ldx(Size::W, R3, R6, SKB_IFINDEX);
    a.jmp(JEQ, R2, R3, ours);
    count(a, Counter::OtherVx);
    a.ja(drop);
    a.bind(ours);
    a.ldx(Size::DW, R2, R0, 0);
    a.stx(Size::DW, R10, S_DV, R2);
    a.ldx(Size::DW, R2, R0, 8);
    a.stx(Size::DW, R10, S_DV + 8, R2);
    a.ja(divert);

    // A new flow: a SYN alone, with a TTL of TTL_MIN or more, that came in
    // through a trunk port of the network, to a port the relay takes.
    a.bind(miss);
    // (No trunk port, or an empty list of ports: no SYN is split.)
    if d.trunks.is_empty() || d.ports.as_ref().is_some_and(Vec::is_empty) {
        a.ja(next);
    } else {
        h.ldx(a, Size::B, R2, O_FLAGS);
        a.alui(AND, R2, FLAGS);
        a.jmpi(JNE, R2, SYN, next);
        // (A test of the breakout check goes to the server as it is.)
        a.ldx(Size::W, R2, R6, SKB_MARK);
        a.jmpi(JEQ, R2, PROBE_MARK, next);
        h.ldx(a, Size::B, R2, O_TTL);
        a.jmpi(JLT, R2, i32::from(TTL_MIN), next);
        a.ldx(Size::W, R2, R6, SKB_INGRESS_IFINDEX);
        let trunk = a.label();
        let trunks: Vec<i32> = d
            .trunks
            .iter()
            .filter_map(|t| i32::try_from(*t).ok())
            .collect();
        port_of(a, R2, &trunks, trunk, next);
        if let Some(ports) = &d.ports {
            h.ldx(a, Size::H, R2, O_DPORT);
            let mut wire: Vec<i32> = ports.iter().map(|p| be16(*p)).collect();
            wire.sort_unstable();
            let taken = a.label();
            port_of(a, R2, &wire, taken, next);
        }
        // No payload (a SYN of Fast Open carries some).
        h.ldx(a, Size::H, R2, O_TOTLEN);
        a.swap16(R2);
        h.ldx(a, Size::B, R8, O_DOFF);
        a.alui(RSH, R8, 4);
        a.jmpi(JLT, R8, 5, next);
        a.alui(LSH, R8, 2);
        a.mov(R3, R8);
        a.alui(ADD, R3, 20);
        a.jmp(JNE, R2, R3, next);
        // None of the options of OPT_NOT: the walk from r9 to r8 (the end
        // of the TCP header in the frame). A last byte alone (where 2
        // cannot be read) is no such option.
        a.alui(ADD, R8, IP + 20);
        a.movi(R9, IP + 40);
        let opts_ok = a.label();
        for _ in 0..OPT_STEPS {
            let step = a.label();
            a.jmp(JGE, R9, R8, opts_ok);
            a.mov(R2, R9);
            load_at(a, S_OPT, 2, opts_ok);
            a.ldx(Size::B, R2, R10, S_OPT);
            a.jmpi(JEQ, R2, 0, opts_ok);
            a.movi(R4, 1);
            a.jmpi(JEQ, R2, 1, step);
            for kind in OPT_NOT {
                a.jmpi(JEQ, R2, kind, next);
            }
            a.ldx(Size::B, R4, R10, S_OPT + 1);
            a.jmpi(JLT, R4, 2, next);
            a.bind(step);
            a.alu(ADD, R9, R4);
        }
        a.bind(opts_ok);
        // The peer is ready for new splits (r9: now).
        let ready = a.label();
        let not_ready = a.label();
        a.sti(Size::W, R10, S_PEER, peer_key(d.peer).cast_signed());
        lookup(a, MAP_RL_READY, S_PEER);
        a.jmpi(JEQ, R0, 0, not_ready);
        a.ldx(Size::DW, R9, R0, 0);
        a.call(KTIME_GET_NS);
        a.jmp(JLT, R0, R9, ready);
        a.bind(not_ready);
        count(a, Counter::NotReady);
        a.ja(next);
        a.bind(ready);
        a.mov(R9, R0);
        // The veth of its VLAN (the key: the first 8 bytes of the flow's).
        let veth = a.label();
        lookup(a, MAP_RL_VETH, S_DK);
        a.jmpi(JNE, R0, 0, veth);
        count(a, Counter::NoVeth);
        a.ja(next);
        a.bind(veth);
        // The flow's entry: the veth, the tunnel, the time.
        a.ldx(Size::DW, R2, R0, 0);
        a.stx(Size::DW, R10, S_DV, R2);
        a.ldx(Size::W, R2, R0, 8);
        a.alui(AND, R2, 0xffff);
        a.ldx(Size::W, R3, R6, SKB_IFINDEX);
        a.alui(LSH, R3, 32);
        a.alu(OR, R2, R3);
        a.stx(Size::DW, R10, S_DV + 8, R2);
        a.stx(Size::DW, R10, S_DV + 16, R9);
        // Its destination MAC is behind this tunnel (the FDB's mirror): a
        // copy of a flood is no split (the copy to the local port answers).
        let behind = a.label();
        let flood = a.label();
        let m = read(a, access, (0, 12), S_MAC, R7, next);
        // (Whole slots only: the network and the VLAN of the flow's key, the
        // MAC's first 2 bytes above them; its other 4.)
        a.ldx(Size::DW, R2, R10, S_DK);
        m.ldx(a, Size::H, R3, 0);
        a.alui(LSH, R3, 48);
        a.alu(OR, R2, R3);
        a.stx(Size::DW, R10, S_FDB, R2);
        m.ldx(a, Size::H, R2, 2);
        m.ldx(a, Size::H, R3, 4);
        a.alui(LSH, R3, 16);
        a.alu(OR, R2, R3);
        a.stx(Size::W, R10, S_FDB + 8, R2);
        lookup(a, MAP_RL_FDB, S_FDB);
        a.jmpi(JEQ, R0, 0, flood);
        a.ldx(Size::W, R2, R0, 0);
        a.ldx(Size::W, R3, R6, SKB_IFINDEX);
        a.jmp(JEQ, R2, R3, behind);
        a.bind(flood);
        count(a, Counter::Flood);
        a.ja(next);
        a.bind(behind);
        // That of its replies: the veth and the tuple the other way.
        a.ldx(Size::W, R2, R10, S_DV);
        a.ldx(Size::W, R3, R10, S_DK + 12);
        a.alui(LSH, R3, 32);
        a.alu(OR, R2, R3);
        a.stx(Size::DW, R10, S_IK, R2);
        a.ldx(Size::W, R2, R10, S_DK + 8);
        a.ldx(Size::H, R3, R10, S_DK + 18);
        a.alui(LSH, R3, 32);
        a.alu(OR, R2, R3);
        a.ldx(Size::H, R3, R10, S_DK + 16);
        a.alui(LSH, R3, 48);
        a.alu(OR, R2, R3);
        a.stx(Size::DW, R10, S_IK + 8, R2);
        // Its value: the peer and the VLAN, the MACs of the SYN swapped
        // (to the device, from the server or its router), the tunnel, the
        // time.
        a.ldx(Size::W, R2, R10, S_DK + 4);
        a.alui(LSH, R2, 32);
        a.ld_imm64(R3, u64::from(peer_key(d.peer)));
        a.alu(OR, R2, R3);
        a.stx(Size::DW, R10, S_IV, R2);
        let m = read(a, access, (0, 12), S_MAC, R7, next);
        m.ldx(a, Size::H, R2, 6);
        m.ldx(a, Size::W, R3, 8);
        a.alui(LSH, R3, 16);
        a.alu(OR, R2, R3);
        m.ldx(a, Size::H, R3, 0);
        a.alui(LSH, R3, 48);
        a.alu(OR, R2, R3);
        a.stx(Size::DW, R10, S_IV + 8, R2);
        m.ldx(a, Size::H, R2, 2);
        m.ldx(a, Size::H, R3, 4);
        a.alui(LSH, R3, 16);
        a.alu(OR, R2, R3);
        a.ldx(Size::W, R3, R6, SKB_IFINDEX);
        a.alui(LSH, R3, 32);
        a.alu(OR, R2, R3);
        a.stx(Size::DW, R10, S_IV + 16, R2);
        a.stx(Size::DW, R10, S_IV + 24, R9);
        // The flow's entry first, where none is (another CPU's copy of the
        // SYN wrote it meanwhile: that one goes, this one not, and writes
        // nothing), then that of the replies (one there is overwritten: a
        // stale one of the same tuple); where that fails, the flow's goes
        // again.
        let refused = a.label();
        let dup = a.label();
        let split = a.label();
        let written = a.label();
        update(a, MAP_RL_DIV, S_DK, S_DV, NOEXIST);
        a.jmpi(JEQ, R0, 0, written);
        a.jmp32i(JEQ, R0, EEXIST, dup);
        a.ja(refused);
        a.bind(written);
        update(a, MAP_RL_INJ, S_IK, S_IV, 0);
        a.jmpi(JEQ, R0, 0, split);
        a.ld_map_fd(R1, MAP_RL_DIV);
        a.mov(R2, R10);
        a.alui(ADD, R2, i32::from(S_DK));
        a.call(MAP_DELETE_ELEM);
        a.bind(refused);
        count(a, Counter::Refused);
        a.ja(next);
        a.bind(dup);
        count(a, Counter::SynDup);
        a.ja(drop);
        a.bind(split);
        count(a, Counter::Split);
    }
    // Into the relay: untagged, to the MAC of the veth's far end.
    a.bind(divert);
    a.mov(R1, R6);
    a.call(SKB_VLAN_POP);
    a.jmpi(JNE, R0, 0, drop);
    store_front(a, S_DV + 4, 6, drop);
    a.ldx(Size::W, R1, R10, S_DV);
    a.movi(R2, 0);
    a.call(REDIRECT);
    a.exit();
}

/// B2, r6 the skb: a frame of the relay ([`RELAY_MARK`]) loses its mark and
/// passes on without the blocks after this one; every other frame goes on
/// to `next`.
pub(super) fn emit_skip(a: &mut Asm, next: Label) {
    a.ldx(Size::W, R2, R6, SKB_MARK);
    a.jmpi(JNE, R2, RELAY_MARK.cast_signed(), next);
    a.movi(R2, 0);
    a.stx(Size::W, R6, SKB_MARK, R2);
    a.movi(R0, TC_ACT_UNSPEC);
    a.exit();
}

/// B3, the program of every `wlr<k>` (incoming, the frames of the relay's
/// sockets): a frame of a flow in [`INJ_MAP`] gets its MACs and VLAN and
/// goes, marked ([`RELAY_MARK`]), to the ingress of its tunnel; every other
/// is dropped.
pub fn inject_program(access: Access) -> Vec<Insn> {
    let mut a = Asm::default();
    let drop = a.label();
    a.mov(R6, R1);
    a.ldx(Size::W, R2, R6, SKB_PROTOCOL);
    a.jmpi(JNE, R2, be16(0x0800), drop);
    let h = read(&mut a, access, (IP, 24), S_IP, R7, drop);
    h.ldx(&mut a, Size::B, R2, 0);
    a.jmpi(JNE, R2, V4_IHL5, drop);
    h.ldx(&mut a, Size::B, R2, O_PROTO);
    a.jmpi(JNE, R2, PROTO_TCP, drop);
    a.ldx(Size::W, R2, R6, SKB_IFINDEX);
    h.ldx(&mut a, Size::W, R3, O_SADDR);
    a.alui(LSH, R3, 32);
    a.alu(OR, R2, R3);
    a.stx(Size::DW, R10, S_IK, R2);
    h.ldx(&mut a, Size::W, R2, O_DADDR);
    h.ldx(&mut a, Size::W, R3, O_PORTS);
    a.alui(LSH, R3, 32);
    a.alu(OR, R2, R3);
    a.stx(Size::DW, R10, S_IK + 8, R2);
    lookup(&mut a, MAP_RL_INJ, S_IK);
    let hit = a.label();
    a.jmpi(JNE, R0, 0, hit);
    count(&mut a, Counter::InjMiss);
    a.ja(drop);
    a.bind(hit);
    // The MACs onto the stack (the helper writes from there), the VLAN and
    // the tunnel into r8 and r9.
    a.mov(R7, R0);
    a.ldx(Size::DW, R2, R7, 8);
    a.stx(Size::DW, R10, S_MAC, R2);
    a.ldx(Size::W, R2, R7, 16);
    a.stx(Size::DW, R10, S_MAC + 8, R2);
    a.ldx(Size::H, R8, R7, 4);
    a.ldx(Size::W, R9, R7, 20);
    store_front(&mut a, S_MAC, 12, drop);
    a.mov(R1, R6);
    a.movi(R2, be16(0x8100));
    a.mov(R3, R8);
    a.call(SKB_VLAN_PUSH);
    a.jmpi(JNE, R0, 0, drop);
    a.movi(R2, RELAY_MARK.cast_signed());
    a.stx(Size::W, R6, SKB_MARK, R2);
    a.mov(R1, R9);
    a.movi(R2, BPF_F_INGRESS);
    a.call(REDIRECT);
    a.exit();
    a.bind(drop);
    a.movi(R0, TC_ACT_SHOT);
    a.exit();
    a.finish()
}

/// B4, the program of every `rv<k>` in the relay's namespace (incoming):
/// a TCP segment of IPv4 with a socket of its own (its tuple) passes; a
/// SYN without one goes to the listener of the veth (`port`, bound to the
/// veth: the lookup takes the device the frame came in on) and passes, or
/// is dropped where there is none; other segments pass (the stack resets
/// them). Everything but IPv4 TCP is dropped.
pub fn assign_program(access: Access, port: u16) -> Vec<Insn> {
    let mut a = Asm::default();
    let drop = a.label();
    let pass = a.label();
    a.mov(R6, R1);
    a.ldx(Size::W, R2, R6, SKB_PROTOCOL);
    a.jmpi(JNE, R2, be16(0x0800), drop);
    let h = read(&mut a, access, (IP, 40), S_IP, R7, drop);
    h.ldx(&mut a, Size::B, R2, 0);
    a.jmpi(JNE, R2, V4_IHL5, drop);
    h.ldx(&mut a, Size::B, R2, O_PROTO);
    a.jmpi(JNE, R2, PROTO_TCP, drop);
    h.ldx(&mut a, Size::B, R8, O_FLAGS);
    // The word over IPCB(skb)->flags cleared (`inet_sdif` of the lookups).
    a.movi(R2, 0);
    a.stx(Size::W, R6, SKB_CB3, R2);
    // The tuple of the frame.
    h.ldx(&mut a, Size::W, R2, O_SADDR);
    h.ldx(&mut a, Size::W, R3, O_DADDR);
    a.alui(LSH, R3, 32);
    a.alu(OR, R2, R3);
    a.stx(Size::DW, R10, S_TUP, R2);
    h.ldx(&mut a, Size::W, R2, O_PORTS);
    a.stx(Size::DW, R10, S_TUP + 8, R2);
    let sk_lookup = |a: &mut Asm, helper: i32| {
        a.mov(R1, R6);
        a.mov(R2, R10);
        a.alui(ADD, R2, i32::from(S_TUP));
        a.movi(R3, 12);
        a.movi(R4, CURRENT_NETNS);
        a.movi(R5, 0);
        a.call(helper);
    };
    // (Only a SYN looks for its socket: every other segment passes.)
    a.alui(AND, R8, FLAGS);
    a.jmpi(JNE, R8, SYN, pass);
    sk_lookup(&mut a, SKC_LOOKUP_TCP);
    let none = a.label();
    a.jmpi(JEQ, R0, 0, none);
    a.mov(R1, R0);
    a.call(SK_RELEASE);
    a.ja(pass);
    a.bind(none);
    // The listener: the same tuple to its port.
    a.ldx(Size::H, R2, R10, S_TUP + 8);
    a.ld_imm64(R3, u64::from(u16::from_ne_bytes(port.to_be_bytes())) << 16);
    a.alu(OR, R2, R3);
    a.stx(Size::DW, R10, S_TUP + 8, R2);
    sk_lookup(&mut a, SK_LOOKUP_TCP);
    let found = a.label();
    let missed = a.label();
    a.jmpi(JNE, R0, 0, found);
    a.ja(missed);
    a.bind(found);
    a.mov(R7, R0);
    a.ldx(Size::W, R8, R7, SOCK_STATE);
    let listening = a.label();
    a.jmpi(JEQ, R8, TCP_LISTEN, listening);
    a.mov(R1, R7);
    a.call(SK_RELEASE);
    a.ja(missed);
    a.bind(listening);
    a.mov(R1, R6);
    a.mov(R2, R7);
    a.movi(R3, 0);
    a.call(SK_ASSIGN);
    a.mov(R8, R0);
    a.mov(R1, R7);
    a.call(SK_RELEASE);
    let assigned = a.label();
    a.jmpi(JEQ, R8, 0, assigned);
    a.bind(missed);
    count(&mut a, Counter::AssignMiss);
    a.ja(drop);
    a.bind(assigned);
    count(&mut a, Counter::AssignOk);
    a.bind(pass);
    a.movi(R0, TC_ACT_UNSPEC);
    a.exit();
    a.bind(drop);
    a.movi(R0, TC_ACT_SHOT);
    a.exit();
    a.finish()
}

/// The maps of the relay's interception.
#[derive(Debug)]
pub struct RelayMaps {
    div: Map,
    inj: Map,
    ready: Map,
    veth: Map,
    cnt: Map,
    fdb: Map,
}

/// Their descriptors, for [`super::hookgen::load`].
#[derive(Debug, Clone, Copy)]
pub struct RelayFds<'a> {
    pub div: BorrowedFd<'a>,
    pub inj: BorrowedFd<'a>,
    pub ready: BorrowedFd<'a>,
    pub veth: BorrowedFd<'a>,
    pub cnt: BorrowedFd<'a>,
    pub fdb: BorrowedFd<'a>,
}

/// The size of a u32 or u64, for the maps.
const fn size(n: usize) -> u32 {
    n as u32
}

impl RelayMaps {
    /// Makes them (not pinned).
    pub fn create() -> Result<Self, String> {
        Ok(Self {
            div: Map::hash(DIV_MAP, size(DivKey::SIZE), size(DivValue::SIZE), FLOWS_MAX)?,
            inj: Map::hash(INJ_MAP, size(InjKey::SIZE), size(InjValue::SIZE), FLOWS_MAX)?,
            ready: Map::hash(READY_MAP, 4, 8, PEERS_MAX)?,
            veth: Map::hash(
                VETH_MAP,
                size(VethKey::SIZE),
                size(VethValue::SIZE),
                VETHS_MAX,
            )?,
            cnt: Map::percpu_array(CNT_MAP, 8, size(Counter::ALL.len()))?,
            fdb: Map::hash(FDB_MAP, size(FdbKey::SIZE), 4, FDB_MAX)?,
        })
    }

    /// Their descriptors.
    pub fn fds(&self) -> RelayFds<'_> {
        RelayFds {
            div: self.div.fd(),
            inj: self.inj.fd(),
            ready: self.ready.fd(),
            veth: self.veth.fd(),
            cnt: self.cnt.fd(),
            fdb: self.fdb.fd(),
        }
    }

    /// The maps with their names.
    fn named(&self) -> [(&'static str, &Map); 6] {
        [
            (DIV_MAP, &self.div),
            (INJ_MAP, &self.inj),
            (READY_MAP, &self.ready),
            (VETH_MAP, &self.veth),
            (CNT_MAP, &self.cnt),
            (FDB_MAP, &self.fdb),
        ]
    }

    /// Pins them in `dir` (made where it is not; pins of an earlier run
    /// there go first).
    pub fn pin(&self, dir: &Path) -> Result<(), String> {
        std::fs::create_dir_all(dir).map_err(|e| format!("make {}: {e}", dir.display()))?;
        for (name, map) in self.named() {
            let path = dir.join(name);
            let _ = std::fs::remove_file(&path);
            super::tcx::pin(map.fd(), &path).map_err(|e| format!("pin {}: {e}", path.display()))?;
        }
        Ok(())
    }

    /// The peer `peer` takes new splits until `until` ([`now_ns`]).
    pub fn set_ready(&self, peer: Ipv4Addr, until: u64) -> Result<(), String> {
        self.ready
            .update(&peer_key(peer).to_ne_bytes(), &until.to_ne_bytes())
    }

    /// The peer `peer` takes none.
    pub fn clear_ready(&self, peer: Ipv4Addr) -> Result<(), String> {
        self.ready.delete(&peer_key(peer).to_ne_bytes())
    }

    /// The peers in the map, with their times.
    pub fn ready_peers(&self) -> Result<Vec<(Ipv4Addr, u64)>, String> {
        Ok(self
            .ready
            .entries()?
            .into_iter()
            .map(|(k, v)| (Ipv4Addr::new(k[0], k[1], k[2], k[3]), u64_at(&v, 0)))
            .collect())
    }

    /// The veth of a network VLAN.
    pub fn set_veth(&self, key: VethKey, value: VethValue) -> Result<(), String> {
        self.veth.update(&key.bytes(), &value.bytes())
    }

    /// No veth for a network VLAN.
    pub fn remove_veth(&self, key: VethKey) -> Result<(), String> {
        self.veth.delete(&key.bytes())
    }

    /// A MAC behind the tunnel with the VXLAN port `vx`.
    pub fn set_fdb(&self, key: FdbKey, vx: u32) -> Result<(), String> {
        self.fdb.update(&key.bytes(), &vx.to_ne_bytes())
    }

    /// A MAC no longer behind a tunnel.
    pub fn remove_fdb(&self, key: FdbKey) -> Result<(), String> {
        self.fdb.delete(&key.bytes())
    }

    /// The MACs in the mirror of the FDB, with their tunnels.
    pub fn fdb(&self) -> Result<Vec<(FdbKey, u32)>, String> {
        Ok(self
            .fdb
            .lookup_batch()?
            .into_iter()
            .map(|(k, v)| (FdbKey::of(&k), u32_at(&v, 0)))
            .collect())
    }

    /// The entry of the replies of a flow, where there is one (that B1
    /// wrote at a split: the peer, the VLAN, the MACs).
    pub fn inj_of(&self, key: &InjKey) -> Result<Option<InjValue>, String> {
        Ok(self.inj.lookup(&key.bytes())?.map(|v| InjValue::of(&v)))
    }

    /// The entry of a flow into the relay, where there is one.
    pub fn div_of(&self, key: &DivKey) -> Result<Option<DivValue>, String> {
        Ok(self.div.lookup(&key.bytes())?.map(|v| DivValue::of(&v)))
    }

    /// Both entries of a flow the daemon relays on (the server's side of a
    /// split of the other box): the replies of the server into the relay,
    /// the relay's segments to the server.
    pub fn add_flow(
        &self,
        div: (&DivKey, &DivValue),
        inj: (&InjKey, &InjValue),
    ) -> Result<(), String> {
        self.inj.update(&inj.0.bytes(), &inj.1.bytes())?;
        self.div.update(&div.0.bytes(), &div.1.bytes())
    }

    /// Both entries of a flow gone (either may be missing).
    pub fn remove_flow(&self, div: &DivKey, inj: &InjKey) {
        let _ = self.div.delete(&div.bytes());
        let _ = self.inj.delete(&inj.bytes());
    }

    /// Both entries of a flow gone where they are still those written at
    /// `div_t` and `inj_t` (a new connection of the same tuple wrote its
    /// own meanwhile: they stay).
    pub fn remove_flow_if(&self, div: &DivKey, div_t: u64, inj: &InjKey, inj_t: u64) {
        if self
            .div_of(div)
            .ok()
            .flatten()
            .is_some_and(|v| v.t == div_t)
        {
            let _ = self.div.delete(&div.bytes());
        }
        if self
            .inj_of(inj)
            .ok()
            .flatten()
            .is_some_and(|v| v.t == inj_t)
        {
            let _ = self.inj.delete(&inj.bytes());
        }
    }

    /// The entry of the replies of a flow gone (where there is one).
    pub fn remove_reply(&self, inj: &InjKey) {
        let _ = self.inj.delete(&inj.bytes());
    }

    /// The flows into the relay.
    pub fn flows(&self) -> Result<Vec<(DivKey, DivValue)>, String> {
        Ok(self
            .div
            .lookup_batch()?
            .into_iter()
            .map(|(k, v)| (DivKey::of(&k), DivValue::of(&v)))
            .collect())
    }

    /// The flows out of it.
    pub fn replies(&self) -> Result<Vec<(InjKey, InjValue)>, String> {
        Ok(self
            .inj
            .lookup_batch()?
            .into_iter()
            .map(|(k, v)| (InjKey::of(&k), InjValue::of(&v)))
            .collect())
    }

    /// Removes the entries written before `before` ([`now_ns`]) whose flow
    /// (either way) is not `held`: how many.
    pub fn sweep(&self, before: u64, held: impl Fn(&Flow) -> bool) -> Result<usize, String> {
        let kept = |f: &Flow| held(f) || held(&f.reversed());
        let mut n = 0;
        for (k, v) in self.flows()? {
            if v.t < before && !kept(&k.flow) && self.div.delete(&k.bytes()).is_ok() {
                n += 1;
            }
        }
        for (k, v) in self.replies()? {
            if v.t < before && !kept(&k.flow) && self.inj.delete(&k.bytes()).is_ok() {
                n += 1;
            }
        }
        Ok(n)
    }

    /// The counters, summed over the CPUs, in the order of
    /// [`Counter::ALL`].
    pub fn counters(&self) -> Result<Vec<u64>, String> {
        Counter::ALL
            .iter()
            .map(|c| {
                let per_cpu = self.cnt.per_cpu(&(*c as u32).to_ne_bytes())?;
                Ok(per_cpu.iter().map(|v| u64_at(v, 0)).sum())
            })
            .collect()
    }
}

/// The relay's maps of this process, made at the first call; the error
/// where that failed. The daemon pins them ([`RelayMaps::pin`], [`pin_dir`])
/// while a network has tunnels with lanes, and removes the pins when none
/// has.
pub fn kernel_maps() -> Result<Arc<RelayMaps>, String> {
    static MAPS: OnceLock<Result<Arc<RelayMaps>, String>> = OnceLock::new();
    MAPS.get_or_init(|| Ok(Arc::new(RelayMaps::create()?)))
        .clone()
}

/// Where the relay's maps are pinned: `relay` below the directory of the
/// TCX pins ([`super::tcx::dir`]).
pub fn pin_dir() -> PathBuf {
    super::tcx::dir().join("relay")
}

/// Empties the maps pinned in `dir` that steer frames (those of a run
/// that ended without its stop, whose programs may still be on the
/// tunnels until the next reconcile): no new split, and the frames of the
/// old splits (whose sockets went with that run) pass as they are instead
/// of into a veth that is gone. How many entries went.
pub fn clear_pinned(dir: &Path) -> usize {
    let maps = [
        (DIV_MAP, DivKey::SIZE, DivValue::SIZE, FLOWS_MAX),
        (INJ_MAP, InjKey::SIZE, InjValue::SIZE, FLOWS_MAX),
        (READY_MAP, 4, 8, PEERS_MAX),
        (VETH_MAP, VethKey::SIZE, VethValue::SIZE, VETHS_MAX),
        (FDB_MAP, FdbKey::SIZE, 4, FDB_MAX),
    ];
    let mut n = 0;
    for (name, key, value, max) in maps {
        let Ok(map) = Map::pinned(&dir.join(name), key, value, max) else {
            continue;
        };
        for (k, _) in map.entries().unwrap_or_default() {
            if map.delete(&k).is_ok() {
                n += 1;
            }
        }
    }
    n
}

/// Removes the pins of the relay's maps (the cleanup, a stop): whether
/// there were any.
pub fn remove_pins(dir: &Path) -> bool {
    let mut any = false;
    for name in [DIV_MAP, INJ_MAP, READY_MAP, VETH_MAP, CNT_MAP, FDB_MAP] {
        any |= std::fs::remove_file(dir.join(name)).is_ok();
    }
    let _ = std::fs::remove_dir(dir);
    any
}

/// The access of the relay's own programs: the daemon's decided way
/// ([`super::caps`]), else the helpers.
fn access() -> Access {
    match super::caps::decided().map(|d| d.way) {
        Some(crate::api::BpfWay::Direct) => Access::Direct,
        _ => Access::Helper,
    }
}

/// Loads B3 with the maps `maps`.
pub fn load_inject(maps: &RelayMaps) -> Result<OwnedFd, LoadError> {
    let mut insns = inject_program(access());
    set_maps(
        &mut insns,
        &[
            (MAP_RL_INJ, maps.inj.fd().as_raw_fd()),
            (MAP_RL_CNT, maps.cnt.fd().as_raw_fd()),
        ],
    );
    load_program(&insns, "wl_rl_inject")
}

/// Loads B4 for the listeners at `port` with the maps `maps`.
pub fn load_assign(maps: &RelayMaps, port: u16) -> Result<OwnedFd, LoadError> {
    let mut insns = assign_program(access(), port);
    set_maps(&mut insns, &[(MAP_RL_CNT, maps.cnt.fd().as_raw_fd())]);
    load_program(&insns, "wl_rl_assign")
}

/// Puts the relay's maps into B1 (those of `fds`).
pub(super) fn map_fds(fds: RelayFds<'_>) -> [(i32, i32); 6] {
    [
        (MAP_RL_FDB, fds.fdb.as_raw_fd()),
        (MAP_RL_DIV, fds.div.as_raw_fd()),
        (MAP_RL_INJ, fds.inj.as_raw_fd()),
        (MAP_RL_READY, fds.ready.as_raw_fd()),
        (MAP_RL_VETH, fds.veth.as_raw_fd()),
        (MAP_RL_CNT, fds.cnt.as_raw_fd()),
    ]
}

#[cfg(test)]
mod tests;
