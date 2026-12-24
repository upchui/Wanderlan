//! The lane relay's interception at layer 2 ([`crate::relay`]; IPv4 and
//! IPv6, x86_64 and aarch64 kernels from 6.12 on): a device's TCP
//! connection through a tunnel with lanes ends in the relay's network
//! namespace on its box, and the relay's replies go back to the device as
//! if they came out of the tunnel. Four blocks, each with a way for IPv4
//! and one for IPv6 (its own maps, [`DIV6_MAP`], [`INJ6_MAP`],
//! [`READY6_MAP`]: those of IPv4 stay as they were):
//!
//! * **B1** ([`emit_divert`]), the first of a tunnel's outgoing program
//!   ([`super::hookgen::assemble`]): a frame of a flow the relay has
//!   ([`DIV_MAP`]) leaves for the relay's veth of its VLAN instead (its tag
//!   popped, the destination MAC that of the veth's far end, `rv<k>`); a
//!   new SYN that passes the checks (a trunk port's, not a test of the
//!   breakout check, [`crate::fwcheck::PROBE_MARK`], ports, options,
//!   [`READY_MAP`] of the peer, its destination MAC behind this tunnel in
//!   [`FDB_MAP`]: not a copy of a flood) writes the entry of its flow and
//!   that of the replies ([`INJ_MAP`]) itself and goes the same way. Of
//!   IPv6 the same with its maps, for a packet whose next header is TCP
//!   (no extension header, so no fragment either) and whose addresses are
//!   not link-local; a peer is ready for those where its hello said it
//!   takes them ([`READY6_MAP`]). Every other frame passes on to the blocks
//!   after it.
//!   At the server's side the daemon writes the entry of a flow, for the
//!   connection it opens there as the device. While that opens, B1 takes
//!   an answer of the server only where it goes to the MAC the device's
//!   SYN came from ([`DivValue::check`]): the server may know another
//!   device by this address, or answer to another MAC of the same one. Such
//!   an answer passes on into the tunnel, as without the relay, the entry
//!   says so ([`DivValue::other`]), and the split is refused
//!   ([`crate::relay::Status::OtherMac`]). The device's side then leaves
//!   the SYNs of that MAC alone for a while ([`PAST_MAP`]). An open
//!   connection costs all this nothing: the test hangs at the one for the
//!   tunnel, which fails while the entry is to be checked.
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

use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd as _, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use super::bpf::*;
use super::lanes::{SK_ASSIGN, SK_RELEASE};

/// The mark of the tests of the breakout check, as B1 compares it.
const PROBE_MARK: i32 = crate::fwcheck::PROBE_MARK as i32;
use crate::relay::{LISTEN_V4, LISTEN_V6, RELAY_MARK, TTL_MIN};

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

// IPv6: its header (40 bytes) and the TCP header right after it, as read.
const V6_HDR: i32 = 40;
const O6_PLEN: i16 = 4;
const O6_NEXT: i16 = 6;
const O6_HOPS: i16 = 8 - 1;
const O6_SADDR: i16 = 8;
const O6_DADDR: i16 = 24;
const O6_PORTS: i16 = 40;
const O6_DPORT: i16 = 42;
const O6_DOFF: i16 = 52;
const O6_FLAGS: i16 = 53;
/// The first two bytes of a link-local address (fe80::/10) as a load of 16
/// bits reads them, and the mask of the prefix: the relay leaves such
/// connections alone (their scope is the link; a socket of the relay would
/// need it).
const LINK_LOCAL: i32 = 0x80fe;
const LINK_LOCAL_MASK: i32 = 0xc0ff;
/// The stack of the ways of IPv6, below those of IPv4 (every field aligned
/// to 8): the IPv6 and TCP headers (60 bytes), a key of [`DIV6_MAP`] (48),
/// one of [`INJ6_MAP`] (48); B4's socket tuple of IPv6 (36).
const S6_IP: i16 = -256;
const S6_DK: i16 = -304;
const S6_IK: i16 = -352;
const S6_TUP: i16 = -304;
/// The 8-byte slots the divert block stores whole values into (its keys,
/// values and counter key: scalars only), for the test of spilled slots:
/// those of IPv4 (from [`S_FDB`] up) and of IPv6 (from [`S6_IK`] up to
/// [`S6_IP`]).
#[cfg(test)]
pub(super) const SPILLED: [i16; 30] = {
    let mut slots = [0; 30];
    let mut i = 0;
    while i < 18 {
        #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
        {
            slots[i] = S_FDB + 8 * i as i16;
        }
        i += 1;
    }
    while i < 30 {
        #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
        {
            slots[i] = S6_IK + 8 * (i - 18) as i16;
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
/// The flows of IPv6 the relay has ([`DivKey6`] → [`DivValue`]), as
/// [`DIV_MAP`] those of IPv4.
pub const DIV6_MAP: &str = "wl_rl_div6";
/// The replies of IPv6 ([`InjKey6`] → [`InjValue`]), as [`INJ_MAP`].
pub const INJ6_MAP: &str = "wl_rl_inj6";
/// The peers ready for new splits of IPv6 (those that said in their hello
/// that they take them), as [`READY_MAP`].
pub const READY6_MAP: &str = "wl_rl_ready6";
/// The devices whose connections go past the relay ([`FdbKey`], the MAC
/// they send from → until, ns of `CLOCK_MONOTONIC`): a server answered to
/// another MAC than that. The daemon writes them.
pub const PAST_MAP: &str = "wl_rl_past";
/// The MACs of [`FDB_MAP`] at most.
pub const FDB_MAX: u32 = 16_384;
/// Those of [`PAST_MAP`] at most.
pub const PAST_MAX: u32 = 1024;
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
    /// A SYN of IPv6 split (the others count with those of IPv4).
    Split6 = 10,
    /// A SYN of IPv6 while the peer was not ready for those (one that does
    /// not take them, or not ready at all): passed on.
    NotReady6 = 11,
    /// An answer of the server to another MAC than the one the device's SYN
    /// came from ([`DivValue::check`]): passed on.
    OtherMac = 12,
    /// A SYN of a device whose connections go past the relay
    /// ([`PAST_MAP`]): passed on.
    Past = 13,
}

impl Counter {
    /// All, in the order of their slots.
    pub const ALL: [Self; 14] = [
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
        Self::Split6,
        Self::NotReady6,
        Self::OtherMac,
        Self::Past,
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
            Self::Split6 => "split-v6",
            Self::NotReady6 => "not-ready-v6",
            Self::OtherMac => "other-mac",
            Self::Past => "past",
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
    /// The connection to the server is not open yet: its frames count only
    /// where they go to the MAC its entry of the replies has as the
    /// source, the device's ([`InjValue::src`]). Beside the tunnel as the
    /// top bit ([`CHECK`]).
    pub check: bool,
    /// B1 saw one to another MAC meanwhile.
    pub other: bool,
    pub t: u64,
}

/// [`DivValue::check`] in the word of the tunnel, whose index never has
/// this bit: the one comparison an open connection needs fails.
const CHECK: u32 = 1 << 31;
/// Where a [`DivValue`] says [`DivValue::other`] (2 bytes).
const DV_OTHER: i16 = 10;

impl DivValue {
    pub const SIZE: usize = 24;

    pub fn bytes(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[..4].copy_from_slice(&self.wlr.to_ne_bytes());
        b[4..10].copy_from_slice(&self.rv_mac);
        b[10..12].copy_from_slice(&u16::from(self.other).to_ne_bytes());
        let check = if self.check { CHECK } else { 0 };
        b[12..16].copy_from_slice(&(self.vx | check).to_ne_bytes());
        b[16..24].copy_from_slice(&self.t.to_ne_bytes());
        b
    }

    pub fn of(b: &[u8]) -> Self {
        let vx = u32_at(b, 12);
        Self {
            wlr: u32_at(b, 0),
            rv_mac: mac_at(b, 4),
            vx: vx & !CHECK,
            check: vx & CHECK != 0,
            other: u16_at(b, 10) != 0,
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

/// The 4-tuple of a TCP flow of IPv6, one way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Flow6 {
    pub saddr: Ipv6Addr,
    pub daddr: Ipv6Addr,
    pub sport: u16,
    pub dport: u16,
}

impl Flow6 {
    /// The other way.
    pub fn reversed(self) -> Self {
        Self {
            saddr: self.daddr,
            daddr: self.saddr,
            sport: self.dport,
            dport: self.sport,
        }
    }

    /// The 36 bytes of the addresses and ports as in the frame (the
    /// socket tuple of IPv6 of the helpers).
    fn bytes(self) -> [u8; 36] {
        let mut b = [0u8; 36];
        b[..16].copy_from_slice(&self.saddr.octets());
        b[16..32].copy_from_slice(&self.daddr.octets());
        b[32..34].copy_from_slice(&self.sport.to_be_bytes());
        b[34..36].copy_from_slice(&self.dport.to_be_bytes());
        b
    }

    fn of(b: &[u8]) -> Self {
        let addr = |at: usize| {
            let mut a = [0u8; 16];
            a.copy_from_slice(&b[at..at + 16]);
            Ipv6Addr::from(a)
        };
        Self {
            saddr: addr(0),
            daddr: addr(16),
            sport: u16::from_be_bytes([b[32], b[33]]),
            dport: u16::from_be_bytes([b[34], b[35]]),
        }
    }
}

/// A flow of either family (what the splits hold).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AnyFlow {
    V4(Flow),
    V6(Flow6),
}

impl AnyFlow {
    /// The other way.
    pub fn reversed(self) -> Self {
        match self {
            Self::V4(f) => Self::V4(f.reversed()),
            Self::V6(f) => Self::V6(f.reversed()),
        }
    }
}

/// A key of [`DIV6_MAP`] (48 bytes): the network (its bridge's index), the
/// network VLAN (the first 8 bytes as those of a [`DivKey`]), the flow as
/// its frames go into the relay, 4 bytes of zeros.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct DivKey6 {
    pub net: u32,
    pub vlan: u16,
    pub flow: Flow6,
}

impl DivKey6 {
    pub const SIZE: usize = 48;

    pub fn bytes(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[..4].copy_from_slice(&self.net.to_ne_bytes());
        b[4..6].copy_from_slice(&self.vlan.to_ne_bytes());
        b[8..44].copy_from_slice(&self.flow.bytes());
        b
    }

    pub fn of(b: &[u8]) -> Self {
        Self {
            net: u32_at(b, 0),
            vlan: u16_at(b, 4),
            flow: Flow6::of(&b[8..44]),
        }
    }
}

/// A key of [`INJ6_MAP`] (48 bytes): the veth the frame comes in on, 4
/// bytes of zeros, its flow, 4 bytes of zeros.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct InjKey6 {
    pub wlr: u32,
    pub flow: Flow6,
}

impl InjKey6 {
    pub const SIZE: usize = 48;

    pub fn bytes(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[..4].copy_from_slice(&self.wlr.to_ne_bytes());
        b[8..44].copy_from_slice(&self.flow.bytes());
        b
    }

    pub fn of(b: &[u8]) -> Self {
        Self {
            wlr: u32_at(b, 0),
            flow: Flow6::of(&b[8..44]),
        }
    }
}

/// The entries of a flow the relay has, of either family: into the relay
/// (the key of [`DIV_MAP`] or [`DIV6_MAP`]) and out of it (that of
/// [`INJ_MAP`] or [`INJ6_MAP`], the flow the other way).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowKeys {
    V4(DivKey, InjKey),
    V6(DivKey6, InjKey6),
}

impl FlowKeys {
    /// The flow into the relay.
    pub fn flow(&self) -> AnyFlow {
        match self {
            Self::V4(d, _) => AnyFlow::V4(d.flow),
            Self::V6(d, _) => AnyFlow::V6(d.flow),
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

/// The key of the replies at [`S_IK`]: the veth in r2 and the tuple of the
/// flow's key at [`S_DK`] the other way (r2 and r3 used).
fn reply_key(a: &mut Asm) {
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
}

/// That of IPv6 at [`S6_IK`], from the flow's at [`S6_DK`].
fn reply_key6(a: &mut Asm) {
    a.stx(Size::DW, R10, S6_IK, R2);
    // (The destination's 16 bytes, then the source's, from the key.)
    for (i, from) in [24, 32, 8, 16].into_iter().enumerate() {
        a.ldx(Size::DW, R2, R10, S6_DK + from);
        a.stx(Size::DW, R10, S6_IK + 8 + 8 * i as i16, R2);
    }
    a.ldx(Size::H, R2, R10, S6_DK + 42);
    a.ldx(Size::H, R3, R10, S6_DK + 40);
    a.alui(LSH, R3, 16);
    a.alu(OR, R2, R3);
    a.stx(Size::DW, R10, S6_IK + 40, R2);
}

/// B1 at a flow of the relay whose entry (r0) names another tunnel than
/// the frame's (r2: that word of it), or is to be checked: on to `ours`
/// with the entry in r0 where this is its tunnel and the frame goes to the
/// device's MAC, to `next` where to another one (the entry then says so),
/// to `drop` with a copy through another tunnel (a flood) or where the
/// replies have no entry. The flow's key is at [`S_DK`], of IPv6 (`v6`) at
/// [`S6_DK`]; r7 to r9 are used.
fn emit_check(a: &mut Asm, access: Access, v6: bool, (ours, next, drop): (Label, Label, Label)) {
    let copy = a.label();
    let other = a.label();
    a.alui(RSH, R2, 31);
    a.jmpi(JEQ, R2, 0, copy);
    a.mov(R8, R0);
    a.ldx(Size::W, R2, R8, 0);
    if v6 {
        reply_key6(a);
        lookup(a, MAP_RL_INJ6, S6_IK);
    } else {
        reply_key(a);
        lookup(a, MAP_RL_INJ, S_IK);
    }
    a.jmpi(JEQ, R0, 0, drop);
    a.ldx(Size::W, R2, R0, 20);
    a.ldx(Size::W, R3, R6, SKB_IFINDEX);
    a.jmp(JNE, R2, R3, copy);
    a.mov(R9, R0);
    let m = read(a, access, (0, 12), S_MAC, R7, next);
    for at in [0, 2, 4] {
        m.ldx(a, Size::H, R2, at);
        a.ldx(Size::H, R3, R9, 14 + at);
        a.jmp(JNE, R2, R3, other);
    }
    a.mov(R0, R8);
    a.ja(ours);
    a.bind(other);
    a.movi(R2, 1);
    a.stx(Size::H, R8, DV_OTHER, R2);
    count(a, Counter::OtherMac);
    a.ja(next);
    a.bind(copy);
    count(a, Counter::OtherVx);
    a.ja(drop);
}

/// B1 at a SYN it would split (r9: now), behind the test of its
/// destination: on to `next` where the device's connections go past the
/// relay ([`PAST_MAP`]). `dk` is where the flow's key is; r0 to r5, r7 and
/// the slot [`S_FDB`] are used.
fn emit_past(a: &mut Asm, access: Access, dk: i16, next: Label) {
    let stays = a.label();
    let m = read(a, access, (0, 12), S_MAC, R7, next);
    a.ldx(Size::DW, R2, R10, dk);
    m.ldx(a, Size::H, R3, 6);
    a.alui(LSH, R3, 48);
    a.alu(OR, R2, R3);
    a.stx(Size::DW, R10, S_FDB, R2);
    m.ldx(a, Size::W, R2, 8);
    a.stx(Size::W, R10, S_FDB + 8, R2);
    lookup(a, MAP_RL_PAST, S_FDB);
    a.jmpi(JEQ, R0, 0, stays);
    a.ldx(Size::DW, R2, R0, 0);
    a.jmp(JGE, R9, R2, stays);
    count(a, Counter::Past);
    a.ja(next);
    a.bind(stays);
}

/// B1, r6 the skb: on to `next` with every frame it leaves alone, to
/// `drop` with one it drops; a frame it diverts leaves the program.
pub(super) fn emit_divert(a: &mut Asm, access: Access, d: &RelayDivert, next: Label, drop: Label) {
    let miss = a.label();
    let divert = a.label();
    let v6 = a.label();
    // A tagged IPv4 packet of TCP, unfragmented, without IP options (IPv6:
    // its own way, below).
    a.ldx(Size::W, R2, R6, SKB_VLAN_PRESENT);
    a.jmpi(JEQ, R2, 0, next);
    a.ldx(Size::W, R2, R6, SKB_PROTOCOL);
    a.jmpi(JEQ, R2, be16(0x86dd), v6);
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
    // tunnel (a flood) goes nowhere, and while the connection to the server
    // opens an answer to another MAC than the device's goes on.
    let ours = a.label();
    a.ldx(Size::W, R2, R0, 12);
    a.ldx(Size::W, R3, R6, SKB_IFINDEX);
    a.jmp(JEQ, R2, R3, ours);
    emit_check(a, access, false, (ours, next, drop));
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
        // (Through a byte of the stack that starts no slot of 8: the verifier
        // forgets that r8 is a multiple of 4 and an offset. What it knew let
        // it trip over itself at every load on a 6.18 before 6.18.17, where
        // the log had a warning once a boot, "REG INVARIANTS VIOLATION".)
        a.stx(Size::B, R10, S_OPT + 1, R8);
        a.ldx(Size::B, R8, R10, S_OPT + 1);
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
        emit_past(a, access, S_DK, next);
        // That of its replies: the veth and the tuple the other way.
        a.ldx(Size::W, R2, R10, S_DV);
        reply_key(a);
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
        a.ja(divert);
    }
    a.bind(v6);
    emit_divert6(a, access, d, next, drop, divert);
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

/// The 16 bits of the address at `at` of the IPv6 header `h` in r2 are
/// those of a link-local one (fe80::/10): on to `ll`.
fn link_local(a: &mut Asm, h: Bytes, at: i16, ll: Label) {
    h.ldx(a, Size::H, R2, at);
    a.alui(AND, R2, LINK_LOCAL_MASK);
    a.jmpi(JEQ, R2, LINK_LOCAL, ll);
}

/// B1's way of IPv6 (an untagged frame of IPv6, r6 the skb): as that of
/// IPv4 with the maps of IPv6, on to `divert` with the entry of its flow in
/// [`S_DV`] (the value as IPv4's), to `next` or `drop` as there.
fn emit_divert6(
    a: &mut Asm,
    access: Access,
    d: &RelayDivert,
    next: Label,
    drop: Label,
    divert: Label,
) {
    let miss = a.label();
    // A packet of IPv6 whose next header is TCP: no extension header, so
    // no fragment either.
    let h = read(a, access, (IP, V6_HDR + 20), S6_IP, R7, next);
    h.ldx(a, Size::B, R2, 0);
    a.alui(RSH, R2, 4);
    a.jmpi(JNE, R2, 6, next);
    h.ldx(a, Size::B, R2, O6_NEXT);
    a.jmpi(JNE, R2, PROTO_TCP, next);
    // Its flow: the network, the VLAN, the addresses and ports.
    a.ldx(Size::W, R2, R6, SKB_VLAN_TCI);
    a.alui(AND, R2, 0x0fff);
    a.alui(LSH, R2, 32);
    a.alui(OR, R2, i32::try_from(d.net).unwrap_or(0));
    a.stx(Size::DW, R10, S6_DK, R2);
    for (i, at) in [O6_SADDR, O6_SADDR + 8, O6_DADDR, O6_DADDR + 8]
        .into_iter()
        .enumerate()
    {
        h.ldx(a, Size::DW, R2, at);
        a.stx(Size::DW, R10, S6_DK + 8 + 8 * i as i16, R2);
    }
    h.ldx(a, Size::W, R2, O6_PORTS);
    a.stx(Size::DW, R10, S6_DK + 40, R2);
    lookup(a, MAP_RL_DIV6, S6_DK);
    a.jmpi(JEQ, R0, 0, miss);
    // A flow of the relay: into its namespace, but a copy through another
    // tunnel (a flood) goes nowhere, and while the connection to the server
    // opens an answer to another MAC than the device's goes on.
    let ours = a.label();
    a.ldx(Size::W, R2, R0, 12);
    a.ldx(Size::W, R3, R6, SKB_IFINDEX);
    a.jmp(JEQ, R2, R3, ours);
    emit_check(a, access, true, (ours, next, drop));
    a.bind(ours);
    a.ldx(Size::DW, R2, R0, 0);
    a.stx(Size::DW, R10, S_DV, R2);
    a.ldx(Size::DW, R2, R0, 8);
    a.stx(Size::DW, R10, S_DV + 8, R2);
    a.ja(divert);

    // A new flow: a SYN alone, with a hop limit of TTL_MIN or more, between
    // addresses that are not link-local, that came in through a trunk port
    // of the network, to a port the relay takes.
    a.bind(miss);
    if d.trunks.is_empty() || d.ports.as_ref().is_some_and(Vec::is_empty) {
        a.ja(next);
        return;
    }
    h.ldx(a, Size::B, R2, O6_FLAGS);
    a.alui(AND, R2, FLAGS);
    a.jmpi(JNE, R2, SYN, next);
    a.ldx(Size::W, R2, R6, SKB_MARK);
    a.jmpi(JEQ, R2, PROBE_MARK, next);
    h.ldx(a, Size::B, R2, O6_HOPS);
    a.jmpi(JLT, R2, i32::from(TTL_MIN), next);
    link_local(a, h, O6_SADDR, next);
    link_local(a, h, O6_DADDR, next);
    a.ldx(Size::W, R2, R6, SKB_INGRESS_IFINDEX);
    let trunk = a.label();
    let trunks: Vec<i32> = d
        .trunks
        .iter()
        .filter_map(|t| i32::try_from(*t).ok())
        .collect();
    port_of(a, R2, &trunks, trunk, next);
    if let Some(ports) = &d.ports {
        h.ldx(a, Size::H, R2, O6_DPORT);
        let mut wire: Vec<i32> = ports.iter().map(|p| be16(*p)).collect();
        wire.sort_unstable();
        let taken = a.label();
        port_of(a, R2, &wire, taken, next);
    }
    // No payload: the payload length is the TCP header's.
    h.ldx(a, Size::H, R2, O6_PLEN);
    a.swap16(R2);
    h.ldx(a, Size::B, R8, O6_DOFF);
    a.alui(RSH, R8, 4);
    a.jmpi(JLT, R8, 5, next);
    a.alui(LSH, R8, 2);
    a.jmp(JNE, R2, R8, next);
    // None of the options of OPT_NOT (the walk as IPv4's).
    a.alui(ADD, R8, IP + V6_HDR);
    // (Through a byte of the stack, as there.)
    a.stx(Size::B, R10, S_OPT + 1, R8);
    a.ldx(Size::B, R8, R10, S_OPT + 1);
    a.movi(R9, IP + V6_HDR + 20);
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
    // The peer is ready for new splits of IPv6 (r9: now).
    let ready = a.label();
    let not_ready = a.label();
    a.sti(Size::W, R10, S_PEER, peer_key(d.peer).cast_signed());
    lookup(a, MAP_RL_READY6, S_PEER);
    a.jmpi(JEQ, R0, 0, not_ready);
    a.ldx(Size::DW, R9, R0, 0);
    a.call(KTIME_GET_NS);
    a.jmp(JLT, R0, R9, ready);
    a.bind(not_ready);
    count(a, Counter::NotReady6);
    a.ja(next);
    a.bind(ready);
    a.mov(R9, R0);
    // The veth of its VLAN (the key: the first 8 bytes of the flow's).
    let veth = a.label();
    lookup(a, MAP_RL_VETH, S6_DK);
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
    // Its destination MAC is behind this tunnel (the FDB's mirror).
    let behind = a.label();
    let flood = a.label();
    let m = read(a, access, (0, 12), S_MAC, R7, next);
    a.ldx(Size::DW, R2, R10, S6_DK);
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
    emit_past(a, access, S6_DK, next);
    // That of its replies: the veth and the tuple the other way.
    a.ldx(Size::W, R2, R10, S_DV);
    reply_key6(a);
    // Its value as IPv4's: the peer and the VLAN, the MACs of the SYN
    // swapped, the tunnel, the time.
    a.ldx(Size::W, R2, R10, S6_DK + 4);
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
    // The flow's entry first, where none is, then that of the replies (as
    // IPv4's).
    let refused = a.label();
    let dup = a.label();
    let split = a.label();
    let written = a.label();
    update(a, MAP_RL_DIV6, S6_DK, S_DV, NOEXIST);
    a.jmpi(JEQ, R0, 0, written);
    a.jmp32i(JEQ, R0, EEXIST, dup);
    a.ja(refused);
    a.bind(written);
    update(a, MAP_RL_INJ6, S6_IK, S_IV, 0);
    a.jmpi(JEQ, R0, 0, split);
    a.ld_map_fd(R1, MAP_RL_DIV6);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(S6_DK));
    a.call(MAP_DELETE_ELEM);
    a.bind(refused);
    count(a, Counter::Refused);
    a.ja(next);
    a.bind(dup);
    count(a, Counter::SynDup);
    a.ja(drop);
    a.bind(split);
    count(a, Counter::Split6);
    a.ja(divert);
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
pub fn inject_program(access: Access) -> Result<Vec<Insn>, String> {
    let mut a = Asm::default();
    let drop = a.label();
    let v6 = a.label();
    a.mov(R6, R1);
    a.ldx(Size::W, R2, R6, SKB_PROTOCOL);
    a.jmpi(JEQ, R2, be16(0x86dd), v6);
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
    // IPv6 whose next header is TCP: its key in INJ6_MAP (the value as
    // IPv4's).
    a.bind(v6);
    let h = read(&mut a, access, (IP, V6_HDR + 8), S6_IP, R7, drop);
    h.ldx(&mut a, Size::B, R2, 0);
    a.alui(RSH, R2, 4);
    a.jmpi(JNE, R2, 6, drop);
    h.ldx(&mut a, Size::B, R2, O6_NEXT);
    a.jmpi(JNE, R2, PROTO_TCP, drop);
    a.ldx(Size::W, R2, R6, SKB_IFINDEX);
    a.stx(Size::DW, R10, S6_IK, R2);
    for (i, at) in [O6_SADDR, O6_SADDR + 8, O6_DADDR, O6_DADDR + 8]
        .into_iter()
        .enumerate()
    {
        h.ldx(&mut a, Size::DW, R2, at);
        a.stx(Size::DW, R10, S6_IK + 8 + 8 * i as i16, R2);
    }
    h.ldx(&mut a, Size::W, R2, O6_PORTS);
    a.stx(Size::DW, R10, S6_IK + 40, R2);
    lookup(&mut a, MAP_RL_INJ6, S6_IK);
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
/// a TCP segment of IPv4 or IPv6 with a socket of its own (its tuple)
/// passes; a SYN without one goes to the listener of the veth of its family
/// (`port` of [`LISTEN_V4`] or [`LISTEN_V6`], bound to the veth: the lookup
/// takes the device the frame came in on) and passes, or is dropped where
/// there is none; other segments pass (the stack resets them). Everything
/// but TCP (of IPv6: right after its header) is dropped.
pub fn assign_program(access: Access, port: u16) -> Result<Vec<Insn>, String> {
    let mut a = Asm::default();
    let drop = a.label();
    let pass = a.label();
    let v6 = a.label();
    a.mov(R6, R1);
    a.ldx(Size::W, R2, R6, SKB_PROTOCOL);
    a.jmpi(JEQ, R2, be16(0x86dd), v6);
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
    // The listener: the same tuple to its address and port.
    // (8 bytes at once: no narrow store into a spilled slot.)
    a.ldx(Size::W, R2, R10, S_TUP);
    a.ld_imm64(R3, u64::from(u32::from_ne_bytes(LISTEN_V4.octets())) << 32);
    a.alu(OR, R2, R3);
    a.stx(Size::DW, R10, S_TUP, R2);
    a.ldx(Size::H, R2, R10, S_TUP + 8);
    a.ld_imm64(R3, u64::from(u16::from_ne_bytes(port.to_be_bytes())) << 16);
    a.alu(OR, R2, R3);
    a.stx(Size::DW, R10, S_TUP + 8, R2);
    sk_lookup(&mut a, SK_LOOKUP_TCP);
    let found = a.label();
    let missed = a.label();
    a.jmpi(JNE, R0, 0, found);
    a.ja(missed);
    // IPv6 whose next header is TCP: the same with its tuple (36 bytes).
    a.bind(v6);
    let h = read(&mut a, access, (IP, V6_HDR + 16), S6_IP, R7, drop);
    h.ldx(&mut a, Size::B, R2, 0);
    a.alui(RSH, R2, 4);
    a.jmpi(JNE, R2, 6, drop);
    h.ldx(&mut a, Size::B, R2, O6_NEXT);
    a.jmpi(JNE, R2, PROTO_TCP, drop);
    h.ldx(&mut a, Size::B, R8, O6_FLAGS);
    // The word over IP6CB(skb)->flags cleared (`inet6_sdif`).
    a.movi(R2, 0);
    a.stx(Size::W, R6, SKB_CB2, R2);
    for (i, at) in [O6_SADDR, O6_SADDR + 8, O6_DADDR, O6_DADDR + 8]
        .into_iter()
        .enumerate()
    {
        h.ldx(&mut a, Size::DW, R2, at);
        a.stx(Size::DW, R10, S6_TUP + 8 * i as i16, R2);
    }
    h.ldx(&mut a, Size::W, R2, O6_PORTS);
    a.stx(Size::DW, R10, S6_TUP + 32, R2);
    let sk_lookup6 = |a: &mut Asm, helper: i32| {
        a.mov(R1, R6);
        a.mov(R2, R10);
        a.alui(ADD, R2, i32::from(S6_TUP));
        a.movi(R3, 36);
        a.movi(R4, CURRENT_NETNS);
        a.movi(R5, 0);
        a.call(helper);
    };
    a.alui(AND, R8, FLAGS);
    a.jmpi(JNE, R8, SYN, pass);
    sk_lookup6(&mut a, SKC_LOOKUP_TCP);
    let none6 = a.label();
    a.jmpi(JEQ, R0, 0, none6);
    a.mov(R1, R0);
    a.call(SK_RELEASE);
    a.ja(pass);
    a.bind(none6);
    let at = LISTEN_V6.to_bits();
    for (off, half) in [(16, (at >> 64) as u64), (24, at as u64)] {
        a.ld_imm64(R2, half.to_be());
        a.stx(Size::DW, R10, S6_TUP + off, R2);
    }
    a.ldx(Size::H, R2, R10, S6_TUP + 32);
    a.ld_imm64(R3, u64::from(u16::from_ne_bytes(port.to_be_bytes())) << 16);
    a.alu(OR, R2, R3);
    a.stx(Size::DW, R10, S6_TUP + 32, R2);
    sk_lookup6(&mut a, SK_LOOKUP_TCP);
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
    div6: Map,
    inj6: Map,
    ready6: Map,
    past: Map,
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
    pub div6: BorrowedFd<'a>,
    pub inj6: BorrowedFd<'a>,
    pub ready6: BorrowedFd<'a>,
    pub past: BorrowedFd<'a>,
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
            div6: Map::hash(
                DIV6_MAP,
                size(DivKey6::SIZE),
                size(DivValue::SIZE),
                FLOWS_MAX,
            )?,
            inj6: Map::hash(
                INJ6_MAP,
                size(InjKey6::SIZE),
                size(InjValue::SIZE),
                FLOWS_MAX,
            )?,
            ready6: Map::hash(READY6_MAP, 4, 8, PEERS_MAX)?,
            past: Map::hash(PAST_MAP, size(FdbKey::SIZE), 8, PAST_MAX)?,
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
            div6: self.div6.fd(),
            inj6: self.inj6.fd(),
            ready6: self.ready6.fd(),
            past: self.past.fd(),
        }
    }

    /// The maps that are pinned, with their names: all but [`PAST_MAP`]. It
    /// sends connections past the relay, so there is nothing in it for the
    /// cleanup to empty, and that of a version before 1.5.2 would leave its
    /// pin (a downgrade).
    fn named(&self) -> [(&'static str, &Map); 9] {
        [
            (DIV_MAP, &self.div),
            (INJ_MAP, &self.inj),
            (READY_MAP, &self.ready),
            (VETH_MAP, &self.veth),
            (CNT_MAP, &self.cnt),
            (FDB_MAP, &self.fdb),
            (DIV6_MAP, &self.div6),
            (INJ6_MAP, &self.inj6),
            (READY6_MAP, &self.ready6),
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

    /// The peer `peer` takes new splits of IPv6 until `until`.
    pub fn set_ready6(&self, peer: Ipv4Addr, until: u64) -> Result<(), String> {
        self.ready6
            .update(&peer_key(peer).to_ne_bytes(), &until.to_ne_bytes())
    }

    /// The peer `peer` takes none of IPv6.
    pub fn clear_ready6(&self, peer: Ipv4Addr) -> Result<(), String> {
        self.ready6.delete(&peer_key(peer).to_ne_bytes())
    }

    /// The peers in the map of IPv6, with their times.
    pub fn ready6_peers(&self) -> Result<Vec<(Ipv4Addr, u64)>, String> {
        Ok(self
            .ready6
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

    /// The tunnel a MAC is behind in the mirror of the FDB, where it is
    /// there.
    pub fn fdb_of(&self, key: FdbKey) -> Result<Option<u32>, String> {
        Ok(self.fdb.lookup(&key.bytes())?.map(|v| u32_at(&v, 0)))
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

    /// The connections of the device of `key` (the MAC it sends from) go
    /// past the relay until `until` ([`now_ns`]): whether it is new there.
    /// Where the map is full, the one that would go first goes.
    pub fn set_past(&self, key: FdbKey, until: u64) -> Result<bool, String> {
        let all = self.past()?;
        let new = all.iter().all(|(k, _)| *k != key);
        if new
            && all.len() >= PAST_MAX as usize
            && let Some((first, _)) = all.iter().min_by_key(|(_, t)| *t)
        {
            self.past.delete(&first.bytes())?;
        }
        self.past.update(&key.bytes(), &until.to_ne_bytes())?;
        Ok(new)
    }

    /// The devices whose connections go past the relay, and until when.
    pub fn past(&self) -> Result<Vec<(FdbKey, u64)>, String> {
        Ok(self
            .past
            .entries()?
            .into_iter()
            .map(|(k, v)| (FdbKey::of(&k), u64_at(&v, 0)))
            .collect())
    }

    /// Those of them go whose time is over at `now`.
    pub fn sweep_past(&self, now: u64) -> Result<(), String> {
        for (k, until) in self.past()? {
            if until <= now {
                self.past.delete(&k.bytes())?;
            }
        }
        Ok(())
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
    /// the relay's segments to the server ([`add_split`]: none over those
    /// of another flow).
    pub fn add_flow(
        &self,
        div: (&DivKey, &DivValue),
        inj: (&InjKey, &InjValue),
    ) -> Result<(), String> {
        let had = (self.div_of(div.0)?, self.inj_of(inj.0)?);
        add_split(
            (&self.div, &div.0.bytes(), *div.1),
            (&self.inj, &inj.0.bytes(), *inj.1),
            had,
        )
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

    /// The entry of the replies of a flow of IPv6 (that B1 wrote at a
    /// split), where there is one.
    pub fn inj6_of(&self, key: &InjKey6) -> Result<Option<InjValue>, String> {
        Ok(self.inj6.lookup(&key.bytes())?.map(|v| InjValue::of(&v)))
    }

    /// The entry of a flow of IPv6 into the relay, where there is one.
    pub fn div6_of(&self, key: &DivKey6) -> Result<Option<DivValue>, String> {
        Ok(self.div6.lookup(&key.bytes())?.map(|v| DivValue::of(&v)))
    }

    /// The entries of a flow of either family the daemon relays on (the
    /// server's side of a split of the other box).
    pub fn add_flow_keys(
        &self,
        keys: &FlowKeys,
        div: &DivValue,
        inj: &InjValue,
    ) -> Result<(), String> {
        match keys {
            FlowKeys::V4(d, i) => self.add_flow((d, div), (i, inj)),
            FlowKeys::V6(d, i) => add_split(
                (&self.div6, &d.bytes(), *div),
                (&self.inj6, &i.bytes(), *inj),
                (self.div6_of(d)?, self.inj6_of(i)?),
            ),
        }
    }

    /// The entry of a flow of either family into the relay, where there is
    /// one.
    pub fn div_keys_of(&self, keys: &FlowKeys) -> Result<Option<DivValue>, String> {
        match keys {
            FlowKeys::V4(d, _) => self.div_of(d),
            FlowKeys::V6(d, _) => self.div6_of(d),
        }
    }

    /// The connection of the flow to the server is open: the entry `div`
    /// into the relay, where it is still the one there, is no more to be
    /// checked ([`DivValue::check`]).
    pub fn opened(&self, keys: &FlowKeys, div: &DivValue) -> Result<(), String> {
        if self.div_keys_of(keys)?.is_none_or(|d| d.t != div.t) {
            return Err("it is gone or a later split's".into());
        }
        let div = DivValue {
            check: false,
            other: false,
            ..*div
        };
        match keys {
            FlowKeys::V4(d, _) => self.div.update(&d.bytes(), &div.bytes()),
            FlowKeys::V6(d, _) => self.div6.update(&d.bytes(), &div.bytes()),
        }
    }

    /// The entries of a flow of either family gone where they are still
    /// those written at `div_t` and `inj_t` ([`Self::remove_flow_if`]).
    pub fn remove_flow_keys_if(&self, keys: &FlowKeys, div_t: u64, inj_t: u64) {
        match keys {
            FlowKeys::V4(d, i) => self.remove_flow_if(d, div_t, i, inj_t),
            FlowKeys::V6(d, i) => {
                if self.div6_of(d).ok().flatten().is_some_and(|v| v.t == div_t) {
                    let _ = self.div6.delete(&d.bytes());
                }
                if self.inj6_of(i).ok().flatten().is_some_and(|v| v.t == inj_t) {
                    let _ = self.inj6.delete(&i.bytes());
                }
            }
        }
    }

    /// The flows of IPv6 into the relay.
    pub fn flows6(&self) -> Result<Vec<(DivKey6, DivValue)>, String> {
        Ok(self
            .div6
            .lookup_batch()?
            .into_iter()
            .map(|(k, v)| (DivKey6::of(&k), DivValue::of(&v)))
            .collect())
    }

    /// The flows of IPv6 out of it.
    pub fn replies6(&self) -> Result<Vec<(InjKey6, InjValue)>, String> {
        Ok(self
            .inj6
            .lookup_batch()?
            .into_iter()
            .map(|(k, v)| (InjKey6::of(&k), InjValue::of(&v)))
            .collect())
    }

    /// Both entries of a flow of IPv6 gone (either may be missing).
    pub fn remove_flow6(&self, div: &DivKey6, inj: &InjKey6) {
        let _ = self.div6.delete(&div.bytes());
        let _ = self.inj6.delete(&inj.bytes());
    }

    /// The entry of the replies of a flow of IPv6 gone.
    pub fn remove_reply6(&self, inj: &InjKey6) {
        let _ = self.inj6.delete(&inj.bytes());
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
    /// (either way) is not `held`, of both families: how many.
    pub fn sweep(&self, before: u64, held: impl Fn(&AnyFlow) -> bool) -> Result<usize, String> {
        let kept = |f: AnyFlow| held(&f) || held(&f.reversed());
        let mut n = 0;
        for (k, v) in self.flows()? {
            if v.t < before && !kept(AnyFlow::V4(k.flow)) && self.div.delete(&k.bytes()).is_ok() {
                n += 1;
            }
        }
        for (k, v) in self.replies()? {
            if v.t < before && !kept(AnyFlow::V4(k.flow)) && self.inj.delete(&k.bytes()).is_ok() {
                n += 1;
            }
        }
        for (k, v) in self.flows6()? {
            if v.t < before && !kept(AnyFlow::V6(k.flow)) && self.div6.delete(&k.bytes()).is_ok() {
                n += 1;
            }
        }
        for (k, v) in self.replies6()? {
            if v.t < before && !kept(AnyFlow::V6(k.flow)) && self.inj6.delete(&k.bytes()).is_ok() {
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

/// Whether the entries `div` and `inj` of a split may go where `had` are
/// (`None`: none): there are none, or they are those of a split before
/// with the same peer and VLAN through the same tunnel and veth (they
/// linger after its end). Those of another peer's split, or of a device's
/// connection of this box (B1's), stay.
pub fn same_split(
    had: (Option<DivValue>, Option<InjValue>),
    div: &DivValue,
    inj: &InjValue,
) -> bool {
    had.0.is_none_or(|d| d.vx == div.vx && d.wlr == div.wlr)
        && had
            .1
            .is_none_or(|i| i.peer == inj.peer && i.vlan == inj.vlan && i.vx == inj.vx)
}

/// Writes the entries of a split (map, key, value): `inj` into the
/// replies, then `div` into the flows into the relay, where
/// [`same_split`] lets it with what they `had`; each where there is none
/// (`BPF_NOEXIST`: not over one written meanwhile), else over that of the
/// split before. Nothing new of them stays where one cannot go.
fn add_split(
    div: (&Map, &[u8], DivValue),
    inj: (&Map, &[u8], InjValue),
    had: (Option<DivValue>, Option<InjValue>),
) -> Result<(), String> {
    if !same_split(had, &div.2, &inj.2) {
        return Err("another flow has these addresses and ports".into());
    }
    let put = |map: &Map, key: &[u8], value: &[u8], there: bool| {
        if there {
            map.update(key, value)
        } else if map.insert(key, value)? {
            Ok(())
        } else {
            Err("another flow took these addresses and ports meanwhile".to_string())
        }
    };
    put(inj.0, inj.1, &inj.2.bytes(), had.1.is_some())?;
    if let Err(e) = put(div.0, div.1, &div.2.bytes(), had.0.is_some()) {
        if had.1.is_none() {
            let _ = inj.0.delete(inj.1);
        }
        return Err(e);
    }
    Ok(())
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
        (DIV6_MAP, DivKey6::SIZE, DivValue::SIZE, FLOWS_MAX),
        (INJ6_MAP, InjKey6::SIZE, InjValue::SIZE, FLOWS_MAX),
        (READY6_MAP, 4, 8, PEERS_MAX),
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

/// Removes the pins of the relay's maps (the cleanup, a stop) with their
/// directory `dir`, whatever their names (a version that pins other maps may
/// have left them): whether there were any.
pub fn remove_pins(dir: &Path) -> bool {
    let pins: Vec<_> = std::fs::read_dir(dir).into_iter().flatten().collect();
    let mut any = false;
    for pin in pins.into_iter().flatten() {
        any |= std::fs::remove_file(pin.path()).is_ok();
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
    let mut insns = inject_program(access())
        .map_err(|e| LoadError::other(format!("load the BPF program: {e}")))?;
    set_maps(
        &mut insns,
        &[
            (MAP_RL_INJ, maps.inj.fd().as_raw_fd()),
            (MAP_RL_INJ6, maps.inj6.fd().as_raw_fd()),
            (MAP_RL_CNT, maps.cnt.fd().as_raw_fd()),
        ],
    )
    .map_err(|e| LoadError::other(format!("load the BPF program: {e}")))?;
    load_program(&insns, "wl_rl_inject")
}

/// Loads B4 for the listeners at `port` with the maps `maps`.
pub fn load_assign(maps: &RelayMaps, port: u16) -> Result<OwnedFd, LoadError> {
    let mut insns = assign_program(access(), port)
        .map_err(|e| LoadError::other(format!("load the BPF program: {e}")))?;
    set_maps(&mut insns, &[(MAP_RL_CNT, maps.cnt.fd().as_raw_fd())])
        .map_err(|e| LoadError::other(format!("load the BPF program: {e}")))?;
    load_program(&insns, "wl_rl_assign")
}

/// Puts the relay's maps into B1 (those of `fds`).
pub(super) fn map_fds(fds: RelayFds<'_>) -> [(i32, i32); 10] {
    [
        (MAP_RL_FDB, fds.fdb.as_raw_fd()),
        (MAP_RL_DIV, fds.div.as_raw_fd()),
        (MAP_RL_INJ, fds.inj.as_raw_fd()),
        (MAP_RL_READY, fds.ready.as_raw_fd()),
        (MAP_RL_VETH, fds.veth.as_raw_fd()),
        (MAP_RL_CNT, fds.cnt.as_raw_fd()),
        (MAP_RL_DIV6, fds.div6.as_raw_fd()),
        (MAP_RL_INJ6, fds.inj6.as_raw_fd()),
        (MAP_RL_READY6, fds.ready6.as_raw_fd()),
        (MAP_RL_PAST, fds.past.as_raw_fd()),
    ]
}

#[cfg(test)]
mod tests;
