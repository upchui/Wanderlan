//! The maps of the pacer of the tunnels: the layouts of their entries, what
//! the daemon reads and writes in them, and why the programs of a tunnel
//! measure nothing.
//!
//! The program of every tunnel interface (`v<tag><id>`) follows what TCP
//! does through the tunnel, in a block of each direction right after the
//! MSS clamping and before the source port through NAT ([`super::hook`]):
//! on the frames that leave into the tunnel (the data of the devices behind
//! this box and of the box itself) and on those that come out of it (the
//! ACKs). The blocks keep an entry per connection ([`CONN_MAP`]) and add
//! what they see to the counters of the tunnel ([`STAT_MAP`], a copy per
//! CPU) and the sums it shares between CPUs ([`FLY_MAP`]), but only
//! while the daemon says so in [`CTL_MAP`] ([`CF_MEASURE`] or [`CF_ON`],
//! until [`TunCtl::lease_ns`]). The thread of the pacer in the daemon reads
//! the counters every 100 ms and renews the lease; every 5 s it reads all
//! connections at once, as the sum in flight the programs keep loses what
//! an eviction from the LRU hash takes ([`TunCtl::bias`] corrects it).
//! With [`CF_ON`] the programs act as well: they rewrite the windows of
//! the ACKs ([`super::win`]; never those of a subflow of MPTCP,
//! [`ST_MPTCP`]) and, with [`CF_PACE`] (fq the root qdisc of
//! the tunnel), give the data departure times ([`super::pace`]). To stop,
//! the daemon clears [`CF_ON`] (or sets [`CF_MEASURE`]), keeps [`CF_PACE`]
//! and writes [`TunCtl::off_ns`]: what still comes drains behind what waits
//! in fq at the line rate, for [`TunCtl::lead_max`] at most; a lease that
//! lapses ends the same way from [`TunCtl::lease_ns`]. Without [`CF_PACE`]
//! no time is written, also none of a drain.
//!
//! | Map | Kind, entries | Key | Value | Written by | Read by |
//! |---|---|---|---|---|---|
//! | [`CONN_MAP`] | LRU hash, [`CONN_MAP_SIZE`] | [`ConnKey`] | [`Conn`] | the programs | the programs; the daemon every 5 s |
//! | [`CTL_MAP`] | hash of maps, [`TUN_MAP_SIZE`] | ifindex (u32) | a hash of its own ([`CTL_INNER`], one entry at 0: [`TunCtl`]) | the daemon, the whole value | the programs |
//! | [`FLY_MAP`] | hash, [`TUN_MAP_SIZE`] | ifindex | [`FLY_SIZE`] bytes: [`TunState`] in block 0, [`FlyLane`] of lane L in block 1 + L | the programs, plain stores (block 0) and atomic adds | the programs; the daemon |
//! | [`STAT_MAP`] | hash with a value per CPU, [`STAT_MAP_SIZE`], allocated per entry | [`StatKey`] (ifindex, lane) | [`TunStat`], then [`STAT_SCRATCH`] bytes of the programs' scratch | the programs, adds to their CPU's copy | the daemon, summed |
//! | [`ZEROS_MAP`] | array, 1 | 0 | [`ZEROS_SIZE`] zero bytes | nobody | the programs |
//!
//! Every field has one writer. The programs make the entry of a tunnel in
//! [`FLY_MAP`], and those of new connections, from the zeros of
//! [`ZEROS_MAP`] (the stack is too small for them), the former only where
//! there is none (`BPF_NOEXIST`). The daemon makes the counters of a
//! tunnel ([`STAT_MAP`]) before its first control: a frame of a tunnel
//! without them is not counted. The daemon never updates an entry the
//! programs write: an update of a hash or an LRU hash links a new element
//! in the place of the old one, and what a program writes into the old one
//! meanwhile is lost ([`Map::hash`]). It only deletes the entries of an
//! interface that is no tunnel any more ([`PacerMaps::forget`]).
//!
//! What every CPU that sends or receives through a tunnel writes is kept
//! apart: each adds its counts to a copy of its own ([`STAT_MAP`], no cache
//! line passes between CPUs), and only what a program needs of all CPUs
//! *now* is shared: the tunnel's sum in flight (one atomic add per frame
//! with new data and per ACK that acks data) and its retransmissions since
//! the generation (per retransmission), each lane's on cache lines of its
//! own ([`FLY_BLOCK`]).
//!
//! The control of a tunnel is read whole, never half of the old value and
//! half of the new: each tunnel has a hash of its own in [`CTL_MAP`], and
//! the daemon writes it at most once a tick, then waits until every
//! program that may still read the old element is done
//! ([`PacerMaps::fence`]). An update links a new element and makes the old
//! one the updating CPU's spare of that map, which its next update of the
//! same map fills in place ([`Map::hash`]): with one hash for all tunnels
//! the update of another tunnel right after reused the element a program
//! of the first was still reading (an update of an array copies in place,
//! no better). With a hash per tunnel only that tunnel's next update, a
//! tick later and after the fence, reuses it.
//!
//! The values are in the byte order of the host, every field at an offset
//! that is a multiple of its size (the atomic adds need 8-byte fields on
//! 8-byte offsets), without padding: the layouts of the prototype of the
//! controller (`rwlayout.py`), each pinned by a test.
//!
//! The maps are made once per process ([`kernel_maps`]: the daemon at its
//! start) and never pinned: the programs that measure get their
//! descriptors ([`KernelMaps::fds`]), and the maps go with the daemon and
//! its programs (a stop, a reset, a purge). A daemon that starts finds none
//! from before; a connection it did not see open counts from its next
//! segment on ([`CN_PACEONLY`]). A tunnel whose interface is made anew (a
//! new ifindex) starts with entries of its own; those of the old interface
//! go ([`PacerMaps::forget`]), its connections age out of the LRU hash.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::os::fd::BorrowedFd;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use super::bpf::Map;

/// The map of the connections (LRU hash, one for all tunnels of the box).
pub const CONN_MAP: &str = "wl_conn";
/// Its entries: connections through the tunnels of the box (the least
/// recently used go first).
pub const CONN_MAP_SIZE: u32 = 16384;
/// The map of what the programs of a tunnel do (a hash of maps by its
/// ifindex: each tunnel's control in a hash of its own).
pub const CTL_MAP: &str = "wl_tun_ctl";
/// The name of a tunnel's own hash (one entry, key 0: its [`TunCtl`]).
pub const CTL_INNER: &str = "wl_tun_ctl1";
/// The map of what the programs of a tunnel share between CPUs: its
/// [`TunState`] and the sums of its lanes ([`FlyLane`]).
pub const FLY_MAP: &str = "wl_tun_fly";
/// A block of its value: a cache line or two (128 bytes), so that the
/// fields of two lanes never share one, wherever the hash puts the value.
pub const FLY_BLOCK: usize = 128;
/// The lanes of a tunnel the pacer keeps apart (lane 0 its own device).
pub const LANES_MAX: usize = crate::lanes::LANES_MAX as usize;
/// The value: block 0 the tunnel, block 1 + L lane L.
pub const FLY_SIZE: usize = FLY_BLOCK * (1 + LANES_MAX);
/// The map of the counters of a tunnel, per lane, a copy per CPU.
pub const STAT_MAP: &str = "wl_tun_stat";
/// Entries of each map by tunnel: tunnels of the box (more than the 256 of
/// the prototype: a hub has more sites).
pub const TUN_MAP_SIZE: u32 = 1024;
/// Entries of [`STAT_MAP`]: every lane of every tunnel.
pub const STAT_MAP_SIZE: u32 = TUN_MAP_SIZE * LANES_MAX as u32;
/// The scratch of the programs behind the counters in a value of
/// [`STAT_MAP`] (the copy of their CPU: [`super::pace::scr`]); the daemon
/// never reads it.
pub const STAT_SCRATCH: usize = 200;
/// A value of [`STAT_MAP`] (of one CPU).
const STAT_VALUE: usize = TunStat::SIZE + STAT_SCRATCH;
/// The map a new entry starts from (an array of one zero value).
pub const ZEROS_MAP: &str = "wl_tun_zeros";
/// Its value: as large as the largest entry made from it (the value of
/// [`FLY_MAP`]).
pub const ZEROS_SIZE: usize = FLY_SIZE;

// Conn::hs_out and Conn::hs_in.
/// A SYN without ACK came this way.
pub const HS_SYN: u8 = 1;
/// A SYN-ACK came this way.
pub const HS_SYNACK: u8 = 2;
/// ... with a window scale option.
pub const HS_WS: u8 = 4;
/// (`hs_out`) The local end sent its FIN.
pub const HS_FIN: u8 = 8;
/// The SYN or SYN-ACK had an option of MPTCP (kind 30: `MP_CAPABLE`,
/// `MP_JOIN`).
pub const HS_MP: u8 = 16;
// Conn::state (written by the block of the ACKs).
/// Both halves of the handshake were seen (its windows may be rewritten).
pub const ST_CTRL: u8 = 1;
/// The local FIN was acked or a RST passed: it counts no more.
pub const ST_DONE: u8 = 2;
/// The right edge the sender has is the box's (below the receiver's).
pub const ST_OURS: u8 = 4;
/// A subflow of MPTCP: both halves of its handshake carried an option of
/// MPTCP ([`HS_MP`]). Its window is never rewritten: it is the window of
/// the MPTCP connection, shared by all its subflows (RFC 8684), not
/// its own (see [`super::win`]).
pub const ST_MPTCP: u8 = 8;
// Conn::flags (set where the entry is made).
/// A socket of the box itself: the frame came in on no interface.
pub const CN_OWN: u8 = 1;
/// Made mid-stream (its handshake not seen): counted, never rewritten.
pub const CN_PACEONLY: u8 = 2;
// Conn::holes: the slots of the gaps in use.
/// `hole_lo0`, `hole_hi0`.
pub const HOLE0: u8 = 1;
/// `hole_lo1`, `hole_hi1`.
pub const HOLE1: u8 = 2;
// TunCtl::flags.
/// Act: rewrite windows, and write departure times with [`CF_PACE`].
pub const CF_ON: u32 = 1;
/// fq is the root qdisc of the tunnel: departure times may be written (and
/// drain after [`CF_ON`], see the module doc).
pub const CF_PACE: u32 = 2;
/// Measure only: [`CF_ON`] is off on purpose (measure-only, `shape`, a
/// speed test, a loss budget of `off`). The programs count while this or
/// [`CF_ON`] is set and the lease lasts; with neither they only look the
/// value up.
pub const CF_MEASURE: u32 = 4;
/// The cut of the probe is armed.
pub const CF_CUT: u32 = 8;
/// The generation in [`TunState::cut`] is `generation ^ CUT_TAG`: a zero state
/// never matches generation 0.
pub const CUT_TAG: u32 = 0x8000_0000;
// TunCtl::phase (for the programs and the status; the law's phases).
/// Measuring only.
pub const PH_MEASURE: u32 = 0;
/// The first probe of a tunnel without a seed.
pub const PH_STARTUP: u32 = 1;
/// The first probe from a seed.
pub const PH_SEEDED: u32 = 2;
/// Back up after a cut.
pub const PH_REFILL: u32 = 3;
/// Probing upwards.
pub const PH_UP: u32 = 4;
/// Down after a cut.
pub const PH_DOWN: u32 = 5;
/// At the window it found.
pub const PH_CRUISE: u32 = 6;
/// Nanoseconds per unit of the times of the RTT samples (a time in ns
/// shifted right by 10: units of 1.024 µs).
pub const RTT_UNIT_NS: u64 = 1024;
/// The upper bounds of `lead_b0` to `lead_b4` in ms (`lead_b5`: above).
pub const LEAD_BOUNDS_MS: [u64; 5] = [1, 2, 5, 20, 50];
/// What a zero in [`TunCtl::lead_max`] stands for (ns).
pub const LEAD_MAX_DEFAULT_NS: u32 = 20_000_000;
/// What a zero in [`TunCtl::lead_ramp`] stands for (ns).
pub const LEAD_RAMP_DEFAULT_NS: u32 = 3_000_000;
/// What a zero in [`TunCtl::hold`] stands for (ns).
pub const HOLD_DEFAULT_NS: u32 = 1_000_000_000;
// Conn::hold_end (the hold of the ACKs, [`super::win::HOLD_ENV`]).
/// The connection sent a segment again.
pub const HE_RETRANS: u8 = 1;
/// Its window passed.
pub const HE_WINDOW: u8 = 2;
/// The time an echo of a timestamp told was not one.
pub const HE_ODD: u8 = 3;
/// A segment of it passed late: one the box never saw before, below what
/// it sent (lost or reordered before the box).
pub const HE_LATE: u8 = 4;
/// The other side sent data on it.
pub const HE_DATA: u8 = 5;
// Conn::hold_ts, bits.
/// [`Conn::ts_off`] holds a sample.
pub const HT_LEARNED: u8 = 1;
/// A segment passed late ([`HE_LATE`]).
pub const HT_LATE: u8 = 2;

/// A field of a layout: its size, and its bytes in the byte order of the
/// host.
trait Field: Copy {
    const SIZE: usize;
    fn put(self, out: &mut [u8]);
    fn get(bytes: &[u8]) -> Self;
}

macro_rules! numbers {
    ($($t:ty),*) => {$(
        impl Field for $t {
            const SIZE: usize = std::mem::size_of::<$t>();
            fn put(self, out: &mut [u8]) {
                out.copy_from_slice(&self.to_ne_bytes());
            }
            fn get(bytes: &[u8]) -> Self {
                let mut b = [0u8; std::mem::size_of::<$t>()];
                b.copy_from_slice(bytes);
                <$t>::from_ne_bytes(b)
            }
        }
    )*};
}
numbers!(u8, u16, u32, u64, i64);

impl<const N: usize> Field for [u8; N] {
    const SIZE: usize = N;
    fn put(self, out: &mut [u8]) {
        out.copy_from_slice(&self);
    }
    fn get(bytes: &[u8]) -> Self {
        let mut b = [0u8; N];
        b.copy_from_slice(bytes);
        b
    }
}

/// A struct whose fields lie one after the other in its bytes, in the
/// order they are written down, each as large as its type.
macro_rules! layout {
    (
        $(#[$meta:meta])*
        pub struct $name:ident {
            $( $(#[$doc:meta])* $field:ident: $ty:ty, )*
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name {
            $( $(#[$doc])* pub $field: $ty, )*
        }

        impl $name {
            /// Its size in the map, in bytes.
            pub const SIZE: usize = {
                let mut size = 0;
                $(size += <$ty as Field>::SIZE;)*
                size
            };

            /// Its bytes, as the programs read and write them.
            pub fn to_bytes(self) -> Vec<u8> {
                let mut out = vec![0u8; Self::SIZE];
                let mut at = 0;
                $(
                    let end = at + <$ty as Field>::SIZE;
                    Field::put(self.$field, &mut out[at..end]);
                    at = end;
                )*
                debug_assert_eq!(at, Self::SIZE);
                out
            }

            /// It from the bytes of an entry ([`Self::SIZE`] of them).
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
                if bytes.len() != Self::SIZE {
                    return Err(format!(
                        "{} bytes for a {} of {}",
                        bytes.len(),
                        stringify!($name),
                        Self::SIZE
                    ));
                }
                let mut at = 0;
                $(
                    let end = at + <$ty as Field>::SIZE;
                    let $field = <$ty as Field>::get(&bytes[at..end]);
                    at = end;
                )*
                debug_assert_eq!(at, Self::SIZE);
                Ok(Self { $($field),* })
            }

            /// Its fields in their order: name, offset and size in bytes.
            pub fn layout() -> Vec<(&'static str, usize, usize)> {
                let mut out = Vec::new();
                let mut at = 0;
                $(
                    out.push((stringify!($field), at, <$ty as Field>::SIZE));
                    at += <$ty as Field>::SIZE;
                )*
                debug_assert_eq!(at, Self::SIZE);
                out
            }
        }
    };
}

layout! {
    /// The key of a connection in [`CONN_MAP`]: the tunnel, the VLAN, and the
    /// addresses and ports of both ends, "local" the end behind this box (a
    /// device in its LAN, or the box itself).
    pub struct ConnKey {
        /// The tunnel interface (`__sk_buff.ifindex`).
        ifindex: u32,
        /// The VLAN of the frame (its tag's ID; 0 without a tag).
        vid: u16,
        /// The local port, in network byte order.
        lport: [u8; 2],
        /// The remote port, in network byte order.
        rport: [u8; 2],
        /// Zero.
        pad: u16,
        /// The local address, IPv4 as `::ffff:a.b.c.d`.
        laddr: [u8; 16],
        /// The remote address, the same way.
        raddr: [u8; 16],
    }
}

impl ConnKey {
    /// The key of the connection between `local` (behind this box) and
    /// `remote` through the tunnel on `ifindex`, in VLAN `vid`.
    pub fn new(ifindex: u32, vid: u16, local: SocketAddr, remote: SocketAddr) -> Self {
        Self {
            ifindex,
            vid,
            lport: local.port().to_be_bytes(),
            rport: remote.port().to_be_bytes(),
            pad: 0,
            laddr: addr16(local.ip()),
            raddr: addr16(remote.ip()),
        }
    }

    /// The local end.
    pub fn local(&self) -> SocketAddr {
        SocketAddr::new(addr_of(self.laddr), u16::from_be_bytes(self.lport))
    }

    /// The remote end.
    pub fn remote(&self) -> SocketAddr {
        SocketAddr::new(addr_of(self.raddr), u16::from_be_bytes(self.rport))
    }
}

/// An address as a key holds it: IPv4 as `::ffff:a.b.c.d`.
fn addr16(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    }
}

/// An address of a key.
fn addr_of(bytes: [u8; 16]) -> IpAddr {
    let v6 = Ipv6Addr::from(bytes);
    v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4)
}

layout! {
    /// A connection in [`CONN_MAP`]: what the block of the data ("egress")
    /// and that of the ACKs ("ingress") keep of it, each field written by one
    /// of them. Sequence numbers are those of the data the local end sends.
    pub struct Conn {
        /// Egress: the departure time of the last frame (ns).
        t_last: u64,
        /// Egress sets it (`seq << 32 | departure >> 10`: the end of the
        /// timed segment and when it left), ingress clears it; 0: none.
        rtt_mark: u64,
        /// Egress: when the last frame came (ns).
        last_ns: u64,
        /// Ingress: when it was last at its allowance (ns).
        lim_ns: u64,
        /// Ingress: bytes that left the network.
        delivered: u64,
        /// Egress: the highest sequence sent, plus 1.
        snd_nxt: u32,
        /// Ingress: the highest cumulative ACK.
        snd_una: u32,
        /// Ingress: `max(snd_una, sack_hi)`, at most `snd_nxt`: what it
        /// counts as gone from the network.
        m: u32,
        /// Ingress: the highest SACKed sequence (at least `snd_una`).
        sack_hi: u32,
        /// Ingress: the right edge the sender has seen (the highest).
        re_adv: u32,
        /// Ingress: what it may have in flight (bytes).
        cap: u32,
        /// Ingress: where its round ends.
        round_end: u32,
        /// Ingress: its rounds.
        round_no: u32,
        /// Ingress: the last round it reached the edge.
        lim_round: u32,
        /// Ingress: the most in flight in this round.
        max_in: u32,
        /// Ingress: the most in flight in the last round.
        last_max_in: u32,
        /// Ingress: the epoch it last counted in [`TunStat::bulk`].
        bulk_epoch: u32,
        /// Ingress: the receiver's window as sent, in the last ACK.
        last_raw: u32,
        /// Ingress: bytes the duplicate ACKs let go.
        credit: u32,
        /// Egress: segments sent again.
        retrans: u32,
        /// Egress: the initial sequence number.
        isn: u32,
        /// Ingress: the window of the remote end's SYN or SYN-ACK.
        syn_win: u32,
        /// Egress: the start of the first gap the box never saw.
        hole_lo0: u32,
        /// Egress: the start of the second.
        hole_lo1: u32,
        /// Egress: the end of the first (`[lo, hi)`).
        hole_hi0: u32,
        /// Egress: the end of the second.
        hole_hi1: u32,
        /// Egress: the generation of [`TunCtl::generation`] last seen.
        gen_seen: u32,
        /// Egress: `snd_nxt` when the generation changed last.
        gen_nxt: u32,
        /// Ingress at the end of a round, egress where it is made: its
        /// pacing interval (ns per KiB).
        ns_per_kib: u32,
        /// Egress: the last epoch with new data.
        act_epoch: u32,
        /// Egress: the MSS of the local SYN or SYN-ACK.
        mss: u16,
        /// Ingress: that of the remote end.
        mss_in: u16,
        /// Egress: what of the handshake went out ([`HS_SYN`] ...).
        hs_out: u8,
        /// Ingress: what of the handshake came in.
        hs_in: u8,
        /// Ingress: the window scale of the remote end.
        rshift: u8,
        /// Ingress: [`ST_CTRL`], [`ST_DONE`], [`ST_OURS`], [`ST_MPTCP`].
        state: u8,
        /// Where it is made: [`CN_OWN`], [`CN_PACEONLY`].
        flags: u8,
        /// Egress: the slots of the gaps in use ([`HOLE0`], [`HOLE1`]).
        holes: u8,
        /// Ingress: paced at its cap.
        at_cap: u8,
        /// Ingress: rounds in a row at its allowance.
        lim_streak: u8,
        /// Egress, on a tunnel with lanes: its lane + 1 (0: none yet, lane
        /// 0's sums meanwhile).
        lane: u8,
        /// Ingress, with lanes: its lane's window bound its last allowance
        /// (1), or the tunnel's (0).
        bound: u8,
        /// Egress, with the hold of the ACKs ([`super::win::HOLD_ENV`]):
        /// [`HT_LEARNED`] once [`Conn::ts_off`] holds a sample,
        /// [`HT_LATE`] once a segment of it passed late.
        hold_ts: u8,
        /// Ingress, with the hold: why it ended for good ([`HE_RETRANS`],
        /// [`HE_WINDOW`], [`HE_ODD`], [`HE_LATE`], [`HE_DATA`]; 0: it did
        /// not).
        hold_end: u8,
        /// Egress, with the hold: when the first timestamp came (ns >> 20,
        /// wrapping), where the hold's window starts.
        hold_t0: u32,
        /// Egress, with the hold: the box's clock less the sender's
        /// timestamp clock (`now - TSval x 10^6`, ns, the least of its
        /// segments: the one that waited least on the way).
        ts_off: i64,
        /// Ingress, with the hold: the latest departure time an ACK of it
        /// got on its way through the device of the hold (ns; 0: none).
        hold_last: u64,
    }
}

impl Conn {
    /// What it adds to the sum in flight of its tunnel
    /// ([`TunStat::inflight`]): `snd_nxt - m` while it counts (not
    /// [`ST_DONE`]); 0 where that is below zero (sequence numbers wrap: a
    /// difference of 2^31 and more is one).
    pub fn in_flight(&self) -> u32 {
        let d = self.snd_nxt.wrapping_sub(self.m);
        if self.state & ST_DONE != 0 || d >= 1 << 31 {
            0
        } else {
            d
        }
    }
}

layout! {
    /// What the programs of a tunnel do, in [`CTL_MAP`]: written by the
    /// daemon only, the whole value at once. A zero means the default (the
    /// times) or no bound (the rates).
    pub struct TunCtl {
        /// Until when the programs count and act (`CLOCK_MONOTONIC`, ns:
        /// [`monotonic_ns`]); renewed every tick.
        lease_ns: u64,
        /// When [`CF_ON`] was cleared on purpose (the deadline of a drain).
        off_ns: u64,
        /// What the sum in flight has too much (the reconcile every 5 s):
        /// the tunnel's in flight is [`TunStat::inflight`] less this.
        bias: i64,
        /// [`TunStat::retrans_ctl`] when the generation changed last.
        retrans_at_gen: u64,
        /// `0.8 Rs` (ns) shifted left by 10.
        cap_k: u64,
        /// `0.5 Rs` (ns) shifted left by 10.
        ramp_k: u64,
        /// [`CF_ON`], [`CF_PACE`], [`CF_MEASURE`], [`CF_CUT`].
        flags: u32,
        /// The generation of the phase (`gen` in the prototype; a keyword
        /// of Rust).
        generation: u32,
        /// The law's phase ([`PH_MEASURE`] ...).
        phase: u32,
        /// The daemon's tick: the slot of the epoch fields of [`TunStat`].
        epoch: u32,
        /// The tunnel's target in flight (bytes).
        allow: u32,
        /// Its share per connection at its allowance (bytes).
        fair: u32,
        /// Growth per acked byte, 16.16.
        grow_k: u32,
        /// Headroom above what a connection used (bytes).
        head: u32,
        /// The push of a connection below its fair share (bytes).
        slack: u32,
        /// The least allowance of a connection (bytes).
        floor: u32,
        /// The allowance of a new connection (bytes).
        init_cap: u32,
        /// Retransmissions since the generation that end a probe.
        cut_segs: u32,
        /// `(1 - h) x 0.98`, 16.16.
        h_cut: u32,
        /// ns per KiB at `1.1 B / n_bulk`.
        bhat_npk: u32,
        /// ns per KiB at the free share of the line.
        free_npk: u32,
        /// ns per KiB at the line rate.
        line_npk: u32,
        /// The lead limit at the cap (ns).
        lead_max: u32,
        /// The lead limit while ramping (ns).
        lead_ramp: u32,
        /// No shrink of a cap this long after its allowance (ns).
        hold: u32,
        /// Frames from this interface count as the box's own too (0: none;
        /// the emulation's own sockets came in through a veth).
        own_iif: u32,
        /// With lanes: what each lane's law says ([`CtlLane`], lane L at
        /// 128 + 24 L).
        lanes: [CtlLane; LANES_MAX],
        /// With lanes: the lanes that are live (bit L).
        lane_live: u32,
        /// Zero.
        reserved: [u8; 28],
    }
}

layout! {
    /// What the daemon says to the programs of one lane of a tunnel with
    /// lanes, in its [`TunCtl`] (all zero without lanes).
    pub struct CtlLane {
        /// What the lane's sum in flight has too much (as [`TunCtl::bias`]).
        bias: i64,
        /// The lane law's window (bytes; 0: no bound by the lane).
        allow: u32,
        /// Its share per connection at its allowance (bytes; 0: none).
        fair: u32,
        /// ns per KiB at `1.1 B_L / n_bulk,L` (0: none).
        npk: u32,
        /// Zero.
        pad: u32,
    }
}

impl Field for [CtlLane; LANES_MAX] {
    const SIZE: usize = CtlLane::SIZE * LANES_MAX;
    fn put(self, out: &mut [u8]) {
        for (lane, chunk) in self.iter().zip(out.chunks_mut(CtlLane::SIZE)) {
            chunk.copy_from_slice(&lane.to_bytes());
        }
    }
    fn get(bytes: &[u8]) -> Self {
        let mut out = [CtlLane::default(); LANES_MAX];
        for (lane, chunk) in out.iter_mut().zip(bytes.chunks(CtlLane::SIZE)) {
            *lane = CtlLane::from_bytes(chunk).unwrap_or_default();
        }
        out
    }
}

layout! {
    /// What the programs keep of a tunnel besides its counters, block 0 of
    /// its value in [`FLY_MAP`]: plain stores of the programs, read by the
    /// daemon.
    pub struct TunState {
        /// The latest departure time written, rounded up.
        t_hi: u64,
        /// The cut of the probe: `(generation ^ CUT_TAG) << 32 | allowance`.
        cut: u64,
        /// The tunnel's in flight at the cut.
        cut_inflight: u64,
        /// When.
        cut_ns: u64,
        /// [`TunStat::retrans_ctl`] at the cut.
        cut_retrans: u64,
    }
}

layout! {
    /// The sums of a lane of a tunnel that every CPU needs as they are now,
    /// block 1 + L of its value in [`FLY_MAP`]: atomic adds of the programs,
    /// read by the programs and the daemon. A tunnel without lanes has
    /// lane 0 only.
    pub struct FlyLane {
        /// The sum of `snd_nxt - m` of its connections ([`TunStat::inflight`]).
        inflight: i64,
        /// [`TunStat::retrans_ctl`] of its connections.
        retrans_ctl: u64,
        /// ... of those the tunnel's window bound (with lanes; else 0).
        retrans_tun: u64,
    }
}

layout! {
    /// The key of the counters of a lane of a tunnel in [`STAT_MAP`].
    pub struct StatKey {
        /// The tunnel interface.
        ifindex: u32,
        /// The lane (0: the tunnel's own device, or a tunnel without lanes).
        lane: u32,
    }
}

/// The [`TunState`] of a value of [`FLY_MAP`], and its lanes.
pub fn fly_of(bytes: &[u8]) -> Result<(TunState, [FlyLane; LANES_MAX]), String> {
    if bytes.len() != FLY_SIZE {
        return Err(format!("{} bytes for a value of {FLY_MAP}", bytes.len()));
    }
    let state = TunState::from_bytes(&bytes[..TunState::SIZE])?;
    let mut lanes = [FlyLane::default(); LANES_MAX];
    for (l, lane) in lanes.iter_mut().enumerate() {
        let at = FLY_BLOCK * (1 + l);
        *lane = FlyLane::from_bytes(&bytes[at..at + FlyLane::SIZE])?;
    }
    Ok((state, lanes))
}

/// The counters of a tunnel from the copies of every CPU: each count their
/// sum (wrapping), the longest hold of an ACK the most of theirs, the fields
/// of each slot of the epoch from the CPUs whose slot has the latest epoch
/// (the least of their lowest RTTs, the greatest of their highest and of
/// their peaks in flight). `inflight` and
/// `retrans_ctl` are the programs' shared sums ([`FlyLane`]), 0 here.
pub fn sum_stat(cpus: &[TunStat]) -> TunStat {
    let mut out = TunStat::default();
    macro_rules! sum {
        ($($field:ident)*) => {$(
            out.$field = cpus.iter().fold(0u64, |acc, s| acc.wrapping_add(s.$field));
        )*};
    }
    sum!(
        delivered sent sent_segs retrans_segs late_segs dsack_segs dsack_ctl hole_full
        own_bytes fwd_bytes nontcp_bytes paceonly_bytes paceonly_new unk_acks acks rewritten
        lim_acks capped sk_fwd seterr lead_sum lead_b0 lead_b1 lead_b2 lead_b3 lead_b4 lead_b5
        rtt_sum rtt_cnt fsum fcnt bulk act act_own stale lim_acks_t hold_acks hold_us
        hold_retrans hold_window hold_odd hold_late hold_data
    );
    out.hold_max = cpus.iter().map(|s| s.hold_max).max().unwrap_or(0);
    // The slots: (epoch, lowest RTT, highest RTT, peak in flight).
    type Slot = (u64, u64, u64, i64);
    let slots = |s: &TunStat| -> [Slot; 2] {
        [
            (s.ep0, s.rtt_min0, s.rtt_max0, s.fmax0),
            (s.ep1, s.rtt_min1, s.rtt_max1, s.fmax1),
        ]
    };
    let mut merged: [Option<Slot>; 2] = [None, None];
    for s in cpus {
        for (k, slot) in slots(s).into_iter().enumerate() {
            merged[k] = Some(match merged[k] {
                None => slot,
                Some(m) if slot.0 > m.0 => slot,
                Some(m) if slot.0 < m.0 => m,
                Some(m) => (m.0, m.1.min(slot.1), m.2.max(slot.2), m.3.max(slot.3)),
            });
        }
    }
    if let Some((ep, lo, hi, peak)) = merged[0] {
        (out.ep0, out.rtt_min0, out.rtt_max0, out.fmax0) = (ep, lo, hi, peak);
    }
    if let Some((ep, lo, hi, peak)) = merged[1] {
        (out.ep1, out.rtt_min1, out.rtt_max1, out.fmax1) = (ep, lo, hi, peak);
    }
    out
}

layout! {
    /// The counters of a tunnel in [`STAT_MAP`]: atomic adds of the programs
    /// (the epoch fields plain stores, minimum and maximum racy), read by the
    /// daemon. They only grow (wrapping), but for `inflight` and the epoch
    /// fields. Segments are those of the MSS (a GSO frame counts its
    /// segments).
    pub struct TunStat {
        /// The sum of `snd_nxt - m` of the tunnel's connections (bytes; less
        /// [`TunCtl::bias`] its in flight).
        inflight: i64,
        /// Bytes that left the network (`m` moved).
        delivered: u64,
        /// New bytes sent.
        sent: u64,
        /// Segments with new data.
        sent_segs: u64,
        /// Segments sent again (seen before).
        retrans_segs: u64,
        /// ... of connections the box rewrites, near their cap, after the
        /// generation changed.
        retrans_ctl: u64,
        /// First sightings after a gap: lost or reordered before the box,
        /// never sent again past it.
        late_segs: u64,
        /// Segments the receiver reported as duplicates (D-SACK).
        dsack_segs: u64,
        /// ... of connections the box rewrites.
        dsack_ctl: u64,
        /// Gaps not recorded: both slots of the connection in use.
        hole_full: u64,
        /// TCP payload of the box's own sockets (bytes).
        own_bytes: u64,
        /// TCP payload of forwarded frames (bytes).
        fwd_bytes: u64,
        /// Frames that are no TCP of IPv4 or IPv6 (bytes, `__sk_buff.len`).
        nontcp_bytes: u64,
        /// TCP payload of connections made mid-stream (bytes).
        paceonly_bytes: u64,
        /// Connections made mid-stream.
        paceonly_new: u64,
        /// ACKs of connections not in the map.
        unk_acks: u64,
        /// ACKs counted.
        acks: u64,
        /// Windows rewritten.
        rewritten: u64,
        /// ACKs of connections at their allowance.
        lim_acks: u64,
        /// Hits of the lead limit.
        capped: u64,
        /// Forwarded frames that still carry a socket.
        sk_fwd: u64,
        /// Departure times `bpf_skb_set_tstamp` refused.
        seterr: u64,
        /// The lead of the paced frames with payload, summed (ns).
        lead_sum: u64,
        /// Frames with a lead below 1 ms ([`LEAD_BOUNDS_MS`]).
        lead_b0: u64,
        /// ... below 2 ms.
        lead_b1: u64,
        /// ... below 5 ms.
        lead_b2: u64,
        /// ... below 20 ms.
        lead_b3: u64,
        /// ... below 50 ms.
        lead_b4: u64,
        /// ... from 50 ms on.
        lead_b5: u64,
        /// RTT samples summed (units of [`RTT_UNIT_NS`]).
        rtt_sum: u64,
        /// RTT samples.
        rtt_cnt: u64,
        /// The tunnel's in flight at every ACK, summed (signed values,
        /// wrapping).
        fsum: u64,
        /// ACKs in `fsum`.
        fcnt: u64,
        /// Connections at their allowance, once per epoch each.
        bulk: u64,
        /// Connections with new data, once per epoch each.
        act: u64,
        /// ... of the box's own sockets.
        act_own: u64,
        /// The epoch of slot 0 ([`TunCtl::epoch`] even).
        ep0: u64,
        /// The epoch of slot 1 (odd).
        ep1: u64,
        /// The lowest RTT sample of the epoch of slot 0 (units of
        /// [`RTT_UNIT_NS`]; `u64::MAX`: none).
        rtt_min0: u64,
        /// ... of slot 1.
        rtt_min1: u64,
        /// The highest RTT sample of the epoch of slot 0.
        rtt_max0: u64,
        /// ... of slot 1.
        rtt_max1: u64,
        /// The highest in flight of the tunnel in the epoch of slot 0.
        fmax0: i64,
        /// ... of slot 1.
        fmax1: i64,
        /// Frames whose stale departure time was raised to the queue's.
        stale: u64,
        /// With lanes: ACKs of connections at their allowance where the
        /// tunnel's window bound it (`lim_acks` counts those its lane's
        /// window bound).
        lim_acks_t: u64,
        /// With the hold of the ACKs ([`super::win::HOLD_ENV`]): the ACKs
        /// (any frames of a connection) sent through the device of the
        /// hold.
        hold_acks: u64,
        /// ... the time they were held, summed (µs).
        hold_us: u64,
        /// ... the longest (µs; the most of this CPU so far: [`sum_stat`]
        /// takes the most of all).
        hold_max: u64,
        /// Connections whose hold ended because they sent a segment again.
        hold_retrans: u64,
        /// ... because its window passed.
        hold_window: u64,
        /// ... because the time its echo of a timestamp told was not one
        /// (in the future, or more than a second back).
        hold_odd: u64,
        /// ... because a segment of it passed late (lost or reordered
        /// before the box).
        hold_late: u64,
        /// ... because the other side sent data on it.
        hold_data: u64,
    }
}

/// The descriptors of the maps, for the programs that measure
/// ([`super::hookgen::load`]).
#[derive(Debug, Clone, Copy)]
pub struct PacerFds<'a> {
    /// [`CONN_MAP`].
    pub conn: BorrowedFd<'a>,
    /// [`CTL_MAP`].
    pub ctl: BorrowedFd<'a>,
    /// [`FLY_MAP`].
    pub fly: BorrowedFd<'a>,
    /// [`STAT_MAP`].
    pub stat: BorrowedFd<'a>,
    /// [`ZEROS_MAP`].
    pub zeros: BorrowedFd<'a>,
}

/// What the daemon reads and writes in the maps ([`KernelMaps`]; in tests
/// [`FakeMaps`]). A call that fails says why; none panics.
pub trait PacerMaps: Send + Sync + std::fmt::Debug {
    /// The counters of the tunnel on the interface `ifindex`, summed over
    /// the CPUs and its lanes, with its sums in flight and of
    /// retransmissions ([`FlyLane`]); `None` until its first control.
    fn stat(&self, ifindex: u32) -> Result<Option<TunStat>, String>;

    /// Those of its lane `lane` alone (with lanes; lane 0 its own device);
    /// `None` until the lane is live in a control.
    fn lane_stat(&self, ifindex: u32, lane: u32) -> Result<Option<TunStat>, String>;

    /// What its programs keep besides the counters; `None` until its
    /// programs counted a frame (they make the entry).
    fn state(&self, ifindex: u32) -> Result<Option<TunState>, String>;

    /// The shared sums of each of its lanes ([`FlyLane`]; lane 0 that of a
    /// tunnel without lanes), all [`LANES_MAX`] blocks: a lane that went
    /// keeps what its connections left in its block, which the programs
    /// of fewer lanes no longer read. `None` until its programs counted a
    /// frame. (By default those of [`PacerMaps::lane_stat`], lane 0's else
    /// the tunnel's, without `retrans_tun`.)
    fn fly_lanes(&self, ifindex: u32) -> Result<Option<[FlyLane; LANES_MAX]>, String> {
        let Some(tunnel) = self.stat(ifindex)? else {
            return Ok(None);
        };
        let mut out = [FlyLane::default(); LANES_MAX];
        for (lane, fly) in (0u32..).zip(out.iter_mut()) {
            let st = match self.lane_stat(ifindex, lane)? {
                Some(st) => st,
                None if lane == 0 => tunnel,
                None => continue,
            };
            fly.inflight = st.inflight;
            fly.retrans_ctl = st.retrans_ctl;
        }
        Ok(Some(out))
    }

    /// What a tick reads of the tunnel on `ifindex` ([`TunRead`]): each of
    /// its entries once where the maps allow it (by default the calls
    /// above).
    fn read(&self, ifindex: u32) -> Result<TunRead, String> {
        let mut lanes = [None; LANES_MAX];
        for (lane, out) in (0u32..).zip(lanes.iter_mut()) {
            *out = self.lane_stat(ifindex, lane)?;
        }
        Ok(TunRead {
            stat: self.stat(ifindex)?,
            lanes,
            state: self.state(ifindex)?,
            fly: self.fly_lanes(ifindex)?,
        })
    }

    /// Sets what the programs of the tunnel on `ifindex` do: the whole
    /// value at once.
    fn set_ctl(&self, ifindex: u32, ctl: &TunCtl) -> Result<(), String>;

    /// The connections of every tunnel, read in batches (one system call
    /// for up to 1024; one that comes or goes meanwhile may be missing).
    fn conns(&self) -> Result<Vec<(ConnKey, Conn)>, String>;

    /// The interfaces with an entry in [`CTL_MAP`], [`FLY_MAP`] or
    /// [`STAT_MAP`].
    fn interfaces(&self) -> Result<BTreeSet<u32>, String>;

    /// Waits until no program reads a control written before
    /// ([`super::bpf::membarrier`]), once after the writes of a tick, so
    /// that the next write may reuse its element: whether it could
    /// (`false`: the kernel refuses, and a tick between two writes of a
    /// tunnel is all that keeps a program from a torn read).
    fn fence(&self) -> Result<bool, String>;

    /// Removes the entries of the interface `ifindex` from [`CTL_MAP`],
    /// [`FLY_MAP`] and [`STAT_MAP`] (it went, or is no tunnel any more;
    /// none there: no error). Its connections age out of [`CONN_MAP`].
    fn forget(&self, ifindex: u32) -> Result<(), String>;
}

/// What [`PacerMaps::read`] reads of a tunnel at once.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct TunRead {
    /// [`PacerMaps::stat`].
    pub stat: Option<TunStat>,
    /// [`PacerMaps::lane_stat`] of each lane.
    pub lanes: [Option<TunStat>; LANES_MAX],
    /// [`PacerMaps::state`].
    pub state: Option<TunState>,
    /// [`PacerMaps::fly_lanes`].
    pub fly: Option<[FlyLane; LANES_MAX]>,
}

/// The maps in the kernel.
#[derive(Debug)]
pub struct KernelMaps {
    conn: Map,
    ctl: Map,
    fly: Map,
    stat: Map,
    zeros: Map,
    /// The control of each tunnel: its own hash, as put into [`CTL_MAP`].
    ctls: Mutex<BTreeMap<u32, Map>>,
    /// The counters made in [`STAT_MAP`] (ifindex, lane): only the daemon
    /// makes and removes them.
    made: Mutex<BTreeSet<(u32, u32)>>,
    /// What a read of the counters takes: the bytes of every CPU, and them
    /// decoded (kept from read to read).
    scratch: Mutex<(Vec<u8>, Vec<TunStat>)>,
}

/// A tunnel's own hash of its control ([`CTL_INNER`]).
fn ctl_inner() -> Result<Map, String> {
    Map::hash(CTL_INNER, 4, TunCtl::SIZE as u32, 1)
}

impl KernelMaps {
    /// Makes the maps (empty; [`ZEROS_MAP`] all zero).
    pub fn create() -> Result<Self, String> {
        Ok(Self {
            conn: Map::lru_hash(
                CONN_MAP,
                ConnKey::SIZE as u32,
                Conn::SIZE as u32,
                CONN_MAP_SIZE,
            )?,
            ctl: Map::hash_of_maps(CTL_MAP, 4, &ctl_inner()?, TUN_MAP_SIZE)?,
            fly: Map::hash(FLY_MAP, 4, FLY_SIZE as u32, TUN_MAP_SIZE)?,
            stat: Map::percpu_hash_sparse(
                STAT_MAP,
                StatKey::SIZE as u32,
                STAT_VALUE as u32,
                STAT_MAP_SIZE,
            )?,
            zeros: Map::array(ZEROS_MAP, ZEROS_SIZE as u32, 1)?,
            ctls: Mutex::new(BTreeMap::new()),
            made: Mutex::new(BTreeSet::new()),
            scratch: Mutex::new((Vec::new(), Vec::new())),
        })
    }

    /// Their descriptors, for the programs.
    pub fn fds(&self) -> PacerFds<'_> {
        PacerFds {
            conn: self.conn.fd(),
            ctl: self.ctl.fd(),
            fly: self.fly.fd(),
            stat: self.stat.fd(),
            zeros: self.zeros.fd(),
        }
    }

    /// The value of [`FLY_MAP`] of the tunnel on `ifindex`.
    fn fly(&self, ifindex: u32) -> Result<Option<(TunState, [FlyLane; LANES_MAX])>, String> {
        read(&self.fly, FLY_MAP, ifindex, fly_of)
    }

    /// The counters of lane `lane` of the tunnel on `ifindex`, of every
    /// CPU, onto `cpus` (one read, into `bytes`): whether it has them.
    fn stat_cpus(
        &self,
        ifindex: u32,
        lane: u32,
        (bytes, cpus): &mut (Vec<u8>, Vec<TunStat>),
    ) -> Result<bool, String> {
        let fail = |e: String| format!("{STAT_MAP}, interface {ifindex}: {e}");
        let key = StatKey { ifindex, lane }.to_bytes();
        bytes.resize(self.stat.value_len(), 0);
        if !self.stat.lookup_into(&key, bytes).map_err(fail)? {
            return Ok(false);
        }
        // (Each CPU's value padded to 8 bytes, as the kernel copies it.)
        for cpu in bytes.chunks(STAT_VALUE.next_multiple_of(8)) {
            cpus.push(TunStat::from_bytes(&cpu[..TunStat::SIZE]).map_err(fail)?);
        }
        Ok(true)
    }

    /// Makes the counters of lane `lane` of the tunnel on `ifindex` (zero
    /// on every CPU) where it has none (once: then they are known).
    fn make_stat(&self, ifindex: u32, lane: u32) -> Result<(), String> {
        if self.made().contains(&(ifindex, lane)) {
            return Ok(());
        }
        let key = StatKey { ifindex, lane }.to_bytes();
        self.stat
            .insert(&key, &vec![0u8; self.stat.value_len()])
            .map_err(|e| format!("{STAT_MAP}, interface {ifindex}: {e}"))?;
        self.made().insert((ifindex, lane));
        Ok(())
    }

    /// The counters made.
    fn made(&self) -> MutexGuard<'_, BTreeSet<(u32, u32)>> {
        self.made.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The lanes of the tunnel on `ifindex` whose counters were made, the
    /// lowest first.
    fn lanes_made(&self, ifindex: u32) -> Vec<u32> {
        self.made()
            .range((ifindex, 0)..(ifindex, LANES_MAX as u32))
            .map(|(_, lane)| *lane)
            .collect()
    }

    /// What a read of the counters takes.
    fn scratch(&self) -> MutexGuard<'_, (Vec<u8>, Vec<TunStat>)> {
        self.scratch.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The controls of the tunnels.
    fn ctls(&self) -> MutexGuard<'_, BTreeMap<u32, Map>> {
        self.ctls.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The value of `ifindex` in the map `map` (named `name`), decoded.
fn read<T>(
    map: &Map,
    name: &str,
    ifindex: u32,
    decode: fn(&[u8]) -> Result<T, String>,
) -> Result<Option<T>, String> {
    let fail = |e: String| format!("{name}, interface {ifindex}: {e}");
    match map.lookup(&ifindex.to_ne_bytes()).map_err(fail)? {
        Some(bytes) => decode(&bytes).map(Some).map_err(fail),
        None => Ok(None),
    }
}

/// The ifindex of a key of a map by tunnel.
fn ifindex_of(key: &[u8]) -> Result<u32, String> {
    let bytes: [u8; 4] = key
        .try_into()
        .map_err(|_| format!("a key of {} bytes for a tunnel", key.len()))?;
    Ok(u32::from_ne_bytes(bytes))
}

/// The counters of a tunnel from those of its lanes, of every CPU (`cpus`,
/// lane 0's among them), with its sums in flight and of retransmissions
/// (`fly`).
fn tunnel_stat(cpus: &[TunStat], fly: Option<&[FlyLane; LANES_MAX]>) -> TunStat {
    let mut stat = sum_stat(cpus);
    for lane in fly.into_iter().flatten() {
        stat.inflight = stat.inflight.wrapping_add(lane.inflight);
        stat.retrans_ctl = stat.retrans_ctl.wrapping_add(lane.retrans_ctl);
    }
    stat
}

/// The counters of lane `lane` of a tunnel, of every CPU (`cpus`), with its
/// sums in flight and of retransmissions (`fly`).
fn lane_stat(cpus: &[TunStat], fly: Option<&[FlyLane; LANES_MAX]>, lane: usize) -> TunStat {
    let mut stat = sum_stat(cpus);
    if let Some(fly) = fly.and_then(|f| f.get(lane)) {
        stat.inflight = fly.inflight;
        stat.retrans_ctl = fly.retrans_ctl;
    }
    stat
}

impl PacerMaps for KernelMaps {
    fn stat(&self, ifindex: u32) -> Result<Option<TunStat>, String> {
        let mut scratch = self.scratch();
        scratch.1.clear();
        if !self.stat_cpus(ifindex, 0, &mut scratch)? {
            return Ok(None);
        }
        for lane in self.lanes_made(ifindex).into_iter().filter(|l| *l > 0) {
            self.stat_cpus(ifindex, lane, &mut scratch)?;
        }
        let fly = self.fly(ifindex)?;
        Ok(Some(tunnel_stat(&scratch.1, fly.as_ref().map(|(_, l)| l))))
    }

    fn lane_stat(&self, ifindex: u32, lane: u32) -> Result<Option<TunStat>, String> {
        let mut scratch = self.scratch();
        scratch.1.clear();
        if !self.stat_cpus(ifindex, lane, &mut scratch)? {
            return Ok(None);
        }
        let fly = self.fly(ifindex)?;
        let fly = fly.as_ref().map(|(_, l)| l);
        Ok(Some(lane_stat(&scratch.1, fly, lane as usize)))
    }

    /// One read of the counters of each lane that has some and one of the
    /// shared sums.
    fn read(&self, ifindex: u32) -> Result<TunRead, String> {
        let mut scratch = self.scratch();
        scratch.1.clear();
        let mut at: [Option<std::ops::Range<usize>>; LANES_MAX] = Default::default();
        for lane in self.lanes_made(ifindex) {
            let from = scratch.1.len();
            if self.stat_cpus(ifindex, lane, &mut scratch)?
                && let Some(at) = at.get_mut(lane as usize)
            {
                *at = Some(from..scratch.1.len());
            }
        }
        let fly = self.fly(ifindex)?;
        let lanes = fly.as_ref().map(|(_, l)| l);
        let cpus = &scratch.1;
        let mut out = TunRead {
            stat: at[0].is_some().then(|| tunnel_stat(cpus, lanes)),
            state: fly.as_ref().map(|(s, _)| *s),
            fly: lanes.copied(),
            ..TunRead::default()
        };
        for (lane, (at, out)) in at.iter().zip(out.lanes.iter_mut()).enumerate() {
            *out = at.clone().map(|r| lane_stat(&cpus[r], lanes, lane));
        }
        Ok(out)
    }

    fn state(&self, ifindex: u32) -> Result<Option<TunState>, String> {
        Ok(self.fly(ifindex)?.map(|(state, _)| state))
    }

    fn fly_lanes(&self, ifindex: u32) -> Result<Option<[FlyLane; LANES_MAX]>, String> {
        Ok(self.fly(ifindex)?.map(|(_, lanes)| lanes))
    }

    fn set_ctl(&self, ifindex: u32, ctl: &TunCtl) -> Result<(), String> {
        let fail = |e: String| format!("{CTL_MAP}, interface {ifindex}: {e}");
        let key = ifindex.to_ne_bytes();
        // The counters of the lanes that are live (those of lane 0 come
        // with the first control).
        for lane in 1..LANES_MAX as u32 {
            if ctl.lane_live & (1 << lane) != 0 {
                self.make_stat(ifindex, lane)?;
            }
        }
        let mut ctls = self.ctls();
        if let Some(inner) = ctls.get(&ifindex) {
            return inner
                .update(&0u32.to_ne_bytes(), &ctl.to_bytes())
                .map_err(fail);
        }
        // A tunnel's first control: its counters, then its own hash,
        // filled before the programs can find it, put in once (an entry of
        // the outer map is never replaced: a program may hold the inner map
        // it found).
        self.make_stat(ifindex, 0)?;
        let inner = ctl_inner().map_err(fail)?;
        inner
            .update(&0u32.to_ne_bytes(), &ctl.to_bytes())
            .map_err(fail)?;
        self.ctl.delete(&key).map_err(fail)?;
        self.ctl.insert_map(&key, &inner).map_err(fail)?;
        ctls.insert(ifindex, inner);
        Ok(())
    }

    fn fence(&self) -> Result<bool, String> {
        super::bpf::membarrier()
    }

    fn conns(&self) -> Result<Vec<(ConnKey, Conn)>, String> {
        let fail = |e: String| format!("{CONN_MAP}: {e}");
        self.conn
            .lookup_batch()
            .map_err(fail)?
            .iter()
            .map(|(key, value)| Ok((ConnKey::from_bytes(key)?, Conn::from_bytes(value)?)))
            .collect::<Result<Vec<_>, String>>()
            .map_err(fail)
    }

    fn interfaces(&self) -> Result<BTreeSet<u32>, String> {
        let mut out: BTreeSet<u32> = self.ctls().keys().copied().collect();
        let fail = |e: String| format!("{FLY_MAP}: {e}");
        for (key, _) in self.fly.lookup_batch().map_err(fail)? {
            out.insert(ifindex_of(&key).map_err(fail)?);
        }
        let fail = |e: String| format!("{STAT_MAP}: {e}");
        for key in self.stat.keys().map_err(fail)? {
            out.insert(StatKey::from_bytes(&key).map_err(fail)?.ifindex);
        }
        Ok(out)
    }

    fn forget(&self, ifindex: u32) -> Result<(), String> {
        // (The kernel frees the inner map once no program holds it.)
        self.ctl
            .delete(&ifindex.to_ne_bytes())
            .map_err(|e| format!("{CTL_MAP}, interface {ifindex}: {e}"))?;
        self.ctls().remove(&ifindex);
        self.fly
            .delete(&ifindex.to_ne_bytes())
            .map_err(|e| format!("{FLY_MAP}, interface {ifindex}: {e}"))?;
        for lane in 0..LANES_MAX as u32 {
            self.made().remove(&(ifindex, lane));
            self.stat
                .delete(&StatKey { ifindex, lane }.to_bytes())
                .map_err(|e| format!("{STAT_MAP}, interface {ifindex}: {e}"))?;
        }
        Ok(())
    }
}

#[cfg(test)]
impl KernelMaps {
    /// Takes the entry of a connection out of [`CONN_MAP`], as an eviction
    /// from the LRU hash does (the tests of the programs).
    pub(super) fn evict(&self, key: &ConnKey) -> Result<(), String> {
        self.conn.delete(&key.to_bytes())
    }
}

/// The maps of this process: made by the first call (the daemon's start)
/// and kept until it ends; where that failed (no BPF, too little locked
/// memory), why, for the rest of the run.
pub fn kernel_maps() -> Result<Arc<KernelMaps>, String> {
    static MAPS: OnceLock<Result<Arc<KernelMaps>, String>> = OnceLock::new();
    MAPS.get_or_init(|| KernelMaps::create().map(Arc::new))
        .clone()
}

/// The time the programs read (`bpf_ktime_get_ns`: `CLOCK_MONOTONIC` in
/// ns), for [`TunCtl::lease_ns`] and [`TunCtl::off_ns`].
pub fn monotonic_ns() -> u64 {
    super::netlink_tc::monotonic_ns()
}

/// How a note of [`missing`] starts where this process has no maps for the
/// measuring ([`kernel_maps`] failed): the programs of the tunnels are in
/// place without its blocks.
pub const NO_MAPS: &str = "no maps for the measuring";

/// Why the programs of a tunnel measure nothing, by the name of its
/// interface: the kernel refused them with the blocks of the pacer (they
/// run without them), or there are no maps. Set by every round of a
/// reconcile, read by the status.
static MISSING: Mutex<BTreeMap<String, String>> = Mutex::new(BTreeMap::new());

/// [`MISSING`]: why the programs of a tunnel measure nothing, by the name
/// of its interface (a tunnel not named here has the blocks).
pub fn missing() -> BTreeMap<String, String> {
    MISSING
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

/// Sets [`MISSING`]: all tunnels whose programs are without the blocks of
/// the pacer, and why.
pub fn set_missing(notes: BTreeMap<String, String>) {
    *MISSING.lock().unwrap_or_else(PoisonError::into_inner) = notes;
}

/// The maps in memory, for the tests of the daemon. A test puts in what
/// the programs would have counted ([`FakeMaps::put_stat`],
/// [`FakeMaps::put_state`], [`FakeMaps::put_conn`]) and reads back what the
/// daemon wrote ([`FakeMaps::ctl`], [`FakeMaps::ctl_writes`]);
/// [`FakeMaps::fail`] makes every call fail until it is called with `None`.
/// The values pass through their bytes, as in the kernel.
#[derive(Debug, Default)]
pub struct FakeMaps {
    inner: Mutex<Fake>,
}

/// The entries of [`FakeMaps`], as bytes.
#[derive(Debug, Default)]
struct Fake {
    ctl: BTreeMap<u32, Vec<u8>>,
    state: BTreeMap<u32, Vec<u8>>,
    stat: BTreeMap<u32, Vec<u8>>,
    lane_stat: BTreeMap<(u32, u32), Vec<u8>>,
    conn: BTreeMap<Vec<u8>, Vec<u8>>,
    ctl_writes: u64,
    /// The fences, and the writes of the control before the last one.
    fences: u64,
    fenced_writes: u64,
    failing: Option<String>,
}

impl FakeMaps {
    fn lock(&self) -> MutexGuard<'_, Fake> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The entries, unless the calls fail ([`FakeMaps::fail`]).
    fn ok(&self) -> Result<MutexGuard<'_, Fake>, String> {
        let fake = self.lock();
        match &fake.failing {
            Some(why) => Err(why.clone()),
            None => Ok(fake),
        }
    }

    /// The counters of the tunnel on `ifindex` are `stat`.
    pub fn put_stat(&self, ifindex: u32, stat: &TunStat) {
        self.lock().stat.insert(ifindex, stat.to_bytes());
    }

    /// The counters of its lane `lane` are `stat` (what
    /// [`PacerMaps::lane_stat`] gives; [`PacerMaps::stat`] stays what
    /// [`FakeMaps::put_stat`] put).
    pub fn put_lane_stat(&self, ifindex: u32, lane: u32, stat: &TunStat) {
        self.lock()
            .lane_stat
            .insert((ifindex, lane), stat.to_bytes());
    }

    /// Its state is `state`.
    pub fn put_state(&self, ifindex: u32, state: &TunState) {
        self.lock().state.insert(ifindex, state.to_bytes());
    }

    /// The connection of `key` is `conn`.
    pub fn put_conn(&self, key: &ConnKey, conn: &Conn) {
        self.lock().conn.insert(key.to_bytes(), conn.to_bytes());
    }

    /// The connection of `key` goes (an eviction).
    pub fn evict(&self, key: &ConnKey) {
        self.lock().conn.remove(&key.to_bytes());
    }

    /// What the daemon wrote last for the tunnel on `ifindex`.
    pub fn ctl(&self, ifindex: u32) -> Option<TunCtl> {
        let fake = self.lock();
        fake.ctl
            .get(&ifindex)
            .and_then(|b| TunCtl::from_bytes(b).ok())
    }

    /// How often the daemon wrote into [`CTL_MAP`].
    pub fn ctl_writes(&self) -> u64 {
        self.lock().ctl_writes
    }

    /// How often the daemon fenced ([`PacerMaps::fence`]), and how many
    /// writes of the control came before its last fence.
    pub fn fences(&self) -> (u64, u64) {
        let fake = self.lock();
        (fake.fences, fake.fenced_writes)
    }

    /// Every call fails with `why` from now on (`None`: none does).
    pub fn fail(&self, why: Option<&str>) {
        self.lock().failing = why.map(str::to_string);
    }
}

impl PacerMaps for FakeMaps {
    fn stat(&self, ifindex: u32) -> Result<Option<TunStat>, String> {
        let fake = self.ok()?;
        fake.stat
            .get(&ifindex)
            .map(Vec::as_slice)
            .map(TunStat::from_bytes)
            .transpose()
    }

    fn lane_stat(&self, ifindex: u32, lane: u32) -> Result<Option<TunStat>, String> {
        let fake = self.ok()?;
        fake.lane_stat
            .get(&(ifindex, lane))
            .map(Vec::as_slice)
            .map(TunStat::from_bytes)
            .transpose()
    }

    fn state(&self, ifindex: u32) -> Result<Option<TunState>, String> {
        let fake = self.ok()?;
        fake.state
            .get(&ifindex)
            .map(Vec::as_slice)
            .map(TunState::from_bytes)
            .transpose()
    }

    fn set_ctl(&self, ifindex: u32, ctl: &TunCtl) -> Result<(), String> {
        let mut fake = self.ok()?;
        fake.ctl.insert(ifindex, ctl.to_bytes());
        fake.ctl_writes += 1;
        Ok(())
    }

    fn conns(&self) -> Result<Vec<(ConnKey, Conn)>, String> {
        let fake = self.ok()?;
        fake.conn
            .iter()
            .map(|(key, value)| Ok((ConnKey::from_bytes(key)?, Conn::from_bytes(value)?)))
            .collect()
    }

    fn fence(&self) -> Result<bool, String> {
        let mut fake = self.ok()?;
        fake.fences += 1;
        fake.fenced_writes = fake.ctl_writes;
        Ok(true)
    }

    fn interfaces(&self) -> Result<BTreeSet<u32>, String> {
        let fake = self.ok()?;
        Ok(fake
            .ctl
            .keys()
            .chain(fake.state.keys())
            .chain(fake.stat.keys())
            .copied()
            .collect())
    }

    fn forget(&self, ifindex: u32) -> Result<(), String> {
        let mut fake = self.ok()?;
        fake.ctl.remove(&ifindex);
        fake.state.remove(&ifindex);
        fake.stat.remove(&ifindex);
        fake.lane_stat.retain(|(i, _), _| *i != ifindex);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// "name@offset:size" of every field, in their order.
    fn fields(layout: &[(&str, usize, usize)]) -> String {
        layout
            .iter()
            .map(|(name, at, size)| format!("{name}@{at}:{size}"))
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// The bytes 0, 1, 2 ... (each field its own value).
    fn ramp(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 256) as u8).collect()
    }

    fn u32_at(bytes: &[u8], at: usize) -> u32 {
        u32::from_ne_bytes(bytes[at..at + 4].try_into().unwrap())
    }

    fn u64_at(bytes: &[u8], at: usize) -> u64 {
        u64::from_ne_bytes(bytes[at..at + 8].try_into().unwrap())
    }

    #[test]
    fn conn_key_layout() {
        // rwlayout.py: KEY = "<IH2s2sH16s16s".
        assert_eq!(ConnKey::SIZE, 44);
        assert_eq!(
            fields(&ConnKey::layout()),
            "ifindex@0:4 vid@4:2 lport@6:2 rport@8:2 pad@10:2 laddr@12:16 raddr@28:16"
        );
        let local: SocketAddr = "10.0.0.1:40100".parse().unwrap();
        let remote: SocketAddr = "198.51.100.2:5201".parse().unwrap();
        let key = ConnKey::new(7, 30, local, remote);
        let b = key.to_bytes();
        assert_eq!(u32_at(&b, 0), 7);
        assert_eq!(u16::from_ne_bytes([b[4], b[5]]), 30);
        assert_eq!(b[6..8], 40100u16.to_be_bytes());
        assert_eq!(b[8..10], 5201u16.to_be_bytes());
        assert_eq!(b[10..12], [0, 0]);
        assert_eq!(
            b[12..28],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 0, 1]
        );
        assert_eq!(b[40..44], [198, 51, 100, 2]);
        let back = ConnKey::from_bytes(&b).unwrap();
        assert_eq!((back.local(), back.remote()), (local, remote));
        let v6: SocketAddr = "[2001:db8::7]:443".parse().unwrap();
        let key = ConnKey::new(7, 0, v6, remote);
        assert_eq!(
            key.to_bytes()[12..28],
            "2001:db8::7".parse::<Ipv6Addr>().unwrap().octets()
        );
        assert_eq!(key.local(), v6);
        assert!(ConnKey::from_bytes(&b[..43]).is_err());
    }

    #[test]
    fn conn_layout() {
        // rwlayout.py: CONN = "<5Q25I2H8B" over CONN_FIELDS, then the lane
        // part (lane, bound) and the hold of the ACKs.
        assert_eq!(Conn::SIZE, 176);
        assert_eq!(
            fields(&Conn::layout()),
            "t_last@0:8 rtt_mark@8:8 last_ns@16:8 lim_ns@24:8 delivered@32:8 \
             snd_nxt@40:4 snd_una@44:4 m@48:4 sack_hi@52:4 re_adv@56:4 cap@60:4 \
             round_end@64:4 round_no@68:4 lim_round@72:4 max_in@76:4 last_max_in@80:4 \
             bulk_epoch@84:4 last_raw@88:4 credit@92:4 retrans@96:4 isn@100:4 \
             syn_win@104:4 hole_lo0@108:4 hole_lo1@112:4 hole_hi0@116:4 hole_hi1@120:4 \
             gen_seen@124:4 gen_nxt@128:4 ns_per_kib@132:4 act_epoch@136:4 \
             mss@140:2 mss_in@142:2 hs_out@144:1 hs_in@145:1 rshift@146:1 state@147:1 \
             flags@148:1 holes@149:1 at_cap@150:1 lim_streak@151:1 lane@152:1 bound@153:1 \
             hold_ts@154:1 hold_end@155:1 hold_t0@156:4 ts_off@160:8 hold_last@168:8"
        );
        let b = ramp(Conn::SIZE);
        let c = Conn::from_bytes(&b).unwrap();
        assert_eq!(c.t_last, u64_at(&b, 0));
        assert_eq!(c.snd_nxt, u32_at(&b, 40));
        assert_eq!(c.act_epoch, u32_at(&b, 136));
        assert_eq!(c.mss_in, u16::from_ne_bytes([142, 143]));
        assert_eq!((c.hs_out, c.lim_streak), (144, 151));
        assert_eq!((c.hold_ts, c.hold_end), (154, 155));
        assert_eq!(c.ts_off.cast_unsigned(), u64_at(&b, 160));
        assert_eq!(c.hold_last, u64_at(&b, 168));
        assert_eq!(c.to_bytes(), b);
    }

    #[test]
    fn in_flight_counts_live_connections_only() {
        let c = Conn {
            snd_nxt: 5,
            m: u32::MAX - 2,
            ..Conn::default()
        };
        // Across the wrap of the sequence numbers.
        assert_eq!(c.in_flight(), 8);
        let done = Conn {
            state: ST_DONE,
            ..c
        };
        assert_eq!(done.in_flight(), 0);
        // m ahead of snd_nxt (an ACK of data the box never saw).
        let ahead = Conn {
            snd_nxt: 100,
            m: 200,
            ..Conn::default()
        };
        assert_eq!(ahead.in_flight(), 0);
    }

    #[test]
    fn tun_ctl_layout() {
        // rwlayout.py: CTL = "<QQqQQQ20I" over CTL_FIELDS, then the lane
        // part.
        assert_eq!(TunCtl::SIZE, 544);
        assert_eq!(
            fields(&TunCtl::layout()),
            "lease_ns@0:8 off_ns@8:8 bias@16:8 retrans_at_gen@24:8 cap_k@32:8 ramp_k@40:8 \
             flags@48:4 generation@52:4 phase@56:4 epoch@60:4 allow@64:4 fair@68:4 grow_k@72:4 \
             head@76:4 slack@80:4 floor@84:4 init_cap@88:4 cut_segs@92:4 h_cut@96:4 \
             bhat_npk@100:4 free_npk@104:4 line_npk@108:4 lead_max@112:4 lead_ramp@116:4 \
             hold@120:4 own_iif@124:4 lanes@128:384 lane_live@512:4 reserved@516:28"
        );
        assert_eq!(
            fields(&CtlLane::layout()),
            "bias@0:8 allow@8:4 fair@12:4 npk@16:4 pad@20:4"
        );
        let mut ctl = TunCtl {
            lease_ns: 3_000_000_000,
            bias: -1448,
            flags: CF_MEASURE,
            epoch: 41,
            own_iif: 9,
            lane_live: 0b1011,
            ..TunCtl::default()
        };
        ctl.lanes[1] = CtlLane {
            bias: -7,
            allow: 2,
            ..CtlLane::default()
        };
        ctl.lanes[3].npk = 4;
        ctl.lanes[LANES_MAX - 1].fair = 6;
        let b = ctl.to_bytes();
        assert_eq!(u64_at(&b, 0), 3_000_000_000);
        assert_eq!(i64::from_ne_bytes(b[16..24].try_into().unwrap()), -1448);
        assert_eq!(u32_at(&b, 48), CF_MEASURE);
        assert_eq!(u32_at(&b, 60), 41);
        assert_eq!(u32_at(&b, 124), 9);
        assert_eq!(i64::from_ne_bytes(b[152..160].try_into().unwrap()), -7);
        assert_eq!((u32_at(&b, 160), u32_at(&b, 128 + 72 + 16)), (2, 4));
        assert_eq!(u32_at(&b, 128 + 15 * 24 + 12), 6);
        assert_eq!(u32_at(&b, 512), 0b1011);
        assert_eq!(TunCtl::from_bytes(&b).unwrap(), ctl);
    }

    #[test]
    fn tun_state_layout() {
        // rwlayout.py: STATE = "<5Q" over STATE_FIELDS.
        assert_eq!(TunState::SIZE, 40);
        assert_eq!(
            fields(&TunState::layout()),
            "t_hi@0:8 cut@8:8 cut_inflight@16:8 cut_ns@24:8 cut_retrans@32:8"
        );
        let b = ramp(TunState::SIZE);
        let s = TunState::from_bytes(&b).unwrap();
        assert_eq!((s.cut, s.cut_retrans), (u64_at(&b, 8), u64_at(&b, 32)));
        assert_eq!(s.to_bytes(), b);
    }

    #[test]
    fn tun_stat_layout() {
        // rwlayout.py: STAT = "<q44Q" over STAT_FIELDS: 45 fields of 8 bytes,
        // then lim_acks_t and the counters of the hold of the ACKs.
        assert_eq!(TunStat::SIZE, 432);
        let names = "inflight delivered sent sent_segs retrans_segs retrans_ctl late_segs \
             dsack_segs dsack_ctl hole_full own_bytes fwd_bytes nontcp_bytes paceonly_bytes \
             paceonly_new unk_acks acks rewritten lim_acks capped sk_fwd seterr lead_sum \
             lead_b0 lead_b1 lead_b2 lead_b3 lead_b4 lead_b5 rtt_sum rtt_cnt fsum fcnt bulk \
             act act_own ep0 ep1 rtt_min0 rtt_min1 rtt_max0 rtt_max1 fmax0 fmax1 stale \
             lim_acks_t hold_acks hold_us hold_max hold_retrans hold_window hold_odd \
             hold_late hold_data";
        let want: Vec<String> = names
            .split_whitespace()
            .enumerate()
            .map(|(i, name)| format!("{name}@{}:8", i * 8))
            .collect();
        assert_eq!(fields(&TunStat::layout()), want.join(" "));
        let b = ramp(TunStat::SIZE);
        let s = TunStat::from_bytes(&b).unwrap();
        assert_eq!(s.nontcp_bytes, u64_at(&b, 96));
        assert_eq!(s.rtt_cnt, u64_at(&b, 240));
        assert_eq!(s.stale, u64_at(&b, 352));
        assert_eq!(s.to_bytes(), b);
        // The signed fields: their bits as they are.
        let neg = TunStat {
            inflight: -3,
            fmax1: -1,
            ..TunStat::default()
        };
        let b = neg.to_bytes();
        assert_eq!(u64_at(&b, 0), (-3i64).cast_unsigned());
        assert_eq!(u64_at(&b, 344), u64::MAX);
        assert_eq!(TunStat::from_bytes(&b).unwrap(), neg);
    }

    #[test]
    fn fly_layout() {
        assert_eq!(FlyLane::SIZE, 24);
        assert_eq!(
            fields(&FlyLane::layout()),
            "inflight@0:8 retrans_ctl@8:8 retrans_tun@16:8"
        );
        assert_eq!(fields(&StatKey::layout()), "ifindex@0:4 lane@4:4");
        const { assert!(TunState::SIZE <= FLY_BLOCK && FlyLane::SIZE <= FLY_BLOCK) };
        assert_eq!((FLY_SIZE, ZEROS_SIZE), (2176, 2176));
        let mut b = vec![0u8; FLY_SIZE];
        b[8..16].copy_from_slice(&7u64.to_ne_bytes());
        b[FLY_BLOCK..FLY_BLOCK + 8].copy_from_slice(&(-5i64).to_ne_bytes());
        b[3 * FLY_BLOCK + 8..3 * FLY_BLOCK + 16].copy_from_slice(&9u64.to_ne_bytes());
        let (state, lanes) = fly_of(&b).unwrap();
        assert_eq!(state.cut, 7);
        assert_eq!(lanes[0].inflight, -5);
        assert_eq!(lanes[2].retrans_ctl, 9);
        assert!(fly_of(&b[1..]).is_err());
    }

    /// The counters of every CPU make those of the tunnel: the counts
    /// summed (wrapping), each slot of the epoch from the CPUs with its
    /// latest epoch.
    #[test]
    fn the_copies_of_the_cpus_sum_to_the_counters_of_the_tunnel() {
        let a = TunStat {
            acks: 3,
            sent: u64::MAX,
            ep0: 10,
            rtt_min0: 50,
            rtt_max0: 70,
            fmax0: 1000,
            ep1: 9,
            rtt_min1: 1,
            rtt_max1: 900,
            fmax1: 5,
            ..TunStat::default()
        };
        let b = TunStat {
            acks: 4,
            sent: 2,
            ep0: 10,
            rtt_min0: 40,
            rtt_max0: 60,
            fmax0: 2000,
            ep1: 11,
            rtt_min1: 30,
            rtt_max1: 31,
            fmax1: -3,
            ..TunStat::default()
        };
        // A CPU that never counted: zeros (epoch 0), left out of both slots.
        let idle = TunStat::default();
        let s = sum_stat(&[a, idle, b]);
        assert_eq!((s.acks, s.sent), (7, 1));
        assert_eq!((s.ep0, s.rtt_min0, s.rtt_max0, s.fmax0), (10, 40, 70, 2000));
        assert_eq!((s.ep1, s.rtt_min1, s.rtt_max1, s.fmax1), (11, 30, 31, -3));
        assert_eq!(sum_stat(&[a]), a);
        assert_eq!(sum_stat(&[]), TunStat::default());
    }

    /// The tests that need a real kernel (see the tests of
    /// [`crate::sys::frag`]).
    mod in_kernel {
        use std::os::fd::AsRawFd;
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

        use super::*;
        use crate::sys::bpf::*;

        /// A program that reads the whole control of the tunnel of its frame
        /// (the loopback interface of a test run) as the pacer's gate finds
        /// it (`outer`: in the tunnel's own hash in [`CTL_MAP`]; else in a
        /// plain hash by ifindex, the layout before) and adds 1 to the
        /// counter at key 0 where its 16 words are not all alike (the writer
        /// writes each value with all its words equal).
        fn reader(outer: bool, ctl: &Map, count: &Map) -> std::os::fd::OwnedFd {
            let mut a = Asm::default();
            let done = a.label();
            let torn = a.label();
            a.mov(R6, R1);
            a.ldx(Size::W, R2, R6, SKB_IFINDEX);
            a.stx(Size::DW, R10, -8, R2);
            a.ld_map_fd(R1, MAP_TUN_CTL);
            a.mov(R2, R10);
            a.alui(ADD, R2, -8);
            a.call(MAP_LOOKUP_ELEM);
            a.jmpi(JEQ, R0, 0, done);
            if outer {
                a.mov(R1, R0);
                a.mov(R2, R10);
                a.alui(ADD, R2, -4);
                a.call(MAP_LOOKUP_ELEM);
                a.jmpi(JEQ, R0, 0, done);
            }
            a.ldx(Size::DW, R7, R0, 0);
            for w in 1..16 {
                a.ldx(Size::DW, R8, R0, w * 8);
                a.jmp(JNE, R7, R8, torn);
            }
            a.ja(done);
            a.bind(torn);
            a.sti(Size::DW, R10, -16, 0);
            a.ld_map_fd(R1, MAP_COUNT);
            a.mov(R2, R10);
            a.alui(ADD, R2, -16);
            a.call(MAP_LOOKUP_ELEM);
            a.jmpi(JEQ, R0, 0, done);
            a.movi(R1, 1);
            a.atomic_add(Size::DW, R0, 0, R1);
            a.bind(done);
            a.movi(R0, TC_ACT_UNSPEC);
            a.exit();
            let mut insns = a.finish().unwrap();
            set_maps(
                &mut insns,
                &[
                    (MAP_TUN_CTL, ctl.fd().as_raw_fd()),
                    (MAP_COUNT, count.fd().as_raw_fd()),
                ],
            )
            .unwrap();
            load_program(&insns, "wl_k6").unwrap()
        }

        /// A control whose words are all `n` (the reader compares the first
        /// 16).
        fn uniform(n: u64) -> Vec<u8> {
            (0..TunCtl::SIZE / 8)
                .flat_map(|_| n.to_ne_bytes())
                .collect()
        }

        /// Four threads read the control of tunnel A (the loopback
        /// interface) in test runs while the writer updates A and another
        /// tunnel B alternately as fast as it can, as the daemon's tick
        /// writes every tunnel: how many reads were torn. `outer`: the
        /// per-tunnel hashes and a fence per round, as the daemon does now.
        fn torn_reads(outer: bool, secs: f64) -> (u64, u64) {
            let count = Map::array("wl_k6_count", 8, 1).unwrap();
            let maps = KernelMaps::create().unwrap();
            let plain = Map::hash("wl_k6_ctl", 4, TunCtl::SIZE as u32, 4).unwrap();
            let ctl = if outer { &maps.ctl } else { &plain };
            let (a, b) = (1u32, 2u32);
            let write = |ifindex: u32, n: u64| {
                if outer {
                    let ctl = TunCtl::from_bytes(&uniform(n)).unwrap();
                    maps.set_ctl(ifindex, &ctl).unwrap();
                } else {
                    plain.update(&ifindex.to_ne_bytes(), &uniform(n)).unwrap();
                }
            };
            write(a, 1);
            write(b, 1);
            let prog = reader(outer, ctl, &count);
            let stop = AtomicBool::new(false);
            let runs = AtomicU64::new(0);
            std::thread::scope(|scope| {
                for _ in 0..4 {
                    scope.spawn(|| {
                        while !stop.load(Ordering::Relaxed) {
                            test_run_repeat(&prog, &[0u8; 64], 0, 10_000).unwrap();
                            runs.fetch_add(10_000, Ordering::Relaxed);
                        }
                    });
                }
                let start = std::time::Instant::now();
                let mut n = 2;
                while start.elapsed().as_secs_f64() < secs {
                    write(a, n);
                    write(b, n);
                    if outer {
                        maps.fence().unwrap();
                    }
                    n += 1;
                }
                stop.store(true, Ordering::Relaxed);
            });
            let torn = count
                .lookup(&0u32.to_ne_bytes())
                .unwrap()
                .map_or(0, |v| u64::from_ne_bytes(v[..8].try_into().unwrap()));
            (torn, runs.load(Ordering::Relaxed))
        }

        /// No program reads a torn control: each tunnel's control is a hash
        /// of its own, written once per round and fenced. The layout before
        /// (one hash for all tunnels, no fence) is run too, for the record:
        /// there the update of B reuses the element of A that a program may
        /// still read.
        #[test]
        #[ignore = "needs CAP_BPF; run by scripts/kernel-tests.sh"]
        fn no_program_reads_a_torn_control() {
            let (before, runs) = torn_reads(false, 2.0);
            eprintln!("one hash, no fence: {before} torn reads of {runs}");
            let (after, runs) = torn_reads(true, 4.0);
            eprintln!("a hash per tunnel, fenced: {after} torn reads of {runs}");
            assert!(runs > 1_000_000, "{runs} runs");
            assert_eq!(after, 0, "{after} torn reads of {runs}");
            assert!(maps_fence_works(), "membarrier refused");
        }

        /// The fence waits on this kernel (membarrier is allowed).
        fn maps_fence_works() -> bool {
            membarrier().unwrap()
        }
    }
}
