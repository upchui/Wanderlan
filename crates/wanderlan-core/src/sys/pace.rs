//! The pacer of the tunnels, in eBPF: the block of the data that leaves
//! into a tunnel ([`emit`]), and what it shares with the block of the ACKs
//! that come back ([`super::win`]).
//!
//! The blocks follow the TCP connections through the tunnel, one entry per
//! connection in [`super::pacer::CONN_MAP`] (the key: the tunnel, the VLAN,
//! the local end, behind this box, and the remote one), and add what they
//! see to the counters of the tunnel in [`super::pacer::STAT_MAP`] (each
//! CPU its own copy; what all CPUs need now in [`super::pacer::FLY_MAP`]): the
//! bytes in flight (what left less what left the network, by the ACKs and
//! their SACK blocks), what was delivered, sent and sent again, what was
//! lost or reordered before the box (first seen after a gap), what the
//! receiver reported twice (D-SACK), the round-trip times (one timed
//! segment per connection at a time, Karn) and per ACK the tunnel's in
//! flight. The daemon reads them ([`super::pacer`]). It is the controller
//! of the prototype (`rwnd.bpf.c`), ported as it is: its accounting, the
//! departure times of the data ([`departure`]), the windows of the ACKs
//! ([`super::win`]) and the cut of the probe ([`cut`]).
//!
//! Only while the daemon asks for it: the control of the tunnel (its own
//! hash in [`super::pacer::CTL_MAP`]) with [`CF_MEASURE`] or [`CF_ON`],
//! its lease not over, or while the departure times written before drain
//! ([`CF_PACE`], [`gate`]). Without it a frame costs two lookups. A frame
//! that is no TCP by its first bytes passes no gate ([`not_tcp`]): on the
//! way out its bytes count where the tunnel has counters, on the way in
//! it passes. The
//! counters of a tunnel are made by the daemon, its shared sums from the
//! zeros of [`super::pacer::ZEROS_MAP`] by its first frame, the entry of a
//! connection likewise by its SYN (either way), or by its first data where
//! the box did not see it open (made mid-stream, [`CN_PACEONLY`]). A
//! connection counts once both sides of its handshake passed (or made
//! mid-stream) until a RST, or until its FIN was acked; what it had in
//! flight then leaves the sum ([`retire`]).
//!
//! The departure times, where fq is the root qdisc of the tunnel
//! ([`CF_PACE`]): while the box acts ([`CF_ON`], not [`CF_MEASURE`], the
//! lease holds), a frame of a connection leaves at the time of the one
//! before and its payload at the rate of the connection (the daemon's
//! bounds, the window of the connection, [`super::win`]), at most a lead
//! limit ahead of now; fq holds it until then. Never earlier than the time
//! of the frame before nor than the frame's own (fq sorts a flow by time:
//! an earlier time would overtake what waits). Once the box stops acting
//! (the daemon turns it off, the lease lapses), what still comes drains
//! behind what waits at the line rate, up to a deadline; then, and once the
//! queue left, no time is written. The block of the data never drops a
//! frame nor changes its bytes; that of the ACKs changes only their window
//! (and their checksum with it) and drops an ACK whose checksum it could
//! not keep right. On every tunnel, after the blocks that drop (a frame
//! they drop is not counted) and after the MSS clamping (they see the MSS
//! that holds), before the hash of the source port through NAT.
//!
//! The headers are read as the prototype reads them ([`parse`]): IPv4 or
//! IPv6 right after the Ethernet header, TCP, whole packets (no fragment,
//! no IPv6 extension header). The variant that gets at the frame directly
//! ([`Access::Direct`]) reads the IP and TCP headers in the frame; the TCP
//! options (behind the header, at offsets that vary) and a TCP header
//! behind IPv4 options stay with the helper. One option at a time onto the
//! same place of the stack, as `mss` walks them.
//!
//! The scratch of both blocks is in the value of the tunnel's counters of
//! this CPU, behind them ([`scr`], r7): stores into a map value need no
//! barrier of the verifier, those onto the stack do (without
//! `CAP_PERFMON`). On the stack, the same for both blocks: the key of the
//! tunnel and three pointers, 8-byte stores and loads only ([`S_IDX`],
//! [`S_CTL`], [`S_FLY`], [`S_LFLY`]); the headers and the options the
//! helper loads in [-104, -33], where `mss` loads its headers too. The
//! other blocks of a tunnel write elsewhere (the storm limits below -464,
//! the counters at -136 and -144, the breakouts and the devices above
//! -312; the neighbours of IPv6 in [-304, -145]), but for [`S_FLY`] at
//! -472 and [`S_LFLY`] at -504, where only blocks before the pacer's write
//! (the storm limits).

use super::bpf::*;
use super::hook::{AckHold, PacerLanes};
use super::pacer::{
    CF_CUT, CF_MEASURE, CF_ON, CF_PACE, CN_OWN, CN_PACEONLY, CUT_TAG, HOLE0, HOLE1, HS_FIN, HS_MP,
    HS_SYN, HS_SYNACK, HS_WS, LEAD_BOUNDS_MS, LEAD_MAX_DEFAULT_NS, LEAD_RAMP_DEFAULT_NS, ST_DONE,
    ST_OURS,
};
use super::tc::Direction;

/// The flags of TCP.
pub(super) const FIN: i32 = 0x01;
pub(super) const SYN: i32 = 0x02;
pub(super) const RST: i32 = 0x04;
pub(super) const ACK: i32 = 0x10;
const PROTO_TCP: i32 = 6;
/// The headers: IPv4 without options, IPv6, TCP without options.
const IP: i32 = 20;
const IP6: i32 = 40;
const TCP: i32 = 20;

/// How an update in a program puts an entry: anyhow, or only where there is
/// none (`BPF_ANY`, `BPF_NOEXIST`).
const ANY: i32 = 0;
const NOEXIST: i32 = 1;

/// A difference of sequence numbers (32 bits) from here on is negative.
pub(super) const HALF: u32 = 0x8000_0000;

/// A timed segment not acked after this (units of 1024 ns: 4 s) is given
/// up: the next one is timed.
const MARK_STALE: u32 = 4_000_000_000 >> 10;

/// The steps of the walk over the options of a SYN: one per byte of a
/// header of 60 after its first 20.
const SYN_STEPS: usize = 39;

/// A second in ns: an own departure time of a frame is at most this far
/// ahead (else it is none, a time of another clock).
const NS_PER_SEC: i32 = 1_000_000_000;
/// The latest departure time of a tunnel ([`tstate::T_HI`]) is rounded up
/// to this (about 1 ms): at most about 950 stores a second.
const T_HI_MASK: i32 = (1 << 20) - 1;

/// A connection of the box's own: its bit of the flags, also the bit 32 of
/// [`scr::HDRW`] says so.
const _: () = assert!(CN_OWN == 1);

/// Where the fields of a connection ([`super::pacer::Conn`]) are in its
/// value (the test `the_offsets_are_those_of_the_layouts` holds them to its
/// layout).
pub(super) mod conn {
    pub(in crate::sys) const T_LAST: i16 = 0;
    pub(in crate::sys) const RTT_MARK: i16 = 8;
    pub(in crate::sys) const LAST_NS: i16 = 16;
    pub(in crate::sys) const LIM_NS: i16 = 24;
    pub(in crate::sys) const DELIVERED: i16 = 32;
    pub(in crate::sys) const SND_NXT: i16 = 40;
    pub(in crate::sys) const SND_UNA: i16 = 44;
    pub(in crate::sys) const M: i16 = 48;
    pub(in crate::sys) const SACK_HI: i16 = 52;
    pub(in crate::sys) const RE_ADV: i16 = 56;
    pub(in crate::sys) const CAP: i16 = 60;
    pub(in crate::sys) const ROUND_END: i16 = 64;
    pub(in crate::sys) const ROUND_NO: i16 = 68;
    pub(in crate::sys) const LIM_ROUND: i16 = 72;
    pub(in crate::sys) const MAX_IN: i16 = 76;
    pub(in crate::sys) const LAST_MAX_IN: i16 = 80;
    pub(in crate::sys) const BULK_EPOCH: i16 = 84;
    pub(in crate::sys) const LAST_RAW: i16 = 88;
    pub(in crate::sys) const CREDIT: i16 = 92;
    pub(in crate::sys) const RETRANS: i16 = 96;
    pub(in crate::sys) const ISN: i16 = 100;
    pub(in crate::sys) const SYN_WIN: i16 = 104;
    pub(in crate::sys) const HOLE_LO: [i16; 2] = [108, 112];
    pub(in crate::sys) const HOLE_HI: [i16; 2] = [116, 120];
    pub(in crate::sys) const GEN_SEEN: i16 = 124;
    pub(in crate::sys) const GEN_NXT: i16 = 128;
    pub(in crate::sys) const NS_PER_KIB: i16 = 132;
    pub(in crate::sys) const ACT_EPOCH: i16 = 136;
    pub(in crate::sys) const MSS: i16 = 140;
    pub(in crate::sys) const MSS_IN: i16 = 142;
    pub(in crate::sys) const HS_OUT: i16 = 144;
    pub(in crate::sys) const HS_IN: i16 = 145;
    pub(in crate::sys) const RSHIFT: i16 = 146;
    pub(in crate::sys) const STATE: i16 = 147;
    pub(in crate::sys) const FLAGS: i16 = 148;
    pub(in crate::sys) const HOLES: i16 = 149;
    pub(in crate::sys) const AT_CAP: i16 = 150;
    pub(in crate::sys) const LIM_STREAK: i16 = 151;
    pub(in crate::sys) const LANE: i16 = 152;
    pub(in crate::sys) const BOUND: i16 = 153;
    pub(in crate::sys) const HOLD_TS: i16 = 154;
    pub(in crate::sys) const HOLD_END: i16 = 155;
    pub(in crate::sys) const HOLD_T0: i16 = 156;
    pub(in crate::sys) const TS_OFF: i16 = 160;
    pub(in crate::sys) const HOLD_LAST: i16 = 168;
}

/// Where the fields of what the daemon says to the programs of a tunnel
/// ([`super::pacer::TunCtl`]) are in its value.
pub(super) mod ctl {
    pub(in crate::sys) const LEASE_NS: i16 = 0;
    pub(in crate::sys) const OFF_NS: i16 = 8;
    pub(in crate::sys) const BIAS: i16 = 16;
    pub(in crate::sys) const RETRANS_AT_GEN: i16 = 24;
    pub(in crate::sys) const CAP_K: i16 = 32;
    pub(in crate::sys) const RAMP_K: i16 = 40;
    pub(in crate::sys) const FLAGS: i16 = 48;
    pub(in crate::sys) const GENERATION: i16 = 52;
    pub(in crate::sys) const EPOCH: i16 = 60;
    pub(in crate::sys) const ALLOW: i16 = 64;
    pub(in crate::sys) const FAIR: i16 = 68;
    pub(in crate::sys) const GROW_K: i16 = 72;
    pub(in crate::sys) const HEAD: i16 = 76;
    pub(in crate::sys) const SLACK: i16 = 80;
    pub(in crate::sys) const FLOOR: i16 = 84;
    pub(in crate::sys) const INIT_CAP: i16 = 88;
    pub(in crate::sys) const CUT_SEGS: i16 = 92;
    pub(in crate::sys) const H_CUT: i16 = 96;
    pub(in crate::sys) const BHAT_NPK: i16 = 100;
    pub(in crate::sys) const FREE_NPK: i16 = 104;
    pub(in crate::sys) const LINE_NPK: i16 = 108;
    pub(in crate::sys) const LEAD_MAX: i16 = 112;
    pub(in crate::sys) const LEAD_RAMP: i16 = 116;
    pub(in crate::sys) const HOLD: i16 = 120;
    pub(in crate::sys) const OWN_IIF: i16 = 124;
    /// Lane 0's part ([`super::pacer::CtlLane`]); lane L's [`LANE_SIZE`] ×
    /// L further.
    pub(in crate::sys) const LANES: i16 = 128;
    pub(in crate::sys) const LANE_SIZE: i16 = 24;
}

/// Where the fields of a lane's part of the control
/// ([`super::pacer::CtlLane`]) are in it.
pub(super) mod ctl_lane {
    pub(in crate::sys) const BIAS: i16 = 0;
    pub(in crate::sys) const ALLOW: i16 = 8;
    pub(in crate::sys) const FAIR: i16 = 12;
    pub(in crate::sys) const NPK: i16 = 16;
}

/// Where the fields of what the programs keep of a tunnel besides its
/// counters ([`super::pacer::TunState`]) are in its value.
pub(super) mod tstate {
    pub(in crate::sys) const T_HI: i16 = 0;
    pub(in crate::sys) const CUT: i16 = 8;
    pub(in crate::sys) const CUT_INFLIGHT: i16 = 16;
    pub(in crate::sys) const CUT_NS: i16 = 24;
    pub(in crate::sys) const CUT_RETRANS: i16 = 32;
}

/// Where the shared sums of the lanes of a tunnel
/// ([`super::pacer::FlyLane`]) are in its value of
/// [`super::pacer::FLY_MAP`] (block 0 is [`tstate`]).
pub(super) mod fly {
    /// The block of lane 0 (lane L's [`BLOCK`] × L further), and the
    /// fields in a block.
    pub(in crate::sys) const LANE0: i16 = 128;
    pub(in crate::sys) const BLOCK: i16 = 128;
    pub(in crate::sys) const INFLIGHT: i16 = 0;
    pub(in crate::sys) const RETRANS_CTL: i16 = 8;
    pub(in crate::sys) const RETRANS_TUN: i16 = 16;
}

/// Where the counters of a tunnel ([`super::pacer::TunStat`]) are in its
/// value (`inflight` and `retrans_ctl` unused: they are in [`fly`]).
pub(super) mod stat {
    pub(in crate::sys) const DELIVERED: i16 = 8;
    pub(in crate::sys) const SENT: i16 = 16;
    pub(in crate::sys) const SENT_SEGS: i16 = 24;
    pub(in crate::sys) const RETRANS_SEGS: i16 = 32;
    pub(in crate::sys) const LATE_SEGS: i16 = 48;
    pub(in crate::sys) const DSACK_SEGS: i16 = 56;
    pub(in crate::sys) const DSACK_CTL: i16 = 64;
    pub(in crate::sys) const HOLE_FULL: i16 = 72;
    pub(in crate::sys) const OWN_BYTES: i16 = 80;
    pub(in crate::sys) const FWD_BYTES: i16 = 88;
    pub(in crate::sys) const NONTCP_BYTES: i16 = 96;
    pub(in crate::sys) const PACEONLY_BYTES: i16 = 104;
    pub(in crate::sys) const PACEONLY_NEW: i16 = 112;
    pub(in crate::sys) const UNK_ACKS: i16 = 120;
    pub(in crate::sys) const ACKS: i16 = 128;
    pub(in crate::sys) const REWRITTEN: i16 = 136;
    pub(in crate::sys) const LIM_ACKS: i16 = 144;
    pub(in crate::sys) const CAPPED: i16 = 152;
    pub(in crate::sys) const SK_FWD: i16 = 160;
    pub(in crate::sys) const SETERR: i16 = 168;
    pub(in crate::sys) const LEAD_SUM: i16 = 176;
    pub(in crate::sys) const LEAD_B: [i16; 6] = [184, 192, 200, 208, 216, 224];
    pub(in crate::sys) const RTT_SUM: i16 = 232;
    pub(in crate::sys) const RTT_CNT: i16 = 240;
    pub(in crate::sys) const FSUM: i16 = 248;
    pub(in crate::sys) const FCNT: i16 = 256;
    pub(in crate::sys) const BULK: i16 = 264;
    pub(in crate::sys) const ACT: i16 = 272;
    pub(in crate::sys) const ACT_OWN: i16 = 280;
    pub(in crate::sys) const EP: [i16; 2] = [288, 296];
    pub(in crate::sys) const RTT_MIN: [i16; 2] = [304, 312];
    pub(in crate::sys) const RTT_MAX: [i16; 2] = [320, 328];
    pub(in crate::sys) const FMAX: [i16; 2] = [336, 344];
    pub(in crate::sys) const STALE: i16 = 352;
    pub(in crate::sys) const LIM_ACKS_T: i16 = 360;
    pub(in crate::sys) const HOLD_ACKS: i16 = 368;
    pub(in crate::sys) const HOLD_US: i16 = 376;
    pub(in crate::sys) const HOLD_MAX: i16 = 384;
    pub(in crate::sys) const HOLD_RETRANS: i16 = 392;
    pub(in crate::sys) const HOLD_WINDOW: i16 = 400;
    pub(in crate::sys) const HOLD_ODD: i16 = 408;
    pub(in crate::sys) const HOLD_LATE: i16 = 416;
    pub(in crate::sys) const HOLD_DATA: i16 = 424;
}

// The stack (offsets from r10).
/// The interface (`__sk_buff.ifindex`, the key of its entries in the
/// control map and the shared sums, 4 bytes), then 0 (the key of the zeros;
/// the 8 bytes the key of the counters of lane 0).
pub(super) const S_IDX: i16 = -312;
/// The control entry of the tunnel (a pointer into the map).
pub(super) const S_CTL: i16 = -320;
/// The shared sums of the tunnel (a pointer into [`super::pacer::FLY_MAP`]).
pub(super) const S_FLY: i16 = -472;
/// With lanes: the block of the shared sums of the connection's lane (a
/// pointer into the value of [`S_FLY`]; lane 0's on the way of a SYN).
pub(super) const S_LFLY: i16 = -504;
/// The IPv6 header and the TCP header after it; the IPv4 header without
/// options and the TCP header after it, the TCP header in the same place.
const S_IP6: i16 = -104;
const S_IP4: i16 = -84;
const S_TCP: i16 = -64;
/// An option of TCP: its kind and length, or its value, or a SACK block.
pub(super) const S_OPT: i16 = -40;

/// The length of the option at [`S_OPT`].
const S_OPT_LEN: i16 = S_OPT + 1;

/// The scratch of both blocks: offsets from r7, in the value of the
/// counters ([`super::pacer::STAT_MAP`]) behind [`super::pacer::TunStat`],
/// of this CPU ([`super::pacer::STAT_SCRATCH`] bytes). Not on the stack:
/// without `CAP_PERFMON` the verifier puts a barrier against a speculative
/// store bypass (an `LFENCE` on x86) behind the first store into each slot
/// of the stack and behind each store into a slot that held a pointer, and
/// none behind a store into a map value. Nothing in it outlives the frame:
/// each way writes what it reads (the test `every_way_reads_only_what_it_wrote`
/// holds it to that), and a frame of a tunnel's CPU passes the blocks
/// whole before the next (a tc program runs with the bottom halves off; a
/// copy that a fragment's [`super::frag`] sends runs before the pacer's
/// blocks). With lanes, [`lane_point`] moves r7 onto the counters of the
/// connection's lane: what is written before it ([`CARRIED`]) goes along.
pub(super) mod scr {
    use super::super::pacer::TunStat;

    /// Where it starts.
    pub(in crate::sys) const BASE: i16 = TunStat::SIZE as i16;
    /// With lanes: the part of the control of the connection's lane
    /// ([`super::super::pacer::CtlLane`], a copy; [`super::ctl_lane`]).
    pub(in crate::sys) const LCTL: i16 = BASE;
    /// The key of the connection ([`super::super::pacer::ConnKey`], 44
    /// bytes), in words of 8 bytes.
    pub(in crate::sys) const KEY: i16 = BASE + 24;
    pub(in crate::sys) const KEY_W: [i16; 6] =
        [KEY, KEY + 8, KEY + 16, KEY + 24, KEY + 32, KEY + 40];
    /// The sequence number of the frame, host order.
    pub(in crate::sys) const SEQ: i16 = BASE + 72;
    /// Its ACK number (incoming).
    pub(in crate::sys) const ACK: i16 = BASE + 80;
    /// Outgoing: its departure time (ns).
    pub(in crate::sys) const T: i16 = ACK;
    /// Its payload (bytes).
    pub(in crate::sys) const PAY: i16 = BASE + 88;
    /// Its TCP flags, the length of its TCP header (bytes) << 8, its window
    /// (raw, host order) << 16; outgoing, 1 << 32 for a frame of the box's
    /// own.
    pub(in crate::sys) const HDRW: i16 = BASE + 96;
    /// Where its TCP header starts in the frame, where it ends << 32.
    pub(in crate::sys) const L4: i16 = BASE + 104;
    /// The time (ns, `bpf_ktime_get_ns`).
    pub(in crate::sys) const NOW: i16 = BASE + 112;
    /// What [`super::lane_point`] carries onto the counters of a lane: all
    /// from [`BASE`] to here.
    pub(in crate::sys) const CARRIED: i16 = BASE + 120;
    /// Incoming: the MSS of the connection.
    pub(in crate::sys) const SEG: i16 = BASE + 120;
    /// The walks over the options and the arguments of
    /// [`super::old_data`].
    pub(in crate::sys) const X: [i16; 5] =
        [BASE + 128, BASE + 136, BASE + 144, BASE + 152, BASE + 160];
    /// What the walk over the options of a SYN found of MPTCP
    /// ([`super::HS_MP`] or 0, [`super::syn_options`]), until the entry
    /// has it (a slot of [`X`] that [`super::opened`] leaves as it is).
    pub(in crate::sys) const MP: i16 = X[3];
    /// With lanes: the key of the counters of the connection's lane
    /// (ifindex, lane).
    pub(in crate::sys) const LKEY: i16 = BASE + 168;
    /// With lanes: the key of a pin of the steering (16 bytes).
    pub(in crate::sys) const PIN: i16 = BASE + 176;
    /// Incoming: the window the block of the ACKs writes into the frame.
    pub(in crate::sys) const OPT: i16 = BASE + 192;
    /// Its size.
    pub(in crate::sys) const SIZE: usize = super::super::pacer::STAT_SCRATCH;
    const _: () = assert!(OPT as usize + 8 <= BASE as usize + SIZE);
}

/// r0 = the value of the map `map` at the key on the stack at `key` (0
/// where there is none). r0 to r5 used.
pub(super) fn lookup(a: &mut Asm, map: i32, key: i16) {
    lookup_at(a, map, R10, key);
}

/// r0 = the value of the map `map` at the key at `base` + `key` (the
/// stack, r10, or the scratch, r7). r0 to r5 used.
pub(super) fn lookup_at(a: &mut Asm, map: i32, base: u8, key: i16) {
    a.ld_map_fd(R1, map);
    a.mov(R2, base);
    a.alui(ADD, R2, i32::from(key));
    a.call(MAP_LOOKUP_ELEM);
}

/// The counter `field` of the tunnel (r7) += `reg`: its CPU's copy, which
/// no other CPU writes (an atomic add all the same: one instruction where a
/// plain add would need a register more, and on a cache line no other CPU
/// holds it costs a few cycles).
pub(super) fn add(a: &mut Asm, field: i16, reg: u8) {
    a.atomic_add(Size::DW, R7, field, reg);
}

/// The shared sum `field` of the connection's lane ([`fly`]; with `lanes`
/// at [`S_LFLY`], else lane 0's) += `reg` (atomic: every CPU adds to it),
/// `t` used.
pub(super) fn fly_add(a: &mut Asm, lanes: bool, field: i16, reg: u8, t: u8) {
    let at = fly_point(a, lanes, t);
    a.atomic_add(Size::DW, t, at + field, reg);
}

/// `out` = the shared sum `field` of the connection's lane.
pub(super) fn fly_load(a: &mut Asm, lanes: bool, field: i16, out: u8) {
    let at = fly_point(a, lanes, out);
    a.ldx(Size::DW, out, out, at + field);
}

/// `t` = the block of the shared sums of the connection's lane less the
/// offset returned (lane 0's without lanes: the shared sums of the tunnel).
fn fly_point(a: &mut Asm, lanes: bool, t: u8) -> i16 {
    if lanes {
        a.ldx(Size::DW, t, R10, S_LFLY);
        0
    } else {
        a.ldx(Size::DW, t, R10, S_FLY);
        fly::LANE0
    }
}

/// With lanes: [`S_LFLY`] lane 0's block of the shared sums (the way of a
/// SYN, which [`lane_point`] does not pass). r2 used.
pub(super) fn fly_lane0(a: &mut Asm, lanes: bool) {
    if lanes {
        a.ldx(Size::DW, R2, R10, S_FLY);
        a.alui(ADD, R2, i32::from(fly::LANE0));
        a.stx(Size::DW, R10, S_LFLY, R2);
    }
}

/// `out` = the sum of the shared sums `field` of the lanes of a tunnel
/// with `n` lanes; `t` used.
pub(super) fn fly_sum(a: &mut Asm, n: u8, field: i16, out: u8, t: u8) {
    a.ldx(Size::DW, t, R10, S_FLY);
    a.ldx(Size::DW, out, t, fly::LANE0 + field);
    for k in 1..i16::from(n) {
        a.ldx(Size::DW, t, R10, S_FLY);
        a.ldx(Size::DW, t, t, fly::LANE0 + k * fly::BLOCK + field);
        a.alu(ADD, out, t);
    }
}

/// With lanes: [`S_LFLY`], [`scr::LCTL`] (a copy) and r7 (the counters)
/// those of the lane of the connection (r8; lane 0 where it has none yet).
/// Where r7 moves, the scratch written so far ([`scr::CARRIED`]; outgoing
/// not [`scr::ACK`], which is the departure time there, written later)
/// goes along. r0 to r5 used.
pub(super) fn lane_point(a: &mut Asm, lanes: PacerLanes, direction: Direction) {
    let done = a.label();
    let pointed = a.label();
    let ways: Vec<Label> = (0..lanes.n).map(|_| a.label()).collect();
    a.ldx(Size::B, R2, R8, conn::LANE);
    for (k, way) in ways.iter().enumerate().skip(1) {
        a.jmpi(JEQ, R2, i32::try_from(k + 1).unwrap_or(0), *way);
    }
    // Lane 0 (also: none yet, or one beyond the lanes).
    a.ja(ways[0]);
    for (k, way) in ways.into_iter().enumerate() {
        let k16 = i16::try_from(k).unwrap_or(0);
        a.bind(way);
        a.ldx(Size::DW, R3, R10, S_FLY);
        a.alui(ADD, R3, i32::from(fly::LANE0 + k16 * fly::BLOCK));
        a.stx(Size::DW, R10, S_LFLY, R3);
        a.ldx(Size::DW, R3, R10, S_CTL);
        for w in (0..ctl::LANE_SIZE).step_by(8) {
            a.ldx(Size::DW, R5, R3, ctl::LANES + k16 * ctl::LANE_SIZE + w);
            a.stx(Size::DW, R7, scr::LCTL + w, R5);
        }
        a.movi(R4, i32::try_from(k).unwrap_or(0));
        a.ja(pointed);
    }
    // The counters of a lane beyond 0 (its own entry: the daemon makes it
    // where the lane is live; none, lane 0's).
    a.bind(pointed);
    a.jmpi(JEQ, R4, 0, done);
    a.ldx(Size::W, R2, R6, SKB_IFINDEX);
    a.alui(LSH, R4, 32);
    a.alu(OR, R2, R4);
    a.stx(Size::DW, R7, scr::LKEY, R2);
    lookup_at(a, MAP_TUN_STAT, R7, scr::LKEY);
    a.jmpi(JEQ, R0, 0, done);
    for w in (scr::BASE..scr::CARRIED).step_by(8) {
        if w == scr::ACK && direction == Direction::Egress {
            continue;
        }
        a.ldx(Size::DW, R1, R7, w);
        a.stx(Size::DW, R0, w, R1);
    }
    a.mov(R7, R0);
    a.bind(done);
}

/// With lanes, the egress block at a connection (r8): its lane from the pin
/// of the steering (the flow hash, as the steering at `wlg<t>` reads it),
/// read on every frame with data: the steering pins a flow anew, maybe on another
/// lane, where its lane is no longer live, where the LRU dropped its pin,
/// and where its hash changed (Linux gives a socket of the box's own a new
/// one after a retransmission timeout, `net.core.txrehash`). Where the pin
/// moves it, what it has in flight moves with it from the old lane's sum
/// to the new; no pin (the steering pins the flow as this frame passes
/// it): as it was. Then [`lane_point`]. Per frame one helper (the hash,
/// which the frame keeps: [`super::flowhash`] after the pacer takes it as
/// it is) and one lookup, as the steering pays them. A pure ACK or window
/// update (no payload, no FIN: nothing for [`data`]) reads no pin: it
/// keeps its connection's lane, which its next data moves (what it has in
/// flight stays on the lane it was sent on until then); the hash of its
/// flow [`super::flowhash`] (or [`super::nat`]) asks for after the pacer.
/// r0 to r5 and r9 used.
fn lane_of(a: &mut Asm, lanes: PacerLanes) {
    let point = a.label();
    a.ldx(Size::DW, R2, R7, scr::HDRW);
    a.alui(AND, R2, FIN);
    a.ldx(Size::DW, R3, R7, scr::PAY);
    a.alu(OR, R2, R3);
    a.jmpi(JEQ, R2, 0, point);
    a.mov(R1, R6);
    a.call(GET_HASH_RECALC);
    let hashed = a.label();
    a.jmpi(JNE, R0, 0, hashed);
    a.alui(ADD, R0, 1);
    a.bind(hashed);
    a.zext32(R0);
    a.stx(Size::DW, R7, scr::PIN + 8, R0);
    a.ld_imm64(
        R2,
        u64::from(lanes.base) | u64::from(u32::from_ne_bytes(lanes.peer.octets())) << 32,
    );
    a.stx(Size::DW, R7, scr::PIN, R2);
    lookup_at(a, MAP_LANES, R7, scr::PIN);
    a.jmpi(JEQ, R0, 0, point);
    // r3 = the pin's lane + 1, r2 = the connection's.
    a.ldx(Size::W, R3, R0, 0);
    a.jmpi(JGT, R3, i32::from(lanes.n) - 1, point);
    a.alui(ADD, R3, 1);
    a.ldx(Size::B, R2, R8, conn::LANE);
    a.jmp(JEQ, R2, R3, point);
    a.stx(Size::B, R8, conn::LANE, R3);
    // Its in flight (where it counts) from the old lane's sum to the new.
    a.ldx(Size::B, R4, R8, conn::STATE);
    a.alui(AND, R4, i32::from(ST_DONE));
    a.jmpi(JNE, R4, 0, point);
    a.ldx(Size::W, R9, R8, conn::SND_NXT);
    a.ldx(Size::W, R4, R8, conn::M);
    a.alu32(SUB, R9, R4);
    a.jmpi(JEQ, R9, 0, point);
    a.jmp32i(JGE, R9, HALF, point);
    a.movi(R4, 0);
    a.alu(SUB, R4, R9);
    for (lane, value) in [(R2, R4), (R3, R9)] {
        let moved = a.label();
        let ways: Vec<Label> = (0..lanes.n).map(|_| a.label()).collect();
        for (k, way) in ways.iter().enumerate().skip(1) {
            a.jmpi(JEQ, lane, i32::try_from(k + 1).unwrap_or(0), *way);
        }
        a.ja(ways[0]);
        for (k, way) in ways.into_iter().enumerate() {
            let k16 = i16::try_from(k).unwrap_or(0);
            a.bind(way);
            a.ldx(Size::DW, R5, R10, S_FLY);
            a.atomic_add(
                Size::DW,
                R5,
                fly::LANE0 + k16 * fly::BLOCK + fly::INFLIGHT,
                value,
            );
            a.ja(moved);
        }
        a.bind(moved);
    }
    a.bind(point);
    lane_point(a, lanes, Direction::Egress);
}

/// The counter `field` of the tunnel += 1, `reg` used.
pub(super) fn add1(a: &mut Asm, field: i16, reg: u8) {
    a.movi(reg, 1);
    add(a, field, reg);
}

/// On to `yes` where the sequence number in `x` is before that in `y`
/// (`(s32)(x - y) < 0`: one 32-bit subtraction into `t`, one 32-bit
/// comparison with no sign-extended immediate).
pub(super) fn before(a: &mut Asm, x: u8, y: u8, t: u8, yes: Label) {
    difference(a, x, y, t);
    a.jmp32i(JGE, t, HALF, yes);
}

/// On to `yes` where it is not before.
pub(super) fn not_before(a: &mut Asm, x: u8, y: u8, t: u8, yes: Label) {
    difference(a, x, y, t);
    a.jmp32i(JLT, t, HALF, yes);
}

/// `t` = (u32)(`x` - `y`) (`t` may be `x`).
fn difference(a: &mut Asm, x: u8, y: u8, t: u8) {
    if t != x {
        a.mov(t, x);
    }
    a.alu32(SUB, t, y);
}

/// The gate of both blocks: on to `next` unless the daemon asks the
/// programs of the tunnel to count (its control entry with [`CF_MEASURE`]
/// or [`CF_ON`], the lease not over), or a drain of the departure times
/// goes on ([`CF_PACE`] without that: until [`off_deadline`], and after it
/// while a time written before may still wait in fq, up to the latest of
/// the tunnel, [`tstate::T_HI`]; both blocks count then too, so that the
/// sum in flight stays whole). Then r7 = the counters of the tunnel of
/// this CPU and its scratch ([`scr`]; on to `next` where it has none: the
/// daemon makes them before its first control), [`S_FLY`] its shared sums
/// (made from zeros where it has none yet; on to `next` where that fails:
/// more tunnels than the map holds), [`S_CTL`] and [`scr::NOW`]. r0 to r5
/// and r9 used.
pub(super) fn gate(a: &mut Asm, next: Label) {
    let counting = a.label();
    let drain = a.label();
    a.ldx(Size::W, R2, R6, SKB_IFINDEX);
    a.stx(Size::DW, R10, S_IDX, R2);
    // The tunnel's own hash, then its control (key 0: the upper half of
    // the 8 bytes at S_IDX).
    lookup(a, MAP_TUN_CTL, S_IDX);
    a.jmpi(JEQ, R0, 0, next);
    a.mov(R1, R0);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(S_IDX + 4));
    a.call(MAP_LOOKUP_ELEM);
    a.jmpi(JEQ, R0, 0, next);
    a.stx(Size::DW, R10, S_CTL, R0);
    a.ldx(Size::W, R9, R0, ctl::FLAGS);
    a.mov(R2, R9);
    a.alui(AND, R2, (CF_ON | CF_MEASURE | CF_PACE) as i32);
    a.jmpi(JEQ, R2, 0, next);
    lookup(a, MAP_TUN_STAT, S_IDX);
    a.jmpi(JEQ, R0, 0, next);
    a.mov(R7, R0);
    a.call(KTIME_GET_NS);
    a.stx(Size::DW, R7, scr::NOW, R0);
    a.ldx(Size::DW, R1, R10, S_CTL);
    a.mov(R2, R9);
    a.alui(AND, R2, (CF_ON | CF_MEASURE) as i32);
    a.jmpi(JEQ, R2, 0, drain);
    a.ldx(Size::DW, R2, R1, ctl::LEASE_NS);
    a.jmp(JLE, R0, R2, counting);
    a.bind(drain);
    a.alui(AND, R9, CF_PACE as i32);
    a.jmpi(JEQ, R9, 0, next);
    off_deadline(a, R1, R2, R3);
    a.jmp(JLE, R0, R2, counting);
    lookup(a, MAP_TUN_FLY, S_IDX);
    a.jmpi(JEQ, R0, 0, next);
    a.ldx(Size::DW, R2, R0, tstate::T_HI);
    a.ldx(Size::DW, R3, R7, scr::NOW);
    a.jmp(JGT, R3, R2, next);
    a.bind(counting);
    entry(a, MAP_TUN_FLY, next);
    a.stx(Size::DW, R10, S_FLY, R0);
}

/// On to `nontcp` where the frame is no TCP for [`parse`] by what the
/// skb and one byte of the frame tell, before the gate (its lookups and
/// the clock): neither IPv4 nor IPv6 (by the protocol of the skb), IPv4 of
/// another protocol, IPv6 with another next header (an extension header,
/// which `parse` takes for no TCP as well). Where that byte cannot be read
/// (the frame shorter; directly, its linear part), on after it: the gate
/// and `parse` decide as before. The frames of UDP, ARP and ND then pay a
/// few loads, not the gate. r0 to r5 used.
pub(super) fn not_tcp(a: &mut Asm, access: Access, nontcp: Label) {
    let v4 = a.label();
    let maybe = a.label();
    a.ldx(Size::W, R2, R6, SKB_PROTOCOL);
    a.jmpi(JEQ, R2, be16(0x0800), v4);
    a.jmpi(JNE, R2, be16(0x86dd), nontcp);
    // The next header of IPv6, the protocol of IPv4.
    for (at, last) in [(ETH + 6, false), (ETH + 9, true)] {
        match access {
            Access::Helper => {
                load_bytes(a, at, 1, S_OPT, maybe);
                a.ldx(Size::B, R2, R10, S_OPT);
            }
            Access::Direct => {
                let linear = a.label();
                bounds(a, R5, at, 1, (R3, R4), linear);
                a.ja(maybe);
                a.bind(linear);
                a.ldx(Size::B, R2, R5, 0);
            }
        }
        a.jmpi(JNE, R2, PROTO_TCP, nontcp);
        if !last {
            a.ja(maybe);
            a.bind(v4);
        }
    }
    a.bind(maybe);
}

/// r0 = the entry of the tunnel in `map` (its shared sums), made from
/// zeros where it has none yet; on to `none` where that fails (more tunnels
/// than the map holds). r0 to r5 used.
fn entry(a: &mut Asm, map: i32, none: Label) {
    let have = a.label();
    lookup(a, map, S_IDX);
    a.jmpi(JNE, R0, 0, have);
    lookup(a, MAP_TUN_ZEROS, S_IDX + 4);
    a.jmpi(JEQ, R0, 0, none);
    a.mov(R3, R0);
    a.ld_map_fd(R1, map);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(S_IDX));
    a.movi(R4, NOEXIST);
    a.call(MAP_UPDATE_ELEM);
    lookup(a, map, S_IDX);
    a.jmpi(JEQ, R0, 0, none);
    a.bind(have);
}

/// `out` = the deadline of a drain (`off_deadline` of the prototype): from
/// the end of the lease where the tunnel acts ([`CF_ON`], not
/// [`CF_MEASURE`]: the lease lapsed), else from when the daemon turned it
/// off ([`super::pacer::TunCtl::off_ns`]), plus the lead limit at the cap
/// (`lead_max`): no spacing is added after it (a drain at a line rate
/// estimated too low would hold a connection for ever). `c` the control
/// entry, `t` used.
fn off_deadline(a: &mut Asm, c: u8, out: u8, t: u8) {
    let off = a.label();
    let lead = a.label();
    a.ldx(Size::W, t, c, ctl::FLAGS);
    a.alui(AND, t, (CF_ON | CF_MEASURE) as i32);
    a.ldx(Size::DW, out, c, ctl::OFF_NS);
    a.jmpi(JNE, t, CF_ON as i32, off);
    a.ldx(Size::DW, out, c, ctl::LEASE_NS);
    a.bind(off);
    a.ldx(Size::W, t, c, ctl::LEAD_MAX);
    a.jmpi(JNE, t, 0, lead);
    a.movi(t, LEAD_MAX_DEFAULT_NS as i32);
    a.bind(lead);
    a.alu(ADD, out, t);
}

/// r2 = the 32-bit words at `lo` and `hi` of `h` (the low and the high
/// half), into the scratch at `to`. r2 and r3 used.
fn pair(a: &mut Asm, h: Bytes, (lo, hi): (i16, i16), to: i16) {
    h.ldx(a, Size::W, R2, lo);
    h.ldx(a, Size::W, R3, hi);
    a.alui(LSH, R3, 32);
    a.alu(OR, R2, R3);
    a.stx(Size::DW, R7, to, R2);
}

/// Reads the headers of a TCP frame, as the prototype does: IPv4 (no
/// fragment, a whole packet; its options skipped) or IPv6 (TCP right
/// after the header, no extension header) after the Ethernet header, a TCP
/// header of at least 20 bytes; on to `nontcp` where the frame is none.
/// Then the key of the connection at [`scr::KEY`] (the local end the source
/// where `direction` is `Egress`, else the destination), and [`scr::SEQ`],
/// [`scr::ACK`] (incoming), [`scr::HDRW`] (outgoing with whether the frame is the
/// box's own: it came in through no interface, or through the one the
/// daemon names, [`super::pacer::TunCtl::own_iif`]), [`scr::L4`], [`scr::PAY`]
/// (of a GSO packet by the length of the skb: its IP header may not say
/// it; else by the IP header: the padding of a short frame is none). r0 to
/// r5, r8 and r9 used.
pub(super) fn parse(a: &mut Asm, access: Access, direction: Direction, nontcp: Label) {
    let v4 = a.label();
    let options = a.label();
    let tcp = a.label();
    let egress = direction == Direction::Egress;
    // Where the local and the remote address are in the IP header.
    let (local6, remote6) = if egress { (8, 24) } else { (24, 8) };
    let (local4, remote4) = if egress { (12, 16) } else { (16, 12) };
    a.ldx(Size::W, R2, R6, SKB_PROTOCOL);
    a.jmpi(JEQ, R2, be16(0x0800), v4);
    a.jmpi(JNE, R2, be16(0x86dd), nontcp);

    // IPv6: the header and the TCP header in one read.
    let h6 = read(a, access, (ETH, IP6 + TCP), S_IP6, R9, nontcp);
    h6.ldx(a, Size::B, R2, 0);
    a.alui(AND, R2, 0xf0);
    a.jmpi(JNE, R2, 0x60, nontcp);
    h6.ldx(a, Size::B, R2, 6);
    a.jmpi(JNE, R2, PROTO_TCP, nontcp);
    // r8 = where the TCP header starts | the length of the segment << 32.
    h6.ldx(a, Size::H, R8, 4);
    a.swap16(R8);
    a.alui(LSH, R8, 32);
    a.alui(OR, R8, ETH + IP6);
    // The addresses, as the key has them: the local one but its first 4
    // bytes (in r5, for the word with the remote port), the remote one.
    pair(a, h6, (local6 + 4, local6 + 8), scr::KEY_W[2]);
    pair(a, h6, (local6 + 12, remote6), scr::KEY_W[3]);
    pair(a, h6, (remote6 + 4, remote6 + 8), scr::KEY_W[4]);
    h6.ldx(a, Size::W, R2, remote6 + 12);
    a.stx(Size::DW, R7, scr::KEY_W[5], R2);
    h6.ldx(a, Size::W, R5, local6);
    a.alui(LSH, R5, 32);
    let t6 = h6.advance(a, IP6 as i16);
    a.ja(tcp);

    // IPv4: the header without options and as much as a TCP header after
    // it in one read.
    a.bind(v4);
    let h4 = read(a, access, (ETH, IP + TCP), S_IP4, R9, nontcp);
    h4.ldx(a, Size::B, R2, 9);
    a.jmpi(JNE, R2, PROTO_TCP, nontcp);
    h4.ldx(a, Size::H, R2, 6);
    a.alui(AND, R2, be16(0x3fff));
    a.jmpi(JNE, R2, 0, nontcp);
    // The addresses as `::ffff:a.b.c.d`.
    a.ld_imm64(R2, 0xffff << 48);
    a.stx(Size::DW, R7, scr::KEY_W[2], R2);
    a.stx(Size::DW, R7, scr::KEY_W[4], R2);
    h4.ldx(a, Size::W, R2, local4);
    a.stx(Size::DW, R7, scr::KEY_W[3], R2);
    h4.ldx(a, Size::W, R2, remote4);
    a.stx(Size::DW, R7, scr::KEY_W[5], R2);
    a.movi(R5, 0);
    // r3 = the length of the packet, r2 = version and header length.
    h4.ldx(a, Size::H, R3, 2);
    a.swap16(R3);
    h4.ldx(a, Size::B, R2, 0);
    a.jmpi(JNE, R2, 0x45, options);
    a.jmpi(JLT, R3, IP, nontcp);
    a.alui(ADD, R3, -IP);
    a.mov(R8, R3);
    a.alui(LSH, R8, 32);
    a.alui(OR, R8, ETH + IP);
    let t4 = h4.advance(a, IP as i16);
    debug_assert_eq!(t4, t6);
    a.ja(tcp);
    // With options: the TCP header loaded behind them.
    a.bind(options);
    a.mov(R4, R2);
    a.alui(RSH, R4, 4);
    a.jmpi(JNE, R4, 4, nontcp);
    a.alui(AND, R2, 0x0f);
    a.alui(LSH, R2, 2);
    a.jmpi(JLT, R2, IP, nontcp);
    a.jmp(JGT, R2, R3, nontcp);
    a.alu(SUB, R3, R2);
    a.mov(R8, R3);
    a.alui(LSH, R8, 32);
    a.alui(ADD, R2, ETH);
    a.alu(OR, R8, R2);
    load_at(a, S_TCP, TCP, nontcp);
    t4.now_on_stack(a, S_TCP);
    a.movi(R5, 0);

    // TCP: r8 as above, r5 the high half of the word with the remote port.
    a.bind(tcp);
    let t = t4;
    t.ldx(a, Size::H, R2, 0);
    t.ldx(a, Size::H, R3, 2);
    let (lport, rport) = if egress { (R2, R3) } else { (R3, R2) };
    a.alu(OR, R5, rport);
    a.stx(Size::DW, R7, scr::KEY_W[1], R5);
    // The first word: the interface, the VLAN (0 without a tag), the local
    // port.
    let untagged = a.label();
    a.alui(LSH, lport, 48);
    a.ldx(Size::W, R4, R6, SKB_VLAN_PRESENT);
    a.jmpi(JEQ, R4, 0, untagged);
    a.ldx(Size::W, R4, R6, SKB_VLAN_TCI);
    a.alui(AND, R4, 0x0fff);
    a.bind(untagged);
    a.alui(LSH, R4, 32);
    a.alu(OR, lport, R4);
    a.ldx(Size::W, R4, R6, SKB_IFINDEX);
    a.alu(OR, lport, R4);
    a.stx(Size::DW, R7, scr::KEY_W[0], lport);
    t.ldx(a, Size::W, R2, 4);
    a.swap32(R2);
    a.stx(Size::DW, R7, scr::SEQ, R2);
    if !egress {
        t.ldx(a, Size::W, R2, 8);
        a.swap32(R2);
        a.stx(Size::DW, R7, scr::ACK, R2);
    }
    // r3 = the length of the TCP header.
    t.ldx(a, Size::B, R3, 12);
    a.alui(RSH, R3, 4);
    a.alui(LSH, R3, 2);
    a.jmpi(JLT, R3, TCP, nontcp);
    t.ldx(a, Size::B, R2, 13);
    t.ldx(a, Size::H, R4, 14);
    a.swap16(R4);
    a.alui(LSH, R4, 16);
    a.alu(OR, R2, R4);
    a.mov(R4, R3);
    a.alui(LSH, R4, 8);
    a.alu(OR, R2, R4);
    if egress {
        own(a);
    }
    a.stx(Size::DW, R7, scr::HDRW, R2);
    // r1 = where the TCP header starts, r0 = where it ends.
    a.mov(R1, R8);
    a.zext32(R1);
    a.mov(R0, R1);
    a.alu(ADD, R0, R3);
    a.mov(R4, R0);
    a.alui(LSH, R4, 32);
    a.alu(OR, R4, R1);
    a.stx(Size::DW, R7, scr::L4, R4);
    let by_ip = a.label();
    let none = a.label();
    let done = a.label();
    a.ldx(Size::W, R4, R6, SKB_GSO_SIZE);
    a.jmpi(JEQ, R4, 0, by_ip);
    a.ldx(Size::W, R4, R6, SKB_LEN);
    a.jmp(JLE, R4, R0, none);
    a.alu(SUB, R4, R0);
    a.ja(done);
    a.bind(by_ip);
    a.mov(R4, R8);
    a.alui(RSH, R4, 32);
    a.jmp(JLE, R4, R3, none);
    a.alu(SUB, R4, R3);
    a.ja(done);
    a.bind(none);
    a.movi(R4, 0);
    a.bind(done);
    a.stx(Size::DW, R7, scr::PAY, R4);
}

/// r2 |= 1 << 32 where the frame is the box's own: it came in through no
/// interface, or through the one the control entry names. r0 and r4 used.
fn own(a: &mut Asm) {
    let own = a.label();
    let not = a.label();
    a.ldx(Size::W, R4, R6, SKB_INGRESS_IFINDEX);
    a.jmpi(JEQ, R4, 0, own);
    a.ldx(Size::DW, R0, R10, S_CTL);
    a.ldx(Size::W, R0, R0, ctl::OWN_IIF);
    a.jmpi(JEQ, R0, 0, not);
    a.jmp(JNE, R0, R4, not);
    a.bind(own);
    a.movi(R4, 1);
    a.alui(LSH, R4, 32);
    a.alu(OR, R2, R4);
    a.bind(not);
}

/// The kind of an option of TCP (EOL, NOP, MSS, window scale, SACK,
/// MPTCP).
pub(super) const OPT_EOL: i32 = 0;
pub(super) const OPT_NOP: i32 = 1;
const OPT_MSS: i32 = 2;
const OPT_WS: i32 = 3;
pub(super) const OPT_SACK: i32 = 5;
const OPT_MPTCP: i32 = 30;

/// One step of a walk over the options of TCP (r9 the offset in the frame,
/// up to the end of the TCP header in [`scr::L4`]): on to `done` at its end,
/// at EOL, at an option of a length below 2 or beyond the header, or where
/// the frame is shorter; over a NOP to `stepped`. Else falls through with
/// r2 = its kind, r3 = its length (the option fits). Its kind and length
/// are loaded at once (2 bytes: a last NOP of the header, where the frame
/// ends with it, ends the walk as the end would). r0 to r5 used.
pub(super) fn option(a: &mut Asm, done: Label, stepped: Label) {
    let not_nop = a.label();
    a.ldx(Size::DW, R2, R7, scr::L4);
    a.alui(RSH, R2, 32);
    a.jmp(JGE, R9, R2, done);
    a.mov(R2, R9);
    load_at(a, S_OPT, 2, done);
    a.ldx(Size::B, R2, R10, S_OPT);
    a.jmpi(JEQ, R2, OPT_EOL, done);
    a.jmpi(JNE, R2, OPT_NOP, not_nop);
    a.alui(ADD, R9, 1);
    a.ja(stepped);
    a.bind(not_nop);
    a.ldx(Size::B, R3, R10, S_OPT_LEN);
    a.jmpi(JLT, R3, 2, done);
    a.mov(R4, R9);
    a.alu(ADD, R4, R3);
    a.ldx(Size::DW, R5, R7, scr::L4);
    a.alui(RSH, R5, 32);
    a.jmp(JGT, R4, R5, done);
}

/// The window scale and the MSS of a SYN: `scr::X[0]` = the scale (0xff where
/// none; at most 14), `scr::X[1]` = the MSS (0 where none); [`scr::MP`] =
/// [`HS_MP`] where it has an option of MPTCP (kind 30, any length and
/// subtype: in a SYN or a SYN-ACK only `MP_CAPABLE` and `MP_JOIN` may
/// be), else 0. The options are walked as the prototype walks them: from
/// byte 20 while below the end of the header, the value of an option
/// loaded on its own (1 byte for the scale, 2 for the MSS: an option of 3
/// bytes at the end of the frame, as a SYN without data ends with NOP WS,
/// is read). r0 to r5 and r9 used.
pub(super) fn syn_options(a: &mut Asm) {
    let done = a.label();
    a.movi(R2, 0xff);
    a.stx(Size::DW, R7, scr::X[0], R2);
    a.movi(R2, 0);
    a.stx(Size::DW, R7, scr::X[1], R2);
    a.stx(Size::DW, R7, scr::MP, R2);
    a.ldx(Size::DW, R9, R7, scr::L4);
    a.zext32(R9);
    a.alui(ADD, R9, TCP);
    for _ in 0..SYN_STEPS {
        let stepped = a.label();
        let not_ws = a.label();
        let not_mss = a.label();
        let not_mp = a.label();
        let ws_read = a.label();
        let mss_read = a.label();
        option(a, done, stepped);
        // The window scale (3, 3): its byte.
        a.jmpi(JNE, R2, OPT_WS, not_ws);
        a.jmpi(JNE, R3, 3, not_ws);
        a.mov(R2, R9);
        a.alui(ADD, R2, 2);
        load_at(a, S_OPT, 1, ws_read);
        let keep = a.label();
        a.ldx(Size::B, R2, R10, S_OPT);
        a.jmpi(JEQ, R2, 0xff, keep);
        a.jmpi(JLE, R2, 14, keep);
        a.movi(R2, 14);
        a.bind(keep);
        a.stx(Size::DW, R7, scr::X[0], R2);
        a.bind(ws_read);
        a.alui(ADD, R9, 3);
        a.ja(stepped);
        // The MSS (2, 4): its 2 bytes.
        a.bind(not_ws);
        a.jmpi(JNE, R2, OPT_MSS, not_mss);
        a.jmpi(JNE, R3, 4, not_mss);
        a.mov(R2, R9);
        a.alui(ADD, R2, 2);
        load_at(a, S_OPT, 2, mss_read);
        a.ldx(Size::H, R2, R10, S_OPT);
        a.swap16(R2);
        a.stx(Size::DW, R7, scr::X[1], R2);
        a.bind(mss_read);
        a.alui(ADD, R9, 4);
        a.ja(stepped);
        // MPTCP (30): its kind alone.
        a.bind(not_mss);
        a.jmpi(JNE, R2, OPT_MPTCP, not_mp);
        a.movi(R2, i32::from(HS_MP));
        a.stx(Size::DW, R7, scr::MP, R2);
        a.bind(not_mp);
        a.alu(ADD, R9, R3);
        a.bind(stepped);
    }
    a.bind(done);
}

/// On to `no` unless the connection (r8) counts: both sides of its
/// handshake passed (or it was made mid-stream), not ended. r2 used.
pub(super) fn tracked(a: &mut Asm, no: Label) {
    let yes = a.label();
    let hs = i32::from(HS_SYN | HS_SYNACK);
    a.ldx(Size::B, R2, R8, conn::STATE);
    a.alui(AND, R2, i32::from(ST_DONE));
    a.jmpi(JNE, R2, 0, no);
    a.ldx(Size::B, R2, R8, conn::FLAGS);
    a.alui(AND, R2, i32::from(CN_PACEONLY));
    a.jmpi(JNE, R2, 0, yes);
    a.ldx(Size::B, R2, R8, conn::HS_OUT);
    a.alui(AND, R2, hs);
    a.jmpi(JEQ, R2, 0, no);
    a.ldx(Size::B, R2, R8, conn::HS_IN);
    a.alui(AND, R2, hs);
    a.jmpi(JEQ, R2, 0, no);
    a.bind(yes);
}

/// The connection (r8) ends: what it still had in flight (where it counts)
/// leaves the sum of the tunnel (r7). r2 and r3 used.
pub(super) fn retire(a: &mut Asm, lanes: bool) {
    let done = a.label();
    tracked(a, done);
    a.ldx(Size::W, R2, R8, conn::SND_NXT);
    a.ldx(Size::W, R3, R8, conn::M);
    a.alu32(SUB, R2, R3);
    a.jmpi(JEQ, R2, 0, done);
    a.jmp32i(JGE, R2, HALF, done);
    a.movi(R3, 0);
    a.alu(SUB, R3, R2);
    fly_add(a, lanes, fly::INFLIGHT, R3, R2);
    a.bind(done);
    a.ldx(Size::B, R2, R8, conn::STATE);
    a.alui(OR, R2, i32::from(ST_DONE));
    a.stx(Size::B, R8, conn::STATE, R2);
}

/// A new entry for the connection of the key, from zeros (`flags`:
/// [`ANY`] or [`NOEXIST`]): r8 = the entry, r9 = what the update returned
/// (not 0: none made; with `NOEXIST`, another CPU made it meanwhile); on to
/// `failed` where there is none. r0 to r5 used.
pub(super) fn make(a: &mut Asm, flags: i32, failed: Label) {
    lookup(a, MAP_TUN_ZEROS, S_IDX + 4);
    a.jmpi(JEQ, R0, 0, failed);
    a.mov(R3, R0);
    a.ld_map_fd(R1, MAP_CONN);
    a.mov(R2, R7);
    a.alui(ADD, R2, i32::from(scr::KEY));
    a.movi(R4, flags);
    a.call(MAP_UPDATE_ELEM);
    a.mov(R9, R0);
    lookup_at(a, MAP_CONN, R7, scr::KEY);
    a.jmpi(JEQ, R0, 0, failed);
    a.mov(R8, R0);
}

/// A new entry where a SYN opens a connection ([`ANY`]: one that was there
/// ends, [`retire`], and its departure time stays: never before its queue;
/// `scr::X[2]` used): r8 = it; on to `failed` where there is none.
pub(super) fn opened(a: &mut Asm, lanes: bool, failed: Label) {
    let fresh = a.label();
    a.movi(R2, 0);
    a.jmpi(JEQ, R8, 0, fresh);
    fly_lane0(a, lanes);
    retire(a, lanes);
    a.ldx(Size::DW, R2, R8, conn::T_LAST);
    a.bind(fresh);
    a.stx(Size::DW, R7, scr::X[2], R2);
    make(a, ANY, failed);
    a.ldx(Size::DW, R2, R7, scr::X[2]);
    a.stx(Size::DW, R8, conn::T_LAST, R2);
}

/// The rate of a new connection (r8) until its first round ends: the free
/// share of the line. r2 and r3 used.
fn free_rate(a: &mut Asm) {
    a.ldx(Size::DW, R3, R10, S_CTL);
    a.ldx(Size::W, R2, R3, ctl::FREE_NPK);
    a.stx(Size::W, R8, conn::NS_PER_KIB, R2);
}

/// The block of the data into a tunnel (outgoing on it), r6 the skb: on to
/// `next`, always, the frame as it was but for its departure time
/// ([`departure`], written as `stamp` says). Nothing is left in the
/// registers. With the hold of the ACKs, its data teaches each connection
/// the sender's clock of timestamps ([`super::win::hold_learn`]).
///
/// A frame that [`not_tcp`] finds no TCP passes no gate: its bytes count
/// as no TCP where the tunnel has counters (the daemon reads them while it
/// measures, and then the gate is open), with one lookup.
pub(super) fn emit(
    a: &mut Asm,
    access: Access,
    stamp: Stamp,
    lanes: Option<PacerLanes>,
    hold_acks: Option<AckHold>,
    next: Label,
) {
    let nontcp = a.label();
    let other = a.label();
    let depart = a.label();
    not_tcp(a, access, other);
    gate(a, next);
    parse(a, access, Direction::Egress, nontcp);

    // The payload of the box's own sockets and that of forwarded frames
    // (which may still carry a socket: a veth keeps it).
    let fwd = a.label();
    let counted = a.label();
    a.ldx(Size::DW, R2, R7, scr::PAY);
    a.ldx(Size::DW, R3, R7, scr::HDRW);
    a.alui(RSH, R3, 32);
    a.jmpi(JEQ, R3, 0, fwd);
    add(a, stat::OWN_BYTES, R2);
    a.ja(counted);
    a.bind(fwd);
    add(a, stat::FWD_BYTES, R2);
    a.ldx(Size::DW, R2, R6, SKB_SK);
    a.jmpi(JEQ, R2, 0, counted);
    add1(a, stat::SK_FWD, R2);
    a.bind(counted);

    lookup_at(a, MAP_CONN, R7, scr::KEY);
    a.mov(R8, R0);

    // A SYN: a device behind this box (or the box) opens a connection, a
    // new entry; a SYN-ACK answers one from the other side (one sent again
    // only gets its time).
    let not_syn = a.label();
    let synack = a.label();
    let fill = a.label();
    let again = a.label();
    a.ldx(Size::DW, R2, R7, scr::HDRW);
    a.alui(AND, R2, SYN);
    a.jmpi(JEQ, R2, 0, not_syn);
    syn_options(a);
    a.ldx(Size::DW, R2, R7, scr::HDRW);
    a.alui(AND, R2, ACK);
    a.jmpi(JNE, R2, 0, synack);
    opened(a, lanes.is_some(), next);
    a.movi(R9, i32::from(HS_SYN));
    a.ja(fill);
    a.bind(synack);
    a.jmpi(JEQ, R8, 0, next);
    a.ldx(Size::B, R2, R8, conn::HS_OUT);
    a.alui(AND, R2, i32::from(HS_SYNACK));
    a.jmpi(JNE, R2, 0, again);
    a.movi(R9, i32::from(HS_SYNACK));
    a.bind(fill);
    let unscaled = a.label();
    a.ldx(Size::DW, R2, R7, scr::X[0]);
    a.jmpi(JEQ, R2, 0xff, unscaled);
    a.alui(OR, R9, i32::from(HS_WS));
    a.bind(unscaled);
    a.ldx(Size::DW, R2, R7, scr::MP);
    a.alu(OR, R9, R2);
    a.stx(Size::B, R8, conn::HS_OUT, R9);
    a.ldx(Size::DW, R2, R7, scr::HDRW);
    a.alui(RSH, R2, 32);
    a.ldx(Size::B, R3, R8, conn::FLAGS);
    a.alu(OR, R3, R2);
    a.stx(Size::B, R8, conn::FLAGS, R3);
    a.ldx(Size::DW, R2, R7, scr::X[1]);
    a.stx(Size::H, R8, conn::MSS, R2);
    a.ldx(Size::DW, R2, R7, scr::SEQ);
    a.stx(Size::W, R8, conn::ISN, R2);
    a.alui(ADD, R2, 1);
    for field in [
        conn::SND_NXT,
        conn::SND_UNA,
        conn::M,
        conn::SACK_HI,
        conn::ROUND_END,
        conn::GEN_NXT,
    ] {
        a.stx(Size::W, R8, field, R2);
    }
    generation_seen(a);
    a.ldx(Size::DW, R2, R7, scr::NOW);
    a.stx(Size::DW, R8, conn::LAST_NS, R2);
    free_rate(a);
    a.bind(again);
    a.movi(R9, 0);
    a.ja(depart);

    // Data of a connection not in the map: made mid-stream (the box did
    // not see it open: a restart, an eviction), counted, never rewritten.
    // A pure ACK of one does not make it.
    let have = a.label();
    a.bind(not_syn);
    a.jmpi(JNE, R8, 0, have);
    a.ldx(Size::DW, R2, R7, scr::PAY);
    a.jmpi(JEQ, R2, 0, next);
    make(a, NOEXIST, next);
    a.jmpi(JNE, R9, 0, have);
    a.ldx(Size::DW, R2, R7, scr::HDRW);
    a.alui(RSH, R2, 32);
    a.alui(OR, R2, i32::from(CN_PACEONLY));
    a.stx(Size::B, R8, conn::FLAGS, R2);
    a.ldx(Size::DW, R2, R7, scr::SEQ);
    for field in [
        conn::ISN,
        conn::SND_NXT,
        conn::SND_UNA,
        conn::M,
        conn::SACK_HI,
        conn::ROUND_END,
        conn::GEN_NXT,
    ] {
        a.stx(Size::W, R8, field, R2);
    }
    generation_seen(a);
    // Never at an allowance of the box.
    a.movi(R2, -2);
    a.stx(Size::W, R8, conn::LIM_ROUND, R2);
    a.ldx(Size::DW, R2, R7, scr::NOW);
    a.stx(Size::DW, R8, conn::LAST_NS, R2);
    free_rate(a);
    // Its departure times behind every queue of the tunnel: from the
    // latest of now and t_hi (its entry may have gone while a queue of it
    // waits in fq).
    let behind = a.label();
    a.ldx(Size::DW, R0, R10, S_FLY);
    a.ldx(Size::DW, R2, R7, scr::NOW);
    a.ldx(Size::DW, R3, R0, tstate::T_HI);
    a.jmp(JLE, R3, R2, behind);
    a.mov(R2, R3);
    a.bind(behind);
    a.stx(Size::DW, R8, conn::T_LAST, R2);
    add1(a, stat::PACEONLY_NEW, R2);
    a.bind(have);
    if let Some(lanes) = lanes {
        lane_of(a, lanes);
    }

    // A RST: the connection ends; its entry goes after its departure time
    // is set (never before its queue).
    let alive = a.label();
    a.movi(R9, 0);
    a.ldx(Size::DW, R2, R7, scr::HDRW);
    a.alui(AND, R2, RST);
    a.jmpi(JEQ, R2, 0, alive);
    retire(a, lanes.is_some());
    a.movi(R9, 1);
    a.alui(LSH, R9, 32);
    a.ja(depart);
    a.bind(alive);
    tracked(a, depart);
    // Data sent before the phase of the controller changed belongs to the
    // phase before.
    let same = a.label();
    a.ldx(Size::DW, R3, R10, S_CTL);
    a.ldx(Size::W, R3, R3, ctl::GENERATION);
    a.ldx(Size::W, R2, R8, conn::GEN_SEEN);
    a.jmp(JEQ, R2, R3, same);
    a.ldx(Size::W, R2, R8, conn::SND_NXT);
    a.stx(Size::W, R8, conn::GEN_NXT, R2);
    a.stx(Size::W, R8, conn::GEN_SEEN, R3);
    a.bind(same);
    if hold_acks.is_some() {
        super::win::hold_learn(a);
    }
    data(a, lanes, hold_acks.is_some(), depart);
    a.bind(depart);
    departure(a, stamp, next);

    a.bind(nontcp);
    a.ldx(Size::W, R2, R6, SKB_LEN);
    add(a, stat::NONTCP_BYTES, R2);
    a.ja(next);

    // No TCP by its first bytes: the counters of lane 0 alone.
    a.bind(other);
    a.ldx(Size::W, R2, R6, SKB_IFINDEX);
    a.stx(Size::DW, R10, S_IDX, R2);
    lookup(a, MAP_TUN_STAT, S_IDX);
    a.jmpi(JEQ, R0, 0, next);
    a.ldx(Size::W, R2, R6, SKB_LEN);
    a.atomic_add(Size::DW, R0, stat::NONTCP_BYTES, R2);
}

/// The generation of the controller is the one the connection (r8) saw
/// (`gen_seen`). r2 used.
fn generation_seen(a: &mut Asm) {
    a.ldx(Size::DW, R2, R10, S_CTL);
    a.ldx(Size::W, R2, R2, ctl::GENERATION);
    a.stx(Size::W, R8, conn::GEN_SEEN, R2);
}

/// Where [`old_data`] goes back to: the new data after it, or the end.
const BACK_TO_NEW: i32 = 1;
const BACK_TO_END: i32 = 2;

/// The data (or FIN) of a connection that counts (r8): new data (beyond
/// what was sent: in flight, after a gap the gap a hole, the timed segment
/// where none is), old data (sent before or first seen in a hole), the
/// FIN; then on to `next` with r9 the end of the timed segment (0: none).
/// A pure ACK or window update goes on at once (r9 0 as it came).
fn data(a: &mut Asm, lanes: Option<PacerLanes>, hold: bool, next: Label) {
    let new = a.label();
    let old = a.label();
    let end = a.label();
    let old_data_at = a.label();
    // r1 = FIN, r2 = the payload.
    a.ldx(Size::DW, R1, R7, scr::HDRW);
    a.alui(AND, R1, FIN);
    a.ldx(Size::DW, R2, R7, scr::PAY);
    a.mov(R0, R2);
    a.alu(OR, R0, R1);
    a.jmpi(JEQ, R0, 0, next);
    let counted = a.label();
    a.ldx(Size::B, R3, R8, conn::FLAGS);
    a.alui(AND, R3, i32::from(CN_PACEONLY));
    a.jmpi(JEQ, R3, 0, counted);
    add(a, stat::PACEONLY_BYTES, R2);
    a.bind(counted);
    // r3 = seq, r4 = its end (with the FIN), r5 = the segment (of a GSO
    // packet its size, else the payload, at least 1), r1 = the segments,
    // r0 = the highest sent (snd_nxt).
    a.ldx(Size::DW, R3, R7, scr::SEQ);
    a.mov(R4, R3);
    a.alu(ADD, R4, R2);
    a.alu(ADD, R4, R1);
    a.zext32(R4);
    let seg = a.label();
    a.ldx(Size::W, R5, R6, SKB_GSO_SIZE);
    a.jmpi(JNE, R5, 0, seg);
    a.mov(R5, R2);
    a.jmpi(JNE, R5, 0, seg);
    a.movi(R5, 1);
    a.bind(seg);
    let segs = a.label();
    a.ldx(Size::W, R1, R6, SKB_GSO_SEGS);
    a.jmpi(JGT, R1, 1, segs);
    a.movi(R1, 1);
    a.bind(segs);
    // The segments of new data: all of them (fewer where the frame
    // repeats some).
    a.stx(Size::DW, R7, scr::X[4], R1);
    a.ldx(Size::W, R0, R8, conn::SND_NXT);
    not_before(a, R0, R4, R2, old);

    // New data, beyond what was sent. A gap before it: lost or reordered
    // before the box, a hole (a timed segment beyond it would wait for its
    // repair).
    let gap = a.label();
    let grew = a.label();
    before(a, R0, R3, R2, gap);
    before(a, R3, R0, R2, grew);
    a.ja(new);
    a.bind(gap);
    hole_add(a, R0, R3);
    a.sti(Size::DW, R8, conn::RTT_MARK, 0);
    a.ja(new);
    // Partly sent before: a retransmission that grew. Its old part (from
    // snd_una on) is old data, its segments but one at most.
    a.bind(grew);
    let from = a.label();
    a.ldx(Size::W, R2, R8, conn::SND_UNA);
    not_before(a, R3, R2, R9, from);
    a.mov(R3, R2);
    a.bind(from);
    not_before(a, R3, R0, R2, new);
    a.mov(R2, R0);
    a.alu32(SUB, R2, R3);
    a.alu(ADD, R2, R5);
    a.alui(ADD, R2, -1);
    a.alu(DIV, R2, R5);
    a.mov(R4, R1);
    a.alui(ADD, R4, -1);
    let olds = a.label();
    a.jmp(JLE, R2, R4, olds);
    a.mov(R2, R4);
    a.bind(olds);
    a.mov(R4, R1);
    a.alu(SUB, R4, R2);
    a.stx(Size::DW, R7, scr::X[4], R4);
    let some = a.label();
    a.jmpi(JNE, R2, 0, some);
    a.movi(R2, 1);
    a.bind(some);
    a.alui(LSH, R0, 32);
    a.alu(OR, R0, R3);
    a.stx(Size::DW, R7, scr::X[0], R0);
    a.alui(LSH, R2, 32);
    a.alu(OR, R2, R5);
    a.stx(Size::DW, R7, scr::X[1], R2);
    a.movi(R2, BACK_TO_NEW);
    a.stx(Size::DW, R7, scr::X[2], R2);
    a.ja(old_data_at);

    // Not beyond what was sent: data below it not yet acked, a first
    // sighting (in a hole) or sent again (a window probe or keepalive
    // carries old or no data).
    a.bind(old);
    a.movi(R9, 0);
    a.ldx(Size::DW, R2, R7, scr::PAY);
    a.jmpi(JEQ, R2, 0, end);
    a.ldx(Size::W, R2, R8, conn::SND_UNA);
    not_before(a, R2, R4, R0, end);
    let from_una = a.label();
    not_before(a, R3, R2, R0, from_una);
    a.mov(R3, R2);
    a.bind(from_una);
    a.alui(LSH, R4, 32);
    a.alu(OR, R4, R3);
    a.stx(Size::DW, R7, scr::X[0], R4);
    a.alui(LSH, R1, 32);
    a.alu(OR, R1, R5);
    a.stx(Size::DW, R7, scr::X[1], R1);
    a.movi(R2, BACK_TO_END);
    a.stx(Size::DW, R7, scr::X[2], R2);

    a.bind(old_data_at);
    old_data(a, lanes, hold, new, end);

    // The new data counted: in flight, sent, its segments; the connection
    // active in this epoch; r9 = the end of the timed segment (0: none).
    a.bind(new);
    a.ldx(Size::W, R0, R8, conn::SND_NXT);
    a.ldx(Size::DW, R3, R7, scr::SEQ);
    a.ldx(Size::DW, R2, R7, scr::PAY);
    a.ldx(Size::DW, R1, R7, scr::HDRW);
    a.alui(AND, R1, FIN);
    a.mov(R4, R3);
    a.alu(ADD, R4, R2);
    a.alu(ADD, R4, R1);
    a.zext32(R4);
    mark(a);
    a.stx(Size::W, R8, conn::SND_NXT, R4);
    a.alu32(SUB, R4, R0);
    fly_add(a, lanes.is_some(), fly::INFLIGHT, R4, R0);
    add(a, stat::SENT, R4);
    let segs = a.label();
    a.ldx(Size::DW, R1, R7, scr::X[4]);
    a.jmpi(JNE, R1, 0, segs);
    a.movi(R1, 1);
    a.bind(segs);
    add(a, stat::SENT_SEGS, R1);
    a.ldx(Size::DW, R1, R10, S_CTL);
    a.ldx(Size::W, R1, R1, ctl::EPOCH);
    a.ldx(Size::W, R2, R8, conn::ACT_EPOCH);
    a.jmp(JEQ, R2, R1, end);
    a.stx(Size::W, R8, conn::ACT_EPOCH, R1);
    add1(a, stat::ACT, R1);
    a.ldx(Size::B, R1, R8, conn::FLAGS);
    a.alui(AND, R1, i32::from(CN_OWN));
    a.jmpi(JEQ, R1, 0, end);
    add(a, stat::ACT_OWN, R1);

    // The FIN; the time; the timed segment with the time it leaves.
    a.bind(end);
    let open = a.label();
    a.ldx(Size::DW, R1, R7, scr::HDRW);
    a.alui(AND, R1, FIN);
    a.jmpi(JEQ, R1, 0, open);
    a.ldx(Size::B, R1, R8, conn::HS_OUT);
    a.alui(OR, R1, i32::from(HS_FIN));
    a.stx(Size::B, R8, conn::HS_OUT, R1);
    a.bind(open);
    a.ldx(Size::DW, R1, R7, scr::NOW);
    a.stx(Size::DW, R8, conn::LAST_NS, R1);
    a.ja(next);
}

/// The departure time of the frame (r8 its connection; r9 the end of its
/// timed segment, 0: none, | 1 << 32 where its entry goes after it: a
/// RST), as the prototype gives it, then on to `next`:
///
/// * the tunnel paces ([`CF_PACE`]: fq is its root qdisc) and acts
///   ([`CF_ON`], not [`CF_MEASURE`], the lease holds): the time of the
///   frame of the connection before (`t_last`) and the payload at the rate
///   of the connection (`ns_per_kib`); where that is further ahead of now
///   than the lead limit (`lead_max` at its cap, else `lead_ramp`), the
///   line rate behind its queue instead, for the connection until its
///   round ends (a hit, [`stat::CAPPED`]: no delay line);
/// * it paces and does not act (the lease lapsed, or the daemon turned it
///   off): behind a queue of the connection that still waits, at the line
///   rate, but no later than [`off_deadline`] (then at the queue's end);
///   none once the queue left;
/// * else none.
///
/// Never earlier than the frame's own time (a departure time of a sender,
/// at most 1 s ahead), nor than `t_last`: fq sorts a frame with an earlier
/// time before those of its flow that wait (pacing, an own time below
/// `t_last` is raised to it, [`stat::STALE`]). A time ahead of now is
/// written where it is not the frame's own ([`set_time`]); `t_last` = the
/// time fq sorts the frame by. Pacing, the latest time of the tunnel goes
/// into [`tstate::T_HI`] (rounded up: one store per ms at most), the lead
/// of a frame with payload is counted. The timed segment gets the time it
/// leaves. r0 to r5 and r9 used.
fn departure(a: &mut Asm, stamp: Stamp, next: Label) {
    let plain = a.label();
    let off = a.label();
    let timed = a.label();
    // r1 = now, r3 = the frame's own time where it is ahead by at most a
    // second, else now.
    let own = a.label();
    a.ldx(Size::DW, R1, R7, scr::NOW);
    a.ldx(Size::DW, R2, R6, SKB_TSTAMP);
    a.mov(R3, R1);
    a.jmp(JLE, R2, R1, own);
    a.mov(R4, R1);
    a.alui(ADD, R4, NS_PER_SEC);
    a.jmp(JGT, R2, R4, own);
    a.mov(R3, R2);
    a.bind(own);
    // r4 = t_last, r5 = the control entry.
    a.ldx(Size::DW, R4, R8, conn::T_LAST);
    a.ldx(Size::DW, R5, R10, S_CTL);
    a.ldx(Size::W, R0, R5, ctl::FLAGS);
    a.mov(R2, R0);
    a.alui(AND, R2, CF_PACE as i32);
    a.jmpi(JEQ, R2, 0, plain);
    a.alui(AND, R0, (CF_ON | CF_MEASURE) as i32);
    a.jmpi(JNE, R0, CF_ON as i32, off);
    a.ldx(Size::DW, R0, R5, ctl::LEASE_NS);
    a.jmp(JGT, R1, R0, off);
    // Paced: r2 = t_last and the payload at the rate of the connection;
    // r0 = now and the lead limit (where it is 0, its default added to it:
    // no constant goes into r0 but what a program returns).
    let ramp = a.label();
    let limit = a.label();
    let within = a.label();
    a.ldx(Size::DW, R2, R7, scr::PAY);
    a.ldx(Size::W, R0, R8, conn::NS_PER_KIB);
    a.alu(MUL, R2, R0);
    a.alui(RSH, R2, 10);
    a.alu(ADD, R2, R4);
    a.ldx(Size::B, R0, R8, conn::AT_CAP);
    a.jmpi(JEQ, R0, 0, ramp);
    a.ldx(Size::W, R0, R5, ctl::LEAD_MAX);
    a.jmpi(JNE, R0, 0, limit);
    a.alui(ADD, R0, LEAD_MAX_DEFAULT_NS as i32);
    a.ja(limit);
    a.bind(ramp);
    a.ldx(Size::W, R0, R5, ctl::LEAD_RAMP);
    a.jmpi(JNE, R0, 0, limit);
    a.alui(ADD, R0, LEAD_RAMP_DEFAULT_NS as i32);
    a.bind(limit);
    a.alu(ADD, R0, R1);
    a.jmp(JLE, R2, R0, within);
    // Too far ahead: the rate is below what arrives.
    a.ldx(Size::W, R0, R5, ctl::LINE_NPK);
    a.stx(Size::W, R8, conn::NS_PER_KIB, R0);
    add1(a, stat::CAPPED, R2);
    drain(a);
    a.bind(within);
    a.jmp(JGE, R2, R3, timed);
    a.mov(R2, R3);
    a.ja(timed);
    // Not acting: behind a queue that still waits, at the line rate, not
    // past the deadline (then at the queue's end).
    let later = a.label();
    a.bind(off);
    a.jmp(JLE, R4, R1, plain);
    drain(a);
    a.jmp(JGE, R2, R3, later);
    a.mov(R2, R3);
    a.bind(later);
    off_deadline(a, R5, R0, R1);
    a.jmp(JLE, R2, R0, timed);
    a.mov(R2, R4);
    a.jmp(JGE, R2, R3, timed);
    a.mov(R2, R3);
    a.ja(timed);
    a.bind(plain);
    a.mov(R2, R3);
    a.bind(timed);

    // r2 = the time. Ahead of now: written where it is not the frame's own.
    let past = a.label();
    let stamped = a.label();
    a.stx(Size::DW, R7, scr::T, R2);
    a.ldx(Size::DW, R1, R7, scr::NOW);
    a.ldx(Size::DW, R3, R6, SKB_TSTAMP);
    a.jmp(JLE, R2, R1, past);
    a.stx(Size::DW, R8, conn::T_LAST, R2);
    a.jmp(JEQ, R2, R3, stamped);
    set_time(a, stamp, (R7, scr::T));
    a.ja(stamped);
    // Not ahead: fq sorts the frame by its own time (at most a second
    // ahead), raised to t_last where it would go before what waits
    // (pacing); else by now.
    let none = a.label();
    let kept = a.label();
    a.bind(past);
    a.jmpi(JEQ, R3, 0, none);
    a.mov(R4, R1);
    a.alui(ADD, R4, NS_PER_SEC);
    a.jmp(JGT, R3, R4, none);
    a.ldx(Size::DW, R4, R8, conn::T_LAST);
    a.ldx(Size::DW, R5, R10, S_CTL);
    a.ldx(Size::W, R5, R5, ctl::FLAGS);
    a.alui(AND, R5, CF_PACE as i32);
    a.jmpi(JEQ, R5, 0, kept);
    a.jmp(JGE, R3, R4, kept);
    add1(a, stat::STALE, R2);
    set_time(a, stamp, (R8, conn::T_LAST));
    a.ja(stamped);
    a.bind(kept);
    a.stx(Size::DW, R8, conn::T_LAST, R3);
    a.ja(stamped);
    a.bind(none);
    a.stx(Size::DW, R8, conn::T_LAST, R2);
    a.bind(stamped);

    // Pacing: the latest time of the tunnel; the lead of a frame with
    // payload.
    let marked = a.label();
    let highest = a.label();
    let ahead = a.label();
    a.ldx(Size::DW, R2, R10, S_CTL);
    a.ldx(Size::W, R2, R2, ctl::FLAGS);
    a.alui(AND, R2, CF_PACE as i32);
    a.jmpi(JEQ, R2, 0, marked);
    a.ldx(Size::DW, R0, R10, S_FLY);
    a.ldx(Size::DW, R2, R7, scr::T);
    a.ldx(Size::DW, R3, R0, tstate::T_HI);
    a.jmp(JLE, R2, R3, highest);
    a.alui(OR, R2, T_HI_MASK);
    a.alui(ADD, R2, 1);
    a.stx(Size::DW, R0, tstate::T_HI, R2);
    a.bind(highest);
    a.ldx(Size::DW, R2, R7, scr::PAY);
    a.jmpi(JEQ, R2, 0, marked);
    a.ldx(Size::DW, R2, R7, scr::T);
    a.ldx(Size::DW, R1, R7, scr::NOW);
    a.jmp(JGT, R2, R1, ahead);
    a.mov(R1, R2);
    a.bind(ahead);
    a.alu(SUB, R2, R1);
    lead_count(a);
    a.bind(marked);

    // The timed segment, with the time it leaves.
    let unmarked = a.label();
    a.mov(R2, R9);
    a.zext32(R2);
    a.jmpi(JEQ, R2, 0, unmarked);
    a.ldx(Size::DW, R1, R7, scr::T);
    a.alui(RSH, R1, 10);
    a.zext32(R1);
    a.alui(LSH, R2, 32);
    a.alu(OR, R2, R1);
    a.stx(Size::DW, R8, conn::RTT_MARK, R2);
    a.bind(unmarked);
    // A RST: the entry goes.
    a.alui(RSH, R9, 32);
    a.jmpi(JEQ, R9, 0, next);
    a.ld_map_fd(R1, MAP_CONN);
    a.mov(R2, R7);
    a.alui(ADD, R2, i32::from(scr::KEY));
    a.call(MAP_DELETE_ELEM);
    a.ja(next);
}

/// r2 = where the frame goes behind the queue of its connection at the
/// line rate: `t_last` (r4) and its payload at `line_npk` (r5 the control
/// entry) where `t_last` is ahead of now (r1), else now. r0 used.
fn drain(a: &mut Asm) {
    let done = a.label();
    a.mov(R2, R1);
    a.jmp(JLE, R4, R1, done);
    a.ldx(Size::DW, R2, R7, scr::PAY);
    a.ldx(Size::W, R0, R5, ctl::LINE_NPK);
    a.alu(MUL, R2, R0);
    a.alui(RSH, R2, 10);
    a.alu(ADD, R2, R4);
    a.bind(done);
}

/// The departure time at `at` (a register and an offset: on the stack, in
/// the connection) into the frame: with the helper (and its clock), the
/// store where it refuses the frame (counted, [`stat::SETERR`]); or the
/// store alone ([`Stamp::Store`]). r0 to r5 used.
fn set_time(a: &mut Asm, stamp: Stamp, (base, off): (u8, i16)) {
    a.ldx(Size::DW, R2, base, off);
    match stamp {
        Stamp::Store => a.stx(Size::DW, R6, SKB_TSTAMP, R2),
        Stamp::Helper => {
            let done = a.label();
            a.mov(R1, R6);
            a.movi(R3, BPF_SKB_CLOCK_MONOTONIC);
            a.call(SKB_SET_TSTAMP);
            a.jmpi(JEQ, R0, 0, done);
            a.ldx(Size::DW, R2, base, off);
            a.stx(Size::DW, R6, SKB_TSTAMP, R2);
            add1(a, stat::SETERR, R2);
            a.bind(done);
        }
    }
}

/// The lead of a paced frame with payload (r2, ns): into the sum, and into
/// its bucket ([`LEAD_BOUNDS_MS`]). r3 used.
fn lead_count(a: &mut Asm) {
    let done = a.label();
    add(a, stat::LEAD_SUM, R2);
    for (i, ms) in LEAD_BOUNDS_MS.into_iter().enumerate() {
        let above = a.label();
        let bound = i32::try_from(ms * 1_000_000).unwrap_or(i32::MAX);
        a.jmpi(JGE, R2, bound, above);
        add1(a, stat::LEAD_B[i], R3);
        a.ja(done);
        a.bind(above);
    }
    add1(a, stat::LEAD_B[LEAD_BOUNDS_MS.len()], R3);
    a.bind(done);
}

/// r9 = the end of the segment to time (the first of the frame, not its
/// end: a GSO packet's end adds its own time at the bottleneck), where the
/// new data starts at the highest sent (r3 seq, r0 snd_nxt), no hole is
/// open and no timed segment is pending (or the pending one is stale);
/// else 0. r1, r2 the payload, r5 used.
fn mark(a: &mut Asm) {
    let no = a.label();
    let yes = a.label();
    let done = a.label();
    before(a, R3, R0, R1, no);
    holes_live(a, no);
    a.ldx(Size::DW, R1, R8, conn::RTT_MARK);
    a.jmpi(JEQ, R1, 0, yes);
    a.ldx(Size::DW, R5, R7, scr::NOW);
    a.alui(RSH, R5, 10);
    a.alu32(SUB, R5, R1);
    a.jmp32i(JSLE, R5, MARK_STALE, no);
    a.bind(yes);
    let first = a.label();
    let some = a.label();
    a.mov(R9, R2);
    a.ldx(Size::W, R1, R6, SKB_GSO_SIZE);
    a.jmpi(JEQ, R1, 0, first);
    a.jmp(JLE, R9, R1, first);
    a.mov(R9, R1);
    a.bind(first);
    a.jmpi(JNE, R9, 0, some);
    // A FIN.
    a.movi(R9, 1);
    a.bind(some);
    a.alu(ADD, R9, R3);
    a.zext32(R9);
    a.ja(done);
    a.bind(no);
    a.movi(R9, 0);
    a.bind(done);
}

/// On to `yes` where a hole of the connection is open (its end beyond the
/// cumulative ACK). r1 and r5 used.
fn holes_live(a: &mut Asm, yes: Label) {
    for (i, bit) in [HOLE0, HOLE1].into_iter().enumerate() {
        let closed = a.label();
        a.ldx(Size::B, R5, R8, conn::HOLES);
        a.alui(AND, R5, i32::from(bit));
        a.jmpi(JEQ, R5, 0, closed);
        a.ldx(Size::W, R5, R8, conn::HOLE_HI[i]);
        a.ldx(Size::W, R1, R8, conn::SND_UNA);
        before(a, R1, R5, R1, yes);
        a.bind(closed);
    }
}

/// The gap [`lo`, `hi`) (registers, kept) never seen by the box: into a
/// free slot of the holes (none, or its end the cumulative ACK passed),
/// else counted ([`stat::HOLE_FULL`]). r1, r2, r4 used.
fn hole_add(a: &mut Asm, lo: u8, hi: u8) {
    let done = a.label();
    let put = [a.label(), a.label()];
    a.ldx(Size::W, R1, R8, conn::SND_UNA);
    for (i, bit) in [HOLE0, HOLE1].into_iter().enumerate() {
        a.ldx(Size::B, R2, R8, conn::HOLES);
        a.alui(AND, R2, i32::from(bit));
        a.jmpi(JEQ, R2, 0, put[i]);
        a.ldx(Size::W, R2, R8, conn::HOLE_HI[i]);
        not_before(a, R1, R2, R4, put[i]);
    }
    add1(a, stat::HOLE_FULL, R2);
    a.ja(done);
    for (i, bit) in [HOLE0, HOLE1].into_iter().enumerate() {
        a.bind(put[i]);
        a.stx(Size::W, R8, conn::HOLE_LO[i], lo);
        a.stx(Size::W, R8, conn::HOLE_HI[i], hi);
        a.ldx(Size::B, R2, R8, conn::HOLES);
        a.alui(OR, R2, i32::from(bit));
        a.stx(Size::B, R8, conn::HOLES, R2);
        if i == 0 {
            a.ja(done);
        }
    }
    a.bind(done);
}

/// What of [s, e) (r1, r2, kept) lies in the hole `i` of the connection
/// (r8): r9 += it, and the hole shrinks by it (filled, from the left, from
/// the right, or split in the middle: its right part into the other slot
/// where that is free, else counted as [`stat::HOLE_FULL`]). r0, r3 to r5
/// used.
fn hole_take(a: &mut Asm, i: usize) {
    let j = 1 - i;
    let (bit, other) = if i == 0 {
        (HOLE0, HOLE1)
    } else {
        (HOLE1, HOLE0)
    };
    let done = a.label();
    let after_lo = a.label();
    let left = a.label();
    let middle = a.label();
    let put = a.label();
    a.ldx(Size::B, R0, R8, conn::HOLES);
    a.alui(AND, R0, i32::from(bit));
    a.jmpi(JEQ, R0, 0, done);
    // r3 = its start (not below the cumulative ACK), r4 its end, r5 the
    // cumulative ACK; a hole it passed is none.
    a.ldx(Size::W, R3, R8, conn::HOLE_LO[i]);
    a.ldx(Size::W, R4, R8, conn::HOLE_HI[i]);
    a.ldx(Size::W, R5, R8, conn::SND_UNA);
    not_before(a, R5, R4, R0, done);
    let lo = a.label();
    not_before(a, R3, R5, R0, lo);
    a.mov(R3, R5);
    a.bind(lo);
    before(a, R3, R1, R0, after_lo);
    // From its start: filled, or from the left.
    before(a, R2, R4, R0, left);
    not_before(a, R3, R4, R0, done);
    a.ldx(Size::B, R0, R8, conn::HOLES);
    a.alui(AND, R0, i32::from(!bit));
    a.stx(Size::B, R8, conn::HOLES, R0);
    a.mov(R0, R4);
    a.alu32(SUB, R0, R3);
    a.alu(ADD, R9, R0);
    a.ja(done);
    a.bind(left);
    not_before(a, R3, R2, R0, done);
    a.stx(Size::W, R8, conn::HOLE_LO[i], R2);
    a.mov(R0, R2);
    a.alu32(SUB, R0, R3);
    a.alu(ADD, R9, R0);
    a.ja(done);
    // After its start: from the right, or in the middle.
    a.bind(after_lo);
    before(a, R2, R4, R0, middle);
    not_before(a, R1, R4, R0, done);
    a.stx(Size::W, R8, conn::HOLE_HI[i], R1);
    a.mov(R0, R4);
    a.alu32(SUB, R0, R1);
    a.alu(ADD, R9, R0);
    a.ja(done);
    a.bind(middle);
    not_before(a, R1, R2, R0, done);
    a.stx(Size::W, R8, conn::HOLE_HI[i], R1);
    a.mov(R0, R2);
    a.alu32(SUB, R0, R1);
    a.alu(ADD, R9, R0);
    a.ldx(Size::B, R0, R8, conn::HOLES);
    a.alui(AND, R0, i32::from(other));
    a.jmpi(JEQ, R0, 0, put);
    a.ldx(Size::W, R0, R8, conn::HOLE_HI[j]);
    not_before(a, R5, R0, R3, put);
    add1(a, stat::HOLE_FULL, R3);
    a.ja(done);
    a.bind(put);
    a.stx(Size::W, R8, conn::HOLE_LO[j], R2);
    a.stx(Size::W, R8, conn::HOLE_HI[j], R4);
    a.ldx(Size::B, R0, R8, conn::HOLES);
    a.alui(OR, R0, i32::from(other));
    a.stx(Size::B, R8, conn::HOLES, R0);
    a.bind(done);
}

/// Old data [s, e) (`scr::X[0]`: s | e << 32; s not below the cumulative
/// ACK), in segments of `seg` bytes, `n` of them at most (`scr::X[1]`: seg |
/// n << 32): first sightings (what lay in a hole: lost or reordered before
/// the box) and segments sent again (the rest: the connection's
/// retransmissions, its timed segment given up, Karn; those the window of
/// the tunnel answers for, [`ctl_retrans`], and the probe's [`cut`]). Then
/// back to `new` or `end` (`scr::X[2]`, [`BACK_TO_NEW`] or [`BACK_TO_END`];
/// r9 = 0 there). With the hold of the ACKs (`hold`), a first sighting
/// ends the hold of the connection ([`super::win::hold_late`]). r0 to r5
/// and r9 used.
fn old_data(a: &mut Asm, lanes: Option<PacerLanes>, hold: bool, new: Label, end: Label) {
    a.ldx(Size::DW, R1, R7, scr::X[0]);
    a.mov(R2, R1);
    a.zext32(R1);
    a.alui(RSH, R2, 32);
    a.movi(R9, 0);
    hole_take(a, 0);
    hole_take(a, 1);
    // r3 = seg (at least 1), r4 = n; r5 = the segments: of the length, at
    // most n, at least 1.
    a.ldx(Size::DW, R3, R7, scr::X[1]);
    a.mov(R4, R3);
    a.zext32(R3);
    a.alui(RSH, R4, 32);
    let seg = a.label();
    a.jmpi(JNE, R3, 0, seg);
    a.movi(R3, 1);
    a.bind(seg);
    a.mov(R5, R2);
    a.alu32(SUB, R5, R1);
    a.alu(ADD, R5, R3);
    a.alui(ADD, R5, -1);
    a.alu(DIV, R5, R3);
    let most = a.label();
    a.jmp(JLE, R5, R4, most);
    a.mov(R5, R4);
    a.bind(most);
    let least = a.label();
    a.jmpi(JNE, R5, 0, least);
    a.movi(R5, 1);
    a.bind(least);
    // r0 = those first seen (of what lay in a hole).
    a.mov(R0, R9);
    a.alu(ADD, R0, R3);
    a.alui(ADD, R0, -1);
    a.alu(DIV, R0, R3);
    let late = a.label();
    a.jmp(JLE, R0, R5, late);
    a.mov(R0, R5);
    a.bind(late);
    let none_late = a.label();
    a.jmpi(JEQ, R0, 0, none_late);
    add(a, stat::LATE_SEGS, R0);
    if hold {
        super::win::hold_late(a);
    }
    a.bind(none_late);
    let back = a.label();
    a.alu(SUB, R5, R0);
    a.jmpi(JEQ, R5, 0, back);
    a.ldx(Size::W, R1, R8, conn::RETRANS);
    a.alu(ADD, R1, R5);
    a.stx(Size::W, R8, conn::RETRANS, R1);
    a.sti(Size::DW, R8, conn::RTT_MARK, 0);
    add(a, stat::RETRANS_SEGS, R5);
    ctl_retrans(a, back);
    fly_add(a, lanes.is_some(), fly::RETRANS_CTL, R5, R1);
    if lanes.is_some() {
        // (Those of connections the tunnel's window bound: its cut's.)
        let lane_bound = a.label();
        a.ldx(Size::B, R1, R8, conn::BOUND);
        a.jmpi(JNE, R1, 0, lane_bound);
        fly_add(a, lanes.is_some(), fly::RETRANS_TUN, R5, R1);
        a.bind(lane_bound);
    }
    cut(a, lanes, back);
    a.bind(back);
    a.ldx(Size::DW, R1, R7, scr::X[2]);
    a.jmpi(JEQ, R1, BACK_TO_NEW, new);
    a.movi(R9, 0);
    a.ja(end);
}

/// On to `no` unless the retransmission (of old data from the low half of
/// `scr::X[0]` on) counts toward the window of the tunnel and the probe's cut
/// (`retrans_ctl`): the box rewrites the window of the connection
/// ([`ST_OURS`]), it had 0.8 of its cap in flight (now, or at its most in
/// this round or the last: the sender's recovery may have lowered it by the
/// repair), and the data was sent in this generation (not before
/// `gen_nxt`). r0 to r4 used.
fn ctl_retrans(a: &mut Asm, no: Label) {
    let positive = a.label();
    a.ldx(Size::B, R1, R8, conn::STATE);
    a.alui(AND, R1, i32::from(ST_OURS));
    a.jmpi(JEQ, R1, 0, no);
    a.ldx(Size::W, R1, R8, conn::SND_NXT);
    a.ldx(Size::W, R2, R8, conn::M);
    a.alu32(SUB, R1, R2);
    a.jmp32i(JLT, R1, HALF, positive);
    a.movi(R1, 0);
    a.bind(positive);
    for most in [conn::MAX_IN, conn::LAST_MAX_IN] {
        let less = a.label();
        a.ldx(Size::W, R2, R8, most);
        a.jmp(JLE, R2, R1, less);
        a.mov(R1, R2);
        a.bind(less);
    }
    a.alui(MUL, R1, 5);
    a.ldx(Size::W, R2, R8, conn::CAP);
    a.alui(LSH, R2, 2);
    a.jmp(JLT, R1, R2, no);
    a.ldx(Size::DW, R1, R7, scr::X[0]);
    a.zext32(R1);
    a.ldx(Size::W, R2, R8, conn::GEN_NXT);
    before(a, R1, R2, R3, no);
}

/// The probe's cut (DESIGN 1.2), then on to `done`: where the tunnel acts
/// with the cut armed ([`CF_CUT`] and [`CF_ON`], not [`CF_MEASURE`], the
/// lease holds), the retransmissions counted since its generation began
/// reach `cut_segs` and the generation was not cut yet, the window of the
/// tunnel falls at once to its in flight times `h_cut` (16.16): into
/// [`tstate::CUT`] with the generation (`generation ^ CUT_TAG` in the high
/// half: a state of zeros matches none) in one store; the in flight, the
/// time and the count with it. r0 to r5 and r9 used.
fn cut(a: &mut Asm, lanes: Option<PacerLanes>, done: Label) {
    let positive = a.label();
    let fits = a.label();
    a.ldx(Size::DW, R1, R10, S_CTL);
    a.ldx(Size::W, R2, R1, ctl::FLAGS);
    a.alui(AND, R2, (CF_ON | CF_MEASURE | CF_CUT) as i32);
    a.jmpi(JNE, R2, (CF_ON | CF_CUT) as i32, done);
    a.ldx(Size::DW, R2, R1, ctl::LEASE_NS);
    a.ldx(Size::DW, R3, R7, scr::NOW);
    a.jmp(JGT, R3, R2, done);
    a.ldx(Size::DW, R9, R10, S_FLY);
    // r2 = the tag of the generation; cut already?
    a.ldx(Size::DW, R1, R10, S_CTL);
    a.ldx(Size::W, R2, R1, ctl::GENERATION);
    a.alu32i(XOR, R2, CUT_TAG);
    a.ldx(Size::DW, R3, R9, tstate::CUT);
    a.alui(RSH, R3, 32);
    a.jmp(JEQ, R3, R2, done);
    // r3 = retrans_ctl (with lanes: retrans_tun of all lanes): enough
    // since the generation began?
    match lanes {
        None => a.ldx(Size::DW, R3, R9, fly::LANE0 + fly::RETRANS_CTL),
        Some(l) => fly_sum(a, l.n, fly::RETRANS_TUN, R3, R4),
    }
    a.mov(R0, R3);
    a.ldx(Size::DW, R4, R1, ctl::RETRANS_AT_GEN);
    a.alu(SUB, R0, R4);
    a.ldx(Size::W, R4, R1, ctl::CUT_SEGS);
    a.jmp(JLT, R0, R4, done);
    // r4 = the tunnel's in flight (not below 0), r0 = the window it leaves
    // (at most 32 bits).
    match lanes {
        None => a.ldx(Size::DW, R4, R9, fly::LANE0 + fly::INFLIGHT),
        Some(l) => fly_sum(a, l.n, fly::INFLIGHT, R4, R0),
    }
    a.ldx(Size::DW, R0, R1, ctl::BIAS);
    a.alu(SUB, R4, R0);
    a.jmpi(JSGT, R4, 0, positive);
    a.movi(R4, 0);
    a.bind(positive);
    a.stx(Size::DW, R9, tstate::CUT_INFLIGHT, R4);
    a.ldx(Size::W, R0, R1, ctl::H_CUT);
    a.alu(MUL, R0, R4);
    a.alui(RSH, R0, 16);
    a.mov(R4, R0);
    a.alui(RSH, R4, 32);
    a.jmpi(JEQ, R4, 0, fits);
    a.movi(R4, -1);
    a.zext32(R4);
    a.mov(R0, R4);
    a.bind(fits);
    a.ldx(Size::DW, R4, R7, scr::NOW);
    a.stx(Size::DW, R9, tstate::CUT_NS, R4);
    a.stx(Size::DW, R9, tstate::CUT_RETRANS, R3);
    a.alui(LSH, R2, 32);
    a.alu(OR, R2, R0);
    a.stx(Size::DW, R9, tstate::CUT, R2);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::pacer::{Conn, FLY_BLOCK, FlyLane, TunCtl, TunStat, TunState};

    /// The fields of a layout the blocks use: name, offset, size.
    fn check(layout: &[(&str, usize, usize)], fields: &[(&str, i16, usize)]) {
        for &(name, off, size) in fields {
            let field = layout.iter().find(|f| f.0 == name);
            assert_eq!(
                field.map(|f| (f.1, f.2)),
                Some((usize::try_from(off).unwrap(), size)),
                "{name}"
            );
        }
    }

    #[test]
    fn the_offsets_are_those_of_the_layouts() {
        check(
            &Conn::layout(),
            &[
                ("t_last", conn::T_LAST, 8),
                ("rtt_mark", conn::RTT_MARK, 8),
                ("last_ns", conn::LAST_NS, 8),
                ("lim_ns", conn::LIM_NS, 8),
                ("delivered", conn::DELIVERED, 8),
                ("snd_nxt", conn::SND_NXT, 4),
                ("snd_una", conn::SND_UNA, 4),
                ("m", conn::M, 4),
                ("sack_hi", conn::SACK_HI, 4),
                ("re_adv", conn::RE_ADV, 4),
                ("cap", conn::CAP, 4),
                ("round_end", conn::ROUND_END, 4),
                ("round_no", conn::ROUND_NO, 4),
                ("lim_round", conn::LIM_ROUND, 4),
                ("max_in", conn::MAX_IN, 4),
                ("last_max_in", conn::LAST_MAX_IN, 4),
                ("bulk_epoch", conn::BULK_EPOCH, 4),
                ("last_raw", conn::LAST_RAW, 4),
                ("credit", conn::CREDIT, 4),
                ("retrans", conn::RETRANS, 4),
                ("isn", conn::ISN, 4),
                ("syn_win", conn::SYN_WIN, 4),
                ("hole_lo0", conn::HOLE_LO[0], 4),
                ("hole_lo1", conn::HOLE_LO[1], 4),
                ("hole_hi0", conn::HOLE_HI[0], 4),
                ("hole_hi1", conn::HOLE_HI[1], 4),
                ("gen_seen", conn::GEN_SEEN, 4),
                ("gen_nxt", conn::GEN_NXT, 4),
                ("ns_per_kib", conn::NS_PER_KIB, 4),
                ("act_epoch", conn::ACT_EPOCH, 4),
                ("mss", conn::MSS, 2),
                ("mss_in", conn::MSS_IN, 2),
                ("hs_out", conn::HS_OUT, 1),
                ("hs_in", conn::HS_IN, 1),
                ("rshift", conn::RSHIFT, 1),
                ("state", conn::STATE, 1),
                ("flags", conn::FLAGS, 1),
                ("holes", conn::HOLES, 1),
                ("at_cap", conn::AT_CAP, 1),
                ("lim_streak", conn::LIM_STREAK, 1),
                ("lane", conn::LANE, 1),
                ("bound", conn::BOUND, 1),
                ("hold_ts", conn::HOLD_TS, 1),
                ("hold_end", conn::HOLD_END, 1),
                ("hold_t0", conn::HOLD_T0, 4),
                ("ts_off", conn::TS_OFF, 8),
                ("hold_last", conn::HOLD_LAST, 8),
            ],
        );
        check(
            &TunCtl::layout(),
            &[
                ("lease_ns", ctl::LEASE_NS, 8),
                ("off_ns", ctl::OFF_NS, 8),
                ("bias", ctl::BIAS, 8),
                ("retrans_at_gen", ctl::RETRANS_AT_GEN, 8),
                ("cap_k", ctl::CAP_K, 8),
                ("ramp_k", ctl::RAMP_K, 8),
                ("flags", ctl::FLAGS, 4),
                ("generation", ctl::GENERATION, 4),
                ("epoch", ctl::EPOCH, 4),
                ("allow", ctl::ALLOW, 4),
                ("fair", ctl::FAIR, 4),
                ("grow_k", ctl::GROW_K, 4),
                ("head", ctl::HEAD, 4),
                ("slack", ctl::SLACK, 4),
                ("floor", ctl::FLOOR, 4),
                ("init_cap", ctl::INIT_CAP, 4),
                ("cut_segs", ctl::CUT_SEGS, 4),
                ("h_cut", ctl::H_CUT, 4),
                ("bhat_npk", ctl::BHAT_NPK, 4),
                ("free_npk", ctl::FREE_NPK, 4),
                ("line_npk", ctl::LINE_NPK, 4),
                ("lead_max", ctl::LEAD_MAX, 4),
                ("lead_ramp", ctl::LEAD_RAMP, 4),
                ("hold", ctl::HOLD, 4),
                ("own_iif", ctl::OWN_IIF, 4),
            ],
        );
        check(
            &TunState::layout(),
            &[
                ("t_hi", tstate::T_HI, 8),
                ("cut", tstate::CUT, 8),
                ("cut_inflight", tstate::CUT_INFLIGHT, 8),
                ("cut_ns", tstate::CUT_NS, 8),
                ("cut_retrans", tstate::CUT_RETRANS, 8),
            ],
        );
        check(
            &FlyLane::layout(),
            &[
                ("inflight", fly::INFLIGHT, 8),
                ("retrans_ctl", fly::RETRANS_CTL, 8),
            ],
        );
        assert_eq!(usize::try_from(fly::LANE0).unwrap(), FLY_BLOCK);
        let mut counters = vec![
            ("delivered", stat::DELIVERED, 8),
            ("sent", stat::SENT, 8),
            ("sent_segs", stat::SENT_SEGS, 8),
            ("retrans_segs", stat::RETRANS_SEGS, 8),
            ("late_segs", stat::LATE_SEGS, 8),
            ("dsack_segs", stat::DSACK_SEGS, 8),
            ("dsack_ctl", stat::DSACK_CTL, 8),
            ("hole_full", stat::HOLE_FULL, 8),
            ("own_bytes", stat::OWN_BYTES, 8),
            ("fwd_bytes", stat::FWD_BYTES, 8),
            ("nontcp_bytes", stat::NONTCP_BYTES, 8),
            ("paceonly_bytes", stat::PACEONLY_BYTES, 8),
            ("paceonly_new", stat::PACEONLY_NEW, 8),
            ("unk_acks", stat::UNK_ACKS, 8),
            ("acks", stat::ACKS, 8),
            ("rewritten", stat::REWRITTEN, 8),
            ("lim_acks", stat::LIM_ACKS, 8),
            ("capped", stat::CAPPED, 8),
            ("sk_fwd", stat::SK_FWD, 8),
            ("seterr", stat::SETERR, 8),
            ("lead_sum", stat::LEAD_SUM, 8),
            ("rtt_sum", stat::RTT_SUM, 8),
            ("rtt_cnt", stat::RTT_CNT, 8),
            ("fsum", stat::FSUM, 8),
            ("fcnt", stat::FCNT, 8),
            ("bulk", stat::BULK, 8),
            ("act", stat::ACT, 8),
            ("act_own", stat::ACT_OWN, 8),
            ("stale", stat::STALE, 8),
            ("lim_acks_t", stat::LIM_ACKS_T, 8),
            ("hold_acks", stat::HOLD_ACKS, 8),
            ("hold_us", stat::HOLD_US, 8),
            ("hold_max", stat::HOLD_MAX, 8),
            ("hold_retrans", stat::HOLD_RETRANS, 8),
            ("hold_window", stat::HOLD_WINDOW, 8),
            ("hold_odd", stat::HOLD_ODD, 8),
            ("hold_late", stat::HOLD_LATE, 8),
            ("hold_data", stat::HOLD_DATA, 8),
        ];
        for (i, at) in stat::LEAD_B.into_iter().enumerate() {
            counters.push((leak(format!("lead_b{i}")), at, 8));
        }
        for (s, name) in [(0, "0"), (1, "1")] {
            counters.extend([
                (leak(format!("ep{name}")), stat::EP[s], 8),
                (leak(format!("rtt_min{name}")), stat::RTT_MIN[s], 8),
                (leak(format!("rtt_max{name}")), stat::RTT_MAX[s], 8),
                (leak(format!("fmax{name}")), stat::FMAX[s], 8),
            ]);
        }
        check(&TunStat::layout(), &counters);
    }

    /// A name for [`check`].
    fn leak(name: String) -> &'static str {
        Box::leak(name.into_boxed_str())
    }

    /// The tests that need a real kernel (see the tests of
    /// [`crate::sys::frag`]): the sequences of the prototype
    /// (`test_rwnd.py`: those of its accounting, `t_p1_*`, and those it kept
    /// from before) through both blocks, each alone in its program, frames
    /// of test runs (`BPF_PROG_TEST_RUN`, on the loopback interface of the
    /// test's network namespace), in both variants with the capabilities of
    /// the service (the direct one with `CAP_PERFMON` where the kernel takes
    /// it only so, as the other tests do). What the prototype checks of the
    /// windows it rewrites comes with them.
    mod in_kernel {
        use std::collections::BTreeSet;
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
        use std::os::fd::{AsRawFd as _, OwnedFd};
        use std::time::Duration;

        use super::*;
        use crate::sys::bpf::{SKB_SIZE, restricted, restricted_perfmon, test_run_skb};
        use crate::sys::hook::{HookSpec, PacerLanes};
        use crate::sys::hookgen;
        use crate::sys::pacer::{ConnKey, KernelMaps, PacerMaps as _, ST_CTRL, ST_MPTCP, ST_OURS};

        /// The loopback interface of the test's network namespace: that of
        /// every frame of a test run (`__sk_buff.ifindex`), the tunnel here.
        pub(super) const IF: u32 = 1;
        /// The MSS of the connections.
        pub(super) const MSS: u32 = 1448;
        /// The device behind this box and the one on the other side, its
        /// port.
        const A: Ipv4Addr = Ipv4Addr::new(10, 0, 1, 1);
        const B: Ipv4Addr = Ipv4Addr::new(10, 0, 4, 2);
        const PORT: u16 = 5201;
        /// The initial sequence numbers of either side, the first byte of
        /// data of the local one.
        pub(super) const ISN: u32 = 1000;
        const RISN: u32 = 900_000;
        pub(super) const S0: u32 = ISN + 1;
        /// The flags of TCP, as a header has them.
        const TH_FIN: u8 = 0x01;
        const TH_SYN: u8 = 0x02;
        const TH_RST: u8 = 0x04;
        const TH_PSH: u8 = 0x08;
        const TH_ACK: u8 = 0x10;

        /// What a frame of a test run carries besides its bytes: the
        /// interface it came in on (`ingress_ifindex`, 0 for one of the
        /// box's own; kernels before 6.1 take none), its GSO segments, its
        /// own departure time (0: none).
        #[derive(Debug, Clone, Copy, Default)]
        pub(super) struct Meta {
            iif: u32,
            gso_segs: u32,
            gso_size: u32,
            tstamp: u64,
        }

        /// `struct __sk_buff` with `meta`.
        pub(super) fn skb(meta: Meta) -> [u8; SKB_SIZE] {
            let mut skb = [0u8; SKB_SIZE];
            let mut put = |at: i16, bytes: &[u8]| {
                let at = usize::try_from(at).unwrap();
                skb[at..at + bytes.len()].copy_from_slice(bytes);
            };
            put(SKB_INGRESS_IFINDEX, &meta.iif.to_ne_bytes());
            put(SKB_GSO_SEGS, &meta.gso_segs.to_ne_bytes());
            put(SKB_GSO_SIZE, &meta.gso_size.to_ne_bytes());
            put(SKB_TSTAMP, &meta.tstamp.to_ne_bytes());
            skb
        }

        /// A segment of TCP (its options a multiple of 4 bytes).
        #[derive(Debug, Clone, Default)]
        pub(super) struct Seg {
            seq: u32,
            ack: u32,
            flags: u8,
            win: u16,
            options: Vec<u8>,
            payload: u32,
        }

        impl Seg {
            /// Data of the local end, as the prototype sends it.
            pub(super) fn data(seq: u32, payload: u32) -> Self {
                Self {
                    seq,
                    ack: RISN + 1,
                    flags: TH_ACK | TH_PSH,
                    win: 502,
                    options: Vec::new(),
                    payload,
                }
            }

            /// An ACK of the remote end.
            pub(super) fn ack(ack: u32, win: u16, options: &[u8]) -> Self {
                Self {
                    seq: RISN + 1,
                    ack,
                    flags: TH_ACK,
                    win,
                    options: options.to_vec(),
                    payload: 0,
                }
            }

            /// A SYN (with `TH_ACK`: a SYN-ACK) with the options of Linux:
            /// the MSS, the window scale `ws`, SACK permitted.
            fn syn(seq: u32, ack: u32, flags: u8, ws: Option<u8>, mss: u16) -> Self {
                let mut options = vec![2, 4];
                options.extend(mss.to_be_bytes());
                if let Some(ws) = ws {
                    options.extend([1, 3, 3, ws]);
                }
                options.extend([1, 1, 4, 2]);
                Self {
                    seq,
                    ack,
                    flags,
                    win: 64240,
                    options,
                    payload: 0,
                }
            }
        }

        /// The SACK option with `blocks` behind NOP NOP, after a timestamp
        /// where `ts`, as Linux sends them.
        pub(super) fn sack(blocks: &[(u32, u32)], ts: bool) -> Vec<u8> {
            let mut o = Vec::new();
            if ts {
                o.extend([1, 1, 8, 10, 0, 0, 0, 7, 0, 0, 0, 5]);
            }
            o.extend([1, 1, 5, u8::try_from(2 + 8 * blocks.len()).unwrap()]);
            for (left, right) in blocks {
                o.extend(left.to_be_bytes());
                o.extend(right.to_be_bytes());
            }
            o
        }

        /// The checksum of IP and TCP over `bytes`: the ones' complement of
        /// the ones' complement sum of their 16-bit words.
        fn checksum(bytes: &[u8]) -> u16 {
            let mut sum: u64 = bytes
                .chunks(2)
                .map(|w| u64::from(u16::from_be_bytes([w[0], w.get(1).copied().unwrap_or(0)])))
                .sum();
            while sum >> 16 != 0 {
                sum = (sum & 0xffff) + (sum >> 16);
            }
            !u16::try_from(sum).unwrap()
        }

        /// The pseudo header of TCP from `from` to `to`, `len` bytes.
        fn pseudo(from: IpAddr, to: IpAddr, len: u16) -> Vec<u8> {
            match (from, to) {
                (IpAddr::V4(s), IpAddr::V4(d)) => {
                    [&s.octets()[..], &d.octets(), &[0, 6], &len.to_be_bytes()].concat()
                }
                (IpAddr::V6(s), IpAddr::V6(d)) => [
                    &s.octets()[..],
                    &d.octets(),
                    &u32::from(len).to_be_bytes(),
                    &[0, 0, 0, 6],
                ]
                .concat(),
                _ => panic!("{from} to {to}"),
            }
        }

        /// Whether the TCP checksum of `frame` (IPv4 without options) is
        /// right.
        fn tcp_ok(frame: &[u8]) -> bool {
            assert_eq!(frame[12..15], [8, 0, 0x45]);
            let total = usize::from(u16::from_be_bytes([frame[16], frame[17]]));
            let ip = |at: usize| -> IpAddr {
                Ipv4Addr::from(<[u8; 4]>::try_from(&frame[at..at + 4]).unwrap()).into()
            };
            let tcp = &frame[34..14 + total];
            let len = u16::try_from(tcp.len()).unwrap();
            checksum(&[pseudo(ip(26), ip(30), len), tcp.to_vec()].concat()) == 0
        }

        /// The window of the TCP header of `frame` (IPv4 without options),
        /// raw.
        fn window_of(frame: &[u8]) -> u32 {
            u32::from(u16::from_be_bytes([frame[48], frame[49]]))
        }

        /// The frame of `seg` from `from` to `to` (both IPv4 or both IPv6),
        /// its checksums right.
        fn frame(from: SocketAddr, to: SocketAddr, seg: &Seg) -> Vec<u8> {
            assert_eq!(seg.options.len() % 4, 0);
            let mut tcp = Vec::new();
            tcp.extend(from.port().to_be_bytes());
            tcp.extend(to.port().to_be_bytes());
            tcp.extend(seg.seq.to_be_bytes());
            tcp.extend(seg.ack.to_be_bytes());
            tcp.push(u8::try_from((20 + seg.options.len()) / 4).unwrap() << 4);
            tcp.push(seg.flags);
            tcp.extend(seg.win.to_be_bytes());
            tcp.extend([0; 4]);
            tcp.extend(&seg.options);
            tcp.extend((0..seg.payload).map(|i| (i % 251) as u8));
            let len = u16::try_from(tcp.len()).unwrap();
            let sum = checksum(&[pseudo(from.ip(), to.ip(), len), tcp.clone()].concat());
            tcp[16..18].copy_from_slice(&sum.to_be_bytes());
            let mut f = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1];
            match (from.ip(), to.ip()) {
                (IpAddr::V4(s), IpAddr::V4(d)) => {
                    f.extend([8, 0, 0x45, 0]);
                    f.extend((len + 20).to_be_bytes());
                    f.extend([0, 1, 0x40, 0, 64, 6, 0, 0]);
                    f.extend(s.octets());
                    f.extend(d.octets());
                    let sum = checksum(&f[14..34]);
                    f[24..26].copy_from_slice(&sum.to_be_bytes());
                }
                (IpAddr::V6(s), IpAddr::V6(d)) => {
                    f.extend([0x86, 0xdd, 0x60, 0, 0, 0]);
                    f.extend(len.to_be_bytes());
                    f.extend([6, 64]);
                    f.extend(s.octets());
                    f.extend(d.octets());
                }
                _ => panic!("{from} to {to}"),
            }
            f.extend(tcp);
            f
        }

        /// A datagram of UDP from the device behind the box, `n` bytes.
        pub(super) fn udp(n: u16) -> Vec<u8> {
            let mut f = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 8, 0, 0x45, 0];
            f.extend((20 + 8 + n).to_be_bytes());
            f.extend([0, 1, 0x40, 0, 64, 17, 0, 0]);
            f.extend(A.octets());
            f.extend(B.octets());
            f.extend([0x13, 0x88, 0x17, 0x70]);
            f.extend((8 + n).to_be_bytes());
            f.extend([0, 0]);
            f.resize(f.len() + usize::from(n), 0);
            f
        }

        /// A connection through the tunnel: its end behind this box, the
        /// other one.
        #[derive(Debug, Clone, Copy)]
        pub(super) struct Flow {
            local: SocketAddr,
            remote: SocketAddr,
        }

        impl Flow {
            /// From [`A`], port `port`, to [`B`].
            pub(super) fn v4(port: u16) -> Self {
                Self {
                    local: SocketAddr::new(A.into(), port),
                    remote: SocketAddr::new(B.into(), PORT),
                }
            }

            /// Its key, untagged.
            fn key(self) -> ConnKey {
                ConnKey::new(IF, 0, self.local, self.remote)
            }

            /// The frame of `seg` out into the tunnel (from the local end).
            pub(super) fn out(self, seg: &Seg) -> Vec<u8> {
                frame(self.local, self.remote, seg)
            }

            /// The frame of `seg` back from the tunnel.
            pub(super) fn back(self, seg: &Seg) -> Vec<u8> {
                frame(self.remote, self.local, seg)
            }
        }

        /// The program of `spec` with the maps `maps`, each frame first
        /// tagged with VLAN `vid` in its metadata (as the bridge leaves it;
        /// a test run's frame has none).
        pub(super) fn program(spec: &HookSpec, maps: &KernelMaps, vid: Option<u16>) -> Vec<Insn> {
            let mut insns = Vec::new();
            if let Some(vid) = vid {
                let mut a = Asm::default();
                a.mov(R6, R1);
                a.movi(R2, be16(0x8100));
                a.movi(R3, i32::from(vid));
                a.call(SKB_VLAN_PUSH);
                a.mov(R1, R6);
                insns = a.finish();
            }
            insns.extend(hookgen::program(spec));
            let fds = maps.fds();
            let placed = set_maps(
                &mut insns,
                &[
                    (MAP_CONN, fds.conn.as_raw_fd()),
                    (MAP_TUN_CTL, fds.ctl.as_raw_fd()),
                    (MAP_TUN_STAT, fds.stat.as_raw_fd()),
                    (MAP_TUN_ZEROS, fds.zeros.as_raw_fd()),
                    (MAP_TUN_FLY, fds.fly.as_raw_fd()),
                ],
            );
            assert!(placed > 0);
            insns
        }

        /// Runs `prog` on `frame` with `meta`: the frame goes on as it was.
        fn run(prog: &OwnedFd, frame: &[u8], meta: Meta) {
            let (run, _) = test_run_skb(prog, frame, &skb(meta), 1).unwrap();
            assert_eq!(run.ret, TC_ACT_UNSPEC as u32, "the frame goes on");
            assert_eq!(run.out, frame, "as it was");
        }

        /// The blocks of both directions, each alone in its program, with
        /// maps of their own; the tunnel measures (its control entry with
        /// [`CF_MEASURE`], a lease without end).
        pub(super) struct Rig {
            pub(super) maps: KernelMaps,
            pub(super) egress: OwnedFd,
            pub(super) ingress: OwnedFd,
            /// Whether the kernel takes the interface a frame came in on in
            /// a test run (6.1 on).
            iif: bool,
        }

        impl Rig {
            /// In the variant `access`, every frame tagged with VLAN `vid`
            /// (the direct variant with `CAP_PERFMON` where the kernel takes
            /// it only so).
            fn new(access: Access, vid: Option<u16>) -> Self {
                Self::with(access, Stamp::Store, vid)
            }

            /// [`Rig::new`], the departure times written as `stamp` says.
            fn with(access: Access, stamp: Stamp, vid: Option<u16>) -> Self {
                let perfmon =
                    access == Access::Direct && restricted(crate::sys::bpf::probe_direct).is_err();
                Self::load(access, stamp, perfmon, vid).unwrap()
            }

            /// [`Rig::with`] with the capabilities of the service, and
            /// `CAP_PERFMON` where `perfmon`: why the kernel refused it.
            pub(super) fn load(
                access: Access,
                stamp: Stamp,
                perfmon: bool,
                vid: Option<u16>,
            ) -> Result<Self, String> {
                let maps = restricted(KernelMaps::create)?;
                let load = |direction| {
                    let spec = HookSpec {
                        access,
                        stamp,
                        ..HookSpec::measuring(direction)
                    };
                    let insns = program(&spec, &maps, vid);
                    let load = || crate::sys::bpf::load(&insns, "test_pacer");
                    if perfmon {
                        restricted_perfmon(load)
                    } else {
                        restricted(load)
                    }
                    .map_err(|e| format!("{access:?}, {direction:?}: {e}"))
                };
                let egress = load(Direction::Egress)?;
                let ingress = load(Direction::Ingress)?;
                // (Before the tunnel measures: nothing is counted.)
                let iif = Meta {
                    iif: 7,
                    ..Meta::default()
                };
                let iif = test_run_skb(&egress, &udp(10), &skb(iif), 1).is_ok();
                let rig = Self {
                    maps,
                    egress,
                    ingress,
                    iif,
                };
                rig.set_ctl(|_| {});
                Ok(rig)
            }

            /// The control entry of the tunnel: it measures, as `f` changes
            /// that.
            fn set_ctl(&self, f: impl FnOnce(&mut TunCtl)) {
                let mut ctl = TunCtl {
                    lease_ns: u64::MAX,
                    flags: CF_MEASURE,
                    ..TunCtl::default()
                };
                f(&mut ctl);
                self.maps.set_ctl(IF, &ctl).unwrap();
            }

            /// `frame` out into the tunnel.
            fn out(&self, frame: &[u8], meta: Meta) {
                run(&self.egress, frame, meta);
            }

            /// `frame` back from the tunnel.
            fn back(&self, frame: &[u8]) {
                run(&self.ingress, frame, Meta::default());
            }

            /// The handshake of `flow` (the local end opens with the ISN
            /// `isn`, [`RISN`] the other's), the window scale 7 both ways;
            /// the frames out came in on `iif`.
            pub(super) fn handshake(&self, flow: Flow, isn: u32, iif: u32) {
                let meta = Meta {
                    iif,
                    ..Meta::default()
                };
                let mss = u16::try_from(MSS).unwrap();
                self.out(&flow.out(&Seg::syn(isn, 0, TH_SYN, Some(7), mss)), meta);
                let synack = Seg::syn(RISN, isn + 1, TH_SYN | TH_ACK, Some(7), mss);
                self.back(&flow.back(&synack));
                let ack = Seg {
                    win: 502,
                    ..Seg::data(isn + 1, 0)
                };
                self.out(&flow.out(&ack), meta);
            }

            /// `n` segments of `size` bytes from `seq` on, out: where the
            /// next starts.
            pub(super) fn data(&self, flow: Flow, seq: u32, n: u32, size: u32) -> u32 {
                self.data_from(flow, seq, n, size, 0)
            }

            /// [`Rig::data`] of frames that came in on `iif`.
            fn data_from(&self, flow: Flow, seq: u32, n: u32, size: u32, iif: u32) -> u32 {
                let meta = Meta {
                    iif,
                    ..Meta::default()
                };
                for i in 0..n {
                    self.out(&flow.out(&Seg::data(seq + i * size, size)), meta);
                }
                seq + n * size
            }

            /// A GSO packet of `payload` bytes from `seq` on, out, in
            /// segments of `size` bytes.
            fn gso(&self, flow: Flow, seq: u32, payload: u32, size: u32) {
                let meta = Meta {
                    gso_segs: payload.div_ceil(size),
                    gso_size: size,
                    ..Meta::default()
                };
                self.out(&flow.out(&Seg::data(seq, payload)), meta);
            }

            /// An ACK of `ack` back, the window `win` (raw), `options`.
            pub(super) fn ack(&self, flow: Flow, ack: u32, win: u16, options: &[u8]) {
                self.back(&flow.back(&Seg::ack(ack, win, options)));
            }

            /// The counters of the tunnel.
            fn stat(&self) -> TunStat {
                self.maps
                    .stat(IF)
                    .unwrap()
                    .expect("the counters of the tunnel")
            }

            /// The entry of the connection of `key`.
            fn find(&self, key: &ConnKey) -> Option<Conn> {
                let conns = self.maps.conns().unwrap();
                conns.into_iter().find(|(k, _)| k == key).map(|(_, c)| c)
            }

            /// The entry of `flow`.
            fn conn(&self, flow: Flow) -> Conn {
                self.find(&flow.key()).expect("the entry of the connection")
            }

            /// The sum in flight of all its entries, as the daemon takes it.
            fn in_flight(&self) -> u32 {
                let conns = self.maps.conns().unwrap();
                conns.iter().map(|(_, c)| c.in_flight()).sum()
            }
        }

        /// The blocks of both directions of a tunnel with `lanes`, in the
        /// variant `access`, with maps of their own and a map of pins (as
        /// the steering's); the tunnel measures with every lane live.
        fn lane_rig(access: Access, lanes: PacerLanes) -> (Rig, crate::sys::bpf::Map) {
            use crate::sys::lanes::{PIN_KEY_SIZE, PIN_VALUE_SIZE, PINS_MAP};
            let maps = restricted(KernelMaps::create).unwrap();
            let pins = restricted(|| {
                crate::sys::bpf::Map::lru_hash(PINS_MAP, PIN_KEY_SIZE, PIN_VALUE_SIZE, 64)
            })
            .unwrap();
            let perfmon =
                access == Access::Direct && restricted(crate::sys::bpf::probe_direct).is_err();
            let load = |direction| {
                let spec = HookSpec {
                    access,
                    pacer_lanes: Some(lanes),
                    ..HookSpec::measuring(direction)
                };
                let mut insns = program(&spec, &maps, None);
                set_maps(&mut insns, &[(MAP_LANES, pins.fd().as_raw_fd())]);
                let load = || crate::sys::bpf::load(&insns, "test_pacer");
                if perfmon {
                    restricted_perfmon(load)
                } else {
                    restricted(load)
                }
                .unwrap()
            };
            let rig = Rig {
                egress: load(Direction::Egress),
                ingress: load(Direction::Ingress),
                maps,
                iif: false,
            };
            rig.set_ctl(|c| c.lane_live = (1 << lanes.n) - 1);
            (rig, pins)
        }

        /// The flow hash of `frame` as a program on it reads it
        /// (`bpf_get_hash_recalc`; never 0, as the steering keys it).
        fn hash_of(frame: &[u8]) -> u32 {
            let mut a = Asm::default();
            a.call(GET_HASH_RECALC);
            a.exit();
            let prog = restricted(|| crate::sys::bpf::load(&a.finish(), "test_hash")).unwrap();
            let (run, _) = test_run_skb(&prog, frame, &skb(Meta::default()), 1).unwrap();
            run.ret.max(1)
        }

        /// The key of the pin of `flow` of the tunnel with `lanes`, as the
        /// steering at `wlg<t>` writes it.
        fn pin_key(lanes: PacerLanes, flow: Flow) -> [u8; 12] {
            crate::sys::lanes::PinKey {
                ifindex: lanes.base,
                peer: lanes.peer,
                hash: hash_of(&flow.out(&Seg::data(S0, MSS))),
            }
            .to_bytes()
        }

        /// The steering pins `flow` of the tunnel with `lanes` to `lane`
        /// (in `pins`, the stripe word 0).
        fn pin_to(pins: &crate::sys::bpf::Map, lanes: PacerLanes, flow: Flow, lane: u32) {
            let mut value = lane.to_ne_bytes().to_vec();
            value.extend_from_slice(&[0; 4]);
            pins.update(&pin_key(lanes, flow), &value).unwrap();
        }

        /// With lanes: where the steering pins a flow anew on another lane
        /// while its lane is still live (the LRU of the pins dropped its
        /// pin, or Linux gave the box's own socket a new hash after a
        /// retransmission timeout), the connection's next frame moves it
        /// and what it has in flight there, and its ACKs take it off the
        /// new lane; without a pin it stays where it was.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn a_flow_pinned_anew_counts_on_its_new_lane() {
            let lanes = PacerLanes {
                base: 77,
                peer: Ipv4Addr::new(192, 0, 2, 2),
                n: 3,
            };
            for access in Access::ALL {
                println!("{access:?}");
                let (rig, pins) = lane_rig(access, lanes);
                let f = Flow::v4(40200);
                let lane = |l: u32| rig.maps.lane_stat(IF, l).unwrap().unwrap_or_default();
                rig.handshake(f, ISN, 0);
                pin_to(&pins, lanes, f, 2);
                let nxt = rig.data(f, S0, 4, MSS);
                assert_eq!(rig.conn(f).lane, 3);
                assert_eq!(lane(2).inflight, i64::from(4 * MSS));
                // Pinned anew on lane 1, lane 2 still live.
                pin_to(&pins, lanes, f, 1);
                let nxt = rig.data(f, nxt, 1, MSS);
                assert_eq!(rig.conn(f).lane, 2, "the pin moved it");
                assert_eq!(lane(2).inflight, 0, "moved");
                assert_eq!(lane(1).inflight, i64::from(5 * MSS));
                assert_eq!(lane(2).sent, u64::from(4 * MSS));
                assert_eq!(lane(1).sent, u64::from(MSS), "on lane 1 from then on");
                assert_eq!(rig.stat().inflight, i64::from(5 * MSS), "the tunnel's sum");
                // Its ACK takes it off lane 1.
                rig.ack(f, S0 + MSS, 32768, &[]);
                assert_eq!(lane(1).inflight, i64::from(4 * MSS));
                assert_eq!(lane(1).delivered, u64::from(MSS));
                assert_eq!(lane(2).delivered, 0);
                // No pin (the steering pins the flow as the frame passes
                // it): it stays on lane 1.
                pins.delete(&pin_key(lanes, f)).unwrap();
                let nxt = rig.data(f, nxt, 1, MSS);
                assert_eq!(rig.conn(f).lane, 2, "as it was");
                assert_eq!(lane(1).inflight, i64::from(5 * MSS));
                // Pinned anew on lane 0: a pure ACK reads no pin, the
                // next data moves it.
                pin_to(&pins, lanes, f, 0);
                rig.data(f, nxt, 1, 0);
                assert_eq!(rig.conn(f).lane, 2, "a pure ACK: as it was");
                assert_eq!(lane(1).inflight, i64::from(5 * MSS));
                rig.data(f, nxt, 1, MSS);
                assert_eq!(rig.conn(f).lane, 1);
                assert_eq!(lane(1).inflight, 0);
                assert_eq!(lane(0).inflight, i64::from(6 * MSS));
                // The read of a tick (each entry once) is what the reads
                // one by one give.
                let one_by_one = crate::sys::pacer::TunRead {
                    stat: rig.maps.stat(IF).unwrap(),
                    lanes: std::array::from_fn(|l| {
                        rig.maps.lane_stat(IF, u32::try_from(l).unwrap()).unwrap()
                    }),
                    state: rig.maps.state(IF).unwrap(),
                    fly: rig.maps.fly_lanes(IF).unwrap(),
                };
                assert!(one_by_one.lanes[..3].iter().all(Option::is_some));
                assert_eq!(rig.maps.read(IF).unwrap(), one_by_one);
            }
        }

        /// With lanes: a connection without a pin counts on lane 0; once
        /// the steering pinned its flow, its next frame takes the lane and
        /// moves what it has in flight there; its ACKs (whatever lane they
        /// come on) take it off that lane; its allowance is the smaller of
        /// the room its lane's window and the tunnel's leave it, and which
        /// one bound it is in its entry; where its lane is no longer live,
        /// it follows the pin again.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn with_lanes_a_connection_counts_on_its_lane_and_takes_the_smaller_room() {
            let lanes = PacerLanes {
                base: 77,
                peer: Ipv4Addr::new(192, 0, 2, 2),
                n: 3,
            };
            for access in Access::ALL {
                println!("{access:?}");
                let (rig, pins) = lane_rig(access, lanes);
                let f = Flow::v4(40100);
                let lane = |l: u32| rig.maps.lane_stat(IF, l).unwrap().unwrap_or_default();
                rig.handshake(f, ISN, 0);
                let nxt = rig.data(f, S0, 4, MSS);
                assert_eq!(rig.conn(f).lane, 0, "no pin yet");
                assert_eq!(lane(0).inflight, i64::from(4 * MSS));
                // The steering pins the flow to lane 2.
                let pin = |l: u32| pin_to(&pins, lanes, f, l);
                pin(2);
                let nxt = rig.data(f, nxt, 1, MSS);
                assert_eq!(rig.conn(f).lane, 3);
                assert_eq!(lane(0).inflight, 0, "moved");
                assert_eq!(lane(2).inflight, i64::from(5 * MSS));
                assert_eq!(
                    lane(2).sent,
                    u64::from(MSS),
                    "counted on lane 2 from then on"
                );
                assert_eq!(rig.stat().inflight, i64::from(5 * MSS), "the tunnel's sum");
                // Its ACK takes it off lane 2.
                rig.ack(f, S0 + MSS, 32768, &[]);
                assert_eq!(lane(2).inflight, i64::from(4 * MSS));
                assert_eq!(lane(2).delivered, u64::from(MSS));
                // Acting: the lane's window is the smaller room.
                rig.set_ctl(|c| {
                    c.flags = CF_ON;
                    c.lane_live = 0b111;
                    c.allow = 1 << 30;
                    c.fair = 1 << 30;
                    c.lanes[2].allow = 6 * MSS;
                });
                test_run_skb(
                    &rig.ingress,
                    &f.back(&Seg::ack(S0 + 2 * MSS, 32768, &[])),
                    &skb(Meta::default()),
                    1,
                )
                .unwrap();
                let c = rig.conn(f);
                assert_eq!(c.bound, 1, "its lane's window bound it");
                assert!(c.cap <= 6 * MSS, "cap {} within the lane's room", c.cap);
                rig.set_ctl(|c| {
                    c.flags = CF_ON;
                    c.lane_live = 0b111;
                    c.allow = 6 * MSS;
                    c.fair = 1 << 30;
                    c.lanes[2].allow = 1 << 30;
                });
                test_run_skb(
                    &rig.ingress,
                    &f.back(&Seg::ack(S0 + 3 * MSS, 32768, &[])),
                    &skb(Meta::default()),
                    1,
                )
                .unwrap();
                assert_eq!(rig.conn(f).bound, 0, "the tunnel's window bound it");
                // Lane 2 is no longer live: the pin (lane 1 now) moves it.
                rig.set_ctl(|c| c.lane_live = 0b011);
                pin(1);
                rig.data(f, nxt, 1, MSS);
                assert_eq!(rig.conn(f).lane, 2);
                assert_eq!(lane(2).inflight, 0);
                assert_eq!(lane(1).inflight, i64::from(3 * MSS));
                assert_eq!(lane(0).inflight, 0);
            }
        }

        /// `test` on the blocks of each variant, with maps of their own.
        fn variants(test: impl Fn(&Rig)) {
            for access in Access::ALL {
                println!("{access:?}");
                test(&Rig::new(access, None));
            }
        }

        /// The release of the running kernel.
        fn release() -> String {
            std::fs::read_to_string("/proc/sys/kernel/osrelease")
                .map(|r| r.trim().to_string())
                .unwrap_or_default()
        }

        /// The verifier of the running kernel takes both blocks (each alone
        /// in its program) with the capabilities of the service in the
        /// variant of helpers, in the direct one where the probe of the
        /// daemon finds it takes that, and with `CAP_PERFMON` in both; the
        /// block of the data with the departure times stored, and through
        /// the helper where the kernel has it (5.18 on). The line `BPF pacer
        /// on …` says what it took and its statistics per program
        /// (scripts/pi-kernels.sh shows it per kernel).
        #[test]
        #[ignore = "needs CAP_BPF and CAP_PERFMON"]
        fn the_kernel_takes_the_blocks() {
            let maps = restricted(KernelMaps::create).unwrap();
            let direct = restricted(crate::sys::bpf::probe_direct).is_ok();
            let helper = restricted(crate::sys::bpf::probe_tstamp).is_ok();
            let blocks = [
                (Direction::Egress, Stamp::Store),
                (Direction::Egress, Stamp::Helper),
                (Direction::Ingress, Stamp::Store),
            ];
            let blocks = blocks
                .into_iter()
                .filter(|&(_, stamp)| stamp == Stamp::Store || helper);
            let mut lines = Vec::new();
            for access in Access::ALL {
                for perfmon in [false, true] {
                    for (direction, stamp) in blocks.clone() {
                        let spec = HookSpec {
                            access,
                            stamp,
                            ..HookSpec::measuring(direction)
                        };
                        let insns = program(&spec, &maps, None);
                        let load = || crate::sys::bpf::load_stats(&insns, "test_pacer");
                        let what = format!(
                            "{direction:?} {access:?}{}{}",
                            if stamp == Stamp::Helper {
                                " (time helper)"
                            } else {
                                ""
                            },
                            if perfmon { " + CAP_PERFMON" } else { "" }
                        );
                        match if perfmon {
                            restricted_perfmon(load)
                        } else {
                            restricted(load)
                        } {
                            Ok((_, stats)) => lines.push(format!("{what}: {stats}")),
                            Err(e) if access == Access::Direct && !perfmon && !direct => {
                                lines.push(format!("{what}: refused, as every direct program"));
                                assert!(e.contains("Permission denied"), "{what}: {e}");
                            }
                            Err(e) => panic!("{what}: {e}"),
                        }
                    }
                }
            }
            // (Past the capture of the test's output: the console of
            // scripts/pi-kernels.sh shows it.)
            use std::io::Write as _;
            let _ = writeln!(
                std::io::stderr(),
                "BPF pacer on {}: {}",
                release(),
                lines.join("; ")
            );
        }

        /// A segment lost before the box (on the device's WiFi): the box
        /// sees a gap, a hole, then the device's repair, which it never saw
        /// before: a first sighting, not a retransmission
        /// (`t_p1_lost_before_box`).
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn a_segment_lost_before_the_box_is_first_seen_late() {
            variants(|rig| {
                let f = Flow::v4(40100);
                let at = |i: u32| S0 + i * MSS;
                rig.handshake(f, ISN, 0);
                rig.data(f, at(0), 3, MSS);
                rig.data(f, at(4), 6, MSS);
                let c = rig.conn(f);
                assert_eq!((c.holes, c.hole_lo0, c.hole_hi0), (HOLE0, at(3), at(4)));
                rig.ack(f, at(3), 32768, &sack(&[(at(4), at(10))], true));
                rig.data(f, at(3), 1, MSS);
                let s = rig.stat();
                assert_eq!((s.retrans_segs, s.late_segs), (0, 1), "a first sighting");
                let c = rig.conn(f);
                assert_eq!((c.holes, c.retrans), (0, 0), "the hole is filled");
                rig.ack(f, at(10), 32768, &[]);
                let s = rig.stat();
                assert_eq!(
                    (s.inflight, s.sent_segs, s.delivered),
                    (0, 9, u64::from(10 * MSS)),
                    "nothing in flight; 9 sent, 1 late"
                );
            });
        }

        /// Reordering before the box (0, 1, 3, 2, 4) is no retransmission;
        /// two gaps at once take both slots, a third counts as `hole_full`
        /// (its repair as a retransmission: an overcount the design
        /// accepts); a segment in the middle of a hole splits it
        /// (`t_p1_reorder_before_box`).
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn reordering_before_the_box_is_no_retransmission() {
            variants(|rig| {
                let f = Flow::v4(40101);
                rig.handshake(f, ISN, 0);
                let send = |i: u32| {
                    rig.data(f, S0 + i * MSS, 1, MSS);
                };
                [0, 1, 3, 2, 4].into_iter().for_each(send);
                let s = rig.stat();
                assert_eq!((s.retrans_segs, s.late_segs, rig.conn(f).holes), (0, 1, 0));
                [5, 7, 9, 11].into_iter().for_each(send);
                assert_eq!(
                    (rig.conn(f).holes, rig.stat().hole_full),
                    (HOLE0 | HOLE1, 1)
                );
                [8, 6].into_iter().for_each(send);
                let s = rig.stat();
                assert_eq!((s.late_segs, s.retrans_segs), (3, 0), "both holes");
                send(10);
                assert_eq!(rig.stat().retrans_segs, 1, "the gap not recorded");
                send(16);
                send(13);
                let c = rig.conn(f);
                let mut holes = [(c.hole_lo0, c.hole_hi0), (c.hole_lo1, c.hole_hi1)];
                holes.sort_unstable();
                let at = |i: u32| S0 + i * MSS;
                assert_eq!(c.holes, HOLE0 | HOLE1);
                assert_eq!(holes, [(at(12), at(13)), (at(14), at(16))], "split");
                [12, 14, 15].into_iter().for_each(send);
                let s = rig.stat();
                assert_eq!((s.late_segs, s.retrans_segs, rig.conn(f).holes), (7, 1, 0));
            });
        }

        /// A loss after the box: the device's repair is a segment seen
        /// again, counted once per segment (a GSO repair of 3 counts 3; one
        /// that grew by new data counts its old part)
        /// (`t_p1_real_retrans`).
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn a_repair_after_the_box_counts_per_segment() {
            variants(|rig| {
                let f = Flow::v4(40102);
                let at = |i: u32| S0 + i * MSS;
                rig.handshake(f, ISN, 0);
                rig.data(f, at(0), 10, MSS);
                rig.ack(f, at(3), 32768, &sack(&[(at(4), at(10))], true));
                rig.data(f, at(3), 1, MSS);
                let s = rig.stat();
                assert_eq!(
                    (s.retrans_segs, s.late_segs, rig.conn(f).retrans),
                    (1, 0, 1)
                );
                rig.gso(f, at(4), 3000, 1000);
                let s = rig.stat();
                assert_eq!(s.retrans_segs, 4, "a GSO repair of 3 segments");
                assert_eq!(s.inflight, 0, "all SACKed, the repairs add nothing");
                rig.gso(f, at(9), 2 * MSS, MSS);
                let s = rig.stat();
                assert_eq!((s.retrans_segs, s.sent_segs), (5, 11), "1 old, 1 new");
                assert_eq!(rig.conn(f).snd_nxt, at(11));
            });
        }

        /// D-SACK blocks (RFC 2883) are counted: a first block below the
        /// ACK, or one inside the second block; a plain SACK is none; they
        /// move no right edge (`t_p1_dsack`).
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn d_sack_blocks_are_counted() {
            variants(|rig| {
                let f = Flow::v4(40103);
                let at = |i: u32| S0 + i * MSS;
                rig.handshake(f, ISN, 0);
                rig.data(f, at(0), 20, MSS);
                rig.ack(f, at(5), 32768, &sack(&[(at(2), at(3))], true));
                assert_eq!(rig.stat().dsack_segs, 1, "below the ACK");
                let blocks = [(at(8), at(9)), (at(7), at(12))];
                rig.ack(f, at(5), 32768, &sack(&blocks, true));
                assert_eq!(rig.stat().dsack_segs, 2, "inside the second block");
                let blocks = [(at(13), at(15)), (at(7), at(12))];
                rig.ack(f, at(5), 32768, &sack(&blocks, true));
                assert_eq!(rig.stat().dsack_segs, 2, "a plain SACK");
                rig.ack(f, at(5), 32768, &sack(&[(at(1), at(4))], false));
                assert_eq!(rig.stat().dsack_segs, 5, "3 segments, no timestamps");
                assert_eq!(rig.conn(f).sack_hi, at(15));
            });
        }

        /// A SACK loss episode and its repair: the tunnel's sum stays
        /// `snd_nxt - max(ACK, highest SACK)` of each connection (a byte
        /// leaves once: the repair's cumulative ACK over SACKed bytes moves
        /// nothing), the sum of the entries the same, and returns to the
        /// true in flight (`t_p1_sack_episode`).
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn the_sum_in_flight_follows_a_loss_episode() {
            variants(|rig| {
                let f = Flow::v4(40104);
                let other = Flow::v4(40105);
                let at = |i: u32| S0 + i * MSS;
                rig.handshake(f, ISN, 0);
                rig.handshake(other, 70000, 0);
                let mut nxt = rig.data(f, at(0), 30, MSS);
                rig.data(other, 70001, 10, MSS);
                let step = |what: &str, segments: u32| {
                    let want = (segments + 10) * MSS;
                    let sum = rig.stat().inflight;
                    assert_eq!((sum, rig.in_flight()), (i64::from(want), want), "{what}");
                };
                rig.ack(f, at(4), 32768, &[]);
                step("ACK 4", 26);
                for hi in [6, 12, 20, 30] {
                    rig.ack(f, at(4), 32768, &sack(&[(at(5), at(hi))], true));
                    step(&format!("SACK up to {hi}"), 30 - hi);
                }
                nxt = rig.data(f, nxt, 5, MSS);
                step("5 new", 5);
                rig.data(f, at(4), 1, MSS);
                step("the repair", 5);
                rig.ack(f, at(30), 32768, &[]);
                step("its cumulative ACK", 5);
                rig.ack(f, nxt, 32768, &[]);
                step("all acked", 0);
                let s = rig.stat();
                assert_eq!((s.retrans_segs, s.delivered), (1, u64::from(35 * MSS)));
                assert_eq!(rig.conn(f).m, nxt);
            });
        }

        /// While the tunnel only measures, the edge the sender sees is the
        /// receiver's: `re_adv` follows the highest, also past the
        /// receiver's own shrink, and the box never takes a connection over
        /// (`ST_OURS`); every ACK passes as it was (the part of
        /// `t_p1_fail_open_and_back` for measuring).
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn while_measuring_the_edge_is_the_receiver_s() {
            variants(|rig| {
                let f = Flow::v4(40106);
                rig.handshake(f, ISN, 0);
                rig.data(f, S0, 120, MSS);
                let windows = (50..56)
                    .map(|i| (i, 300))
                    .chain((56..62).zip([400, 800, 1200, 1600, 2000, 300]));
                let mut edge = ISN + 64240 + 1;
                for (i, win) in windows {
                    let ack = S0 + i * MSS;
                    rig.ack(f, ack, win, &[]);
                    edge = edge.max(ack + (u32::from(win) << 7));
                    let c = rig.conn(f);
                    assert_eq!(c.re_adv, edge, "ACK {i}, window {win}");
                    assert_eq!(c.state & (ST_CTRL | ST_OURS), ST_CTRL, "ACK {i}");
                }
            });
        }

        /// The payload of the box's own sockets and that of forwarded
        /// frames (and those of them with a socket: test runs give every
        /// frame one), what is no TCP, ACKs of connections not tracked; the
        /// interface the daemon names is the box's own too
        /// (`t_p1_counters`; kernels before 6.1 take no interface a frame
        /// came in on in a test run: its own frames only).
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn the_box_s_own_and_forwarded_frames_are_told_apart() {
            variants(|rig| {
                let own = Flow::v4(40107);
                rig.handshake(own, ISN, 0);
                rig.data(own, S0, 2, MSS);
                rig.out(&udp(300), Meta::default());
                let stranger = Flow {
                    local: SocketAddr::new(Ipv4Addr::new(10, 0, 1, 99).into(), 1234),
                    ..own
                };
                let ack = Seg {
                    seq: 1,
                    ..Seg::ack(1, 100, &[])
                };
                rig.back(&stranger.back(&ack));
                let s = rig.stat();
                assert_eq!((s.own_bytes, s.fwd_bytes), (u64::from(2 * MSS), 0));
                assert_eq!(
                    (s.nontcp_bytes, s.unk_acks, s.sk_fwd),
                    (14 + 20 + 8 + 300, 1, 0)
                );
                assert_eq!(rig.conn(own).flags & CN_OWN, CN_OWN);
                if !rig.iif {
                    return;
                }
                let fwd = Flow {
                    local: SocketAddr::new(Ipv4Addr::new(10, 0, 1, 2).into(), 40108),
                    ..own
                };
                rig.handshake(fwd, ISN, 7);
                rig.data_from(fwd, S0, 3, MSS, 7);
                let s = rig.stat();
                assert_eq!(
                    (s.own_bytes, s.fwd_bytes),
                    (u64::from(2 * MSS), u64::from(3 * MSS))
                );
                assert_eq!(s.sk_fwd, 5, "2 of the handshake, 3 of data");
                assert_eq!(rig.conn(fwd).flags & CN_OWN, 0);
                // The interface the daemon names (`own_iif`).
                rig.set_ctl(|c| c.own_iif = 9);
                let third = Flow {
                    local: SocketAddr::new(Ipv4Addr::new(10, 0, 1, 3).into(), 40109),
                    ..own
                };
                rig.handshake(third, ISN, 9);
                rig.data_from(third, S0, 1, MSS, 9);
                rig.data_from(fwd, S0 + 3 * MSS, 1, MSS, 7);
                let s = rig.stat();
                assert_eq!(
                    (s.own_bytes, s.fwd_bytes),
                    (u64::from(3 * MSS), u64::from(4 * MSS))
                );
                assert_eq!(s.sk_fwd, 6);
                assert_eq!(rig.conn(third).flags & CN_OWN, CN_OWN);
            });
        }

        /// An entry evicted from the LRU hash leaves its bytes in the sum of
        /// the tunnel; the sum of the entries the daemon reads tells it the
        /// bias, which the programs then take off the tunnel's in flight
        /// (`t_p1_reconcile`).
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn an_evicted_connection_leaves_its_bytes_in_the_sum() {
            variants(|rig| {
                let flows: Vec<(Flow, u32)> = (0..5_u16)
                    .map(|i| (Flow::v4(40110 + i), ISN + u32::from(i) * 100_000))
                    .collect();
                for (i, &(f, isn)) in (0..).zip(&flows) {
                    rig.handshake(f, isn, 0);
                    rig.data(f, isn + 1, 3 + i, MSS);
                }
                rig.maps.evict(&flows[2].0.key()).unwrap();
                let s = rig.stat();
                assert_eq!(s.inflight, i64::from(25 * MSS));
                assert_eq!(rig.maps.conns().unwrap().len(), 4);
                assert_eq!(s.inflight - i64::from(rig.in_flight()), i64::from(5 * MSS));
                rig.set_ctl(|c| c.bias = i64::from(5 * MSS));
                rig.ack(flows[0].0, S0 + MSS, 32768, &[]);
                let s = rig.stat();
                assert_eq!((s.fsum, s.fcnt), (u64::from(19 * MSS), 1));
                assert_eq!((s.ep0, s.fmax0), (0, i64::from(19 * MSS)));
            });
        }

        /// The round trip of a connection whose segments come in trains a
        /// few ms apart is timed from the first train until its ACK (one
        /// sample per round); a timed segment not acked for 4 s gives way
        /// to new data (`t_p1_rtt_trains`). It sleeps 4 s per variant.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn a_round_trip_is_timed_from_its_first_train() {
            variants(|rig| {
                let f = Flow::v4(40112);
                let sleep = |ms| std::thread::sleep(Duration::from_millis(ms));
                let mark = || rig.conn(f).rtt_mark;
                rig.handshake(f, ISN, 0);
                let n1 = rig.data(f, S0, 2, MSS);
                let m0 = mark();
                assert_eq!(m0 >> 32, u64::from(S0 + MSS), "the first segment");
                sleep(3);
                let n2 = rig.data(f, n1, 2, MSS);
                sleep(3);
                let n3 = rig.data(f, n2, 2, MSS);
                assert_eq!(mark(), m0, "kept across trains 3 ms apart");
                rig.ack(f, S0 + 2 * MSS, 32768, &[]);
                let s = rig.stat();
                let us = s.rtt_sum * 1024 / 1000;
                assert_eq!(s.rtt_cnt, 1);
                assert!((6000..1_000_000).contains(&us), "{us} µs");
                assert_eq!(mark(), 0, "cleared by its ACK");
                let n4 = rig.data(f, n3, 1, MSS);
                assert_eq!(mark() >> 32, u64::from(n3 + MSS), "the next round");
                rig.ack(f, n4, 32768, &[]);
                assert_eq!(rig.stat().rtt_cnt, 2);
                let n5 = rig.data(f, n4, 1, MSS);
                let m1 = mark();
                sleep(500);
                let n6 = rig.data(f, n5, 1, MSS);
                assert_eq!((m1 >> 32, mark()), (u64::from(n4 + MSS), m1), "kept 0.5 s");
                sleep(3600);
                rig.data(f, n6, 1, MSS);
                assert_eq!(mark() >> 32, u64::from(n6 + MSS), "4.1 s: given up");
                assert_eq!(rig.stat().rtt_cnt, 2, "no sample of it");
            });
        }

        /// A RST ends a connection, its entry goes, its bytes leave the
        /// sum; a FIN counts one byte, its ACK ends the connection
        /// (`t_rst_fin`).
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn a_reset_or_an_acked_fin_ends_a_connection() {
            variants(|rig| {
                let f = Flow::v4(40003);
                rig.handshake(f, ISN, 0);
                rig.data(f, S0, 5, MSS);
                rig.ack(f, S0 + MSS, 32768, &[]);
                let rst = Seg {
                    flags: TH_RST,
                    ..Seg::ack(0, 0, &[])
                };
                rig.back(&f.back(&rst));
                assert_eq!(rig.find(&f.key()), None, "its entry goes");
                assert_eq!(rig.stat().inflight, 0);
                let g = Flow::v4(40004);
                rig.handshake(g, ISN, 0);
                let nxt = rig.data(g, S0, 2, MSS);
                let fin = Seg {
                    flags: TH_ACK | TH_FIN,
                    ..Seg::data(nxt, 0)
                };
                rig.out(&g.out(&fin), Meta::default());
                assert_eq!(rig.conn(g).snd_nxt, nxt + 1);
                assert_eq!(rig.stat().inflight, i64::from(2 * MSS + 1));
                rig.ack(g, nxt + 1, 32768, &[]);
                assert_eq!(rig.conn(g).state & ST_DONE, ST_DONE);
                assert_eq!(rig.stat().inflight, 0);
            });
        }

        /// The payload of a GSO packet by the length of the skb (its IP
        /// header may say one segment); the padding of a short ACK is no
        /// payload; a connection whose handshake the box did not see is
        /// made mid-stream, counted, never controlled
        /// (`t_gso_padding_paceonly`).
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn gso_padding_and_connections_made_mid_stream() {
            variants(|rig| {
                let f = Flow::v4(40005);
                rig.handshake(f, ISN, 0);
                let mut gso = f.out(&Seg::data(S0, 3000));
                gso[16..18].copy_from_slice(&(20u16 + 20 + 1000).to_be_bytes());
                let meta = Meta {
                    gso_segs: 3,
                    gso_size: 1000,
                    ..Meta::default()
                };
                rig.out(&gso, meta);
                assert_eq!((rig.conn(f).snd_nxt, rig.stat().sent_segs), (S0 + 3000, 3));
                let mut ack = f.back(&Seg::ack(S0 + 1000, 32768, &[]));
                ack.resize(60, 0);
                rig.back(&ack);
                let c = rig.conn(f);
                assert_eq!(
                    (c.snd_una, c.credit),
                    (S0 + 1000, 0),
                    "padding is no payload"
                );
                let p = Flow {
                    local: SocketAddr::new(Ipv4Addr::new(10, 0, 1, 9).into(), 41000),
                    ..f
                };
                let data = Seg {
                    seq: 77,
                    ack: 5,
                    flags: TH_ACK,
                    ..Seg::data(77, MSS)
                };
                rig.out(&p.out(&data), Meta::default());
                let ack = Seg {
                    seq: 5,
                    ..Seg::ack(77 + MSS, 32768, &[])
                };
                rig.back(&p.back(&ack));
                let c = rig.conn(p);
                assert_eq!((c.flags & CN_PACEONLY, c.state & ST_CTRL), (CN_PACEONLY, 0));
                let s = rig.stat();
                assert_eq!((s.paceonly_bytes, s.paceonly_new), (u64::from(MSS), 1));
                assert_eq!((c.m, s.inflight), (77 + MSS, 2000), "the other's 2000 B");
            });
        }

        /// A device on the other side connects to one behind the box over
        /// IPv6: the SYN comes from the tunnel (`t_local_server_ipv6`).
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn a_device_behind_the_box_serves_over_ipv6() {
            variants(|rig| {
                let ip = |last: u16| IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 4, last));
                let f = Flow {
                    local: SocketAddr::new(ip(1), 445),
                    remote: SocketAddr::new(ip(2), 50000),
                };
                rig.back(&f.back(&Seg {
                    win: 64800,
                    ..Seg::syn(7000, 0, TH_SYN, Some(8), 1420)
                }));
                rig.out(
                    &f.out(&Seg {
                        win: 64800,
                        ..Seg::syn(300, 7001, TH_SYN | TH_ACK, Some(7), 1420)
                    }),
                    Meta::default(),
                );
                let c = rig.conn(f);
                assert_eq!((c.hs_in, c.hs_out), (HS_SYN | HS_WS, HS_SYNACK | HS_WS));
                assert_eq!(
                    (c.rshift, c.mss, c.mss_in, c.syn_win),
                    (8, 1420, 1420, 64800)
                );
                let nxt = rig.data(f, 301, 8, 1420);
                let ack = Seg {
                    seq: 7001,
                    ..Seg::ack(301 + 1420, 8000, &[])
                };
                rig.back(&f.back(&ack));
                assert_eq!(rig.stat().inflight, i64::from(nxt - 301 - 1420));
            });
        }

        /// Without the daemon nothing is counted and no entry made: no
        /// control entry, its flags 0, or its lease lapsed; then renewed,
        /// counted, and lapsed again, no more (`t_lease`, as the blocks
        /// that only measure have it). Only the bytes of what is no TCP by
        /// its first bytes count wherever the daemon made the counters
        /// ([`not_tcp`]: that passes no gate).
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn without_the_daemon_nothing_is_counted() {
            variants(|rig| {
                let lapsed = TunCtl {
                    lease_ns: 1,
                    flags: CF_MEASURE,
                    ..TunCtl::default()
                };
                let off = TunCtl {
                    lease_ns: u64::MAX,
                    ..TunCtl::default()
                };
                let f = Flow::v4(40020);
                for (what, ctl) in [("none", None), ("off", Some(off)), ("lapsed", Some(lapsed))] {
                    rig.maps.forget(IF).unwrap();
                    if let Some(ctl) = ctl {
                        rig.maps.set_ctl(IF, &ctl).unwrap();
                    }
                    rig.handshake(f, ISN, 0);
                    rig.data(f, S0, 4, MSS);
                    rig.ack(f, S0 + MSS, 32768, &[]);
                    let other = udp(100);
                    rig.out(&other, Meta::default());
                    // (The daemon makes the counters with the first
                    // control: zero; the programs make nothing.)
                    let zero = ctl.map(|_| TunStat {
                        nontcp_bytes: u64::try_from(other.len()).unwrap(),
                        ..TunStat::default()
                    });
                    assert_eq!(rig.maps.stat(IF), Ok(zero), "{what}");
                    assert_eq!(rig.maps.state(IF), Ok(None), "{what}");
                    assert_eq!(rig.maps.conns().map(|c| c.len()), Ok(0), "{what}");
                }
                rig.set_ctl(|_| {});
                rig.handshake(f, ISN, 0);
                rig.data(f, S0, 4, MSS);
                let before = rig.stat();
                assert_eq!(before.sent, u64::from(4 * MSS));
                rig.set_ctl(|c| c.lease_ns = 1);
                rig.ack(f, S0 + MSS, 32768, &[]);
                rig.data(f, S0 + 4 * MSS, 1, MSS);
                assert_eq!(rig.stat(), before);
            });
        }

        /// What the daemon writes the programs read where it puts it (the
        /// generation, the epoch: its slot of the counters), what they
        /// write it finds (`interfaces`); a tunnel it forgets has no
        /// entries left and counts nothing, its connections stay until
        /// they age out.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn the_daemon_and_the_programs_agree_on_the_maps() {
            variants(|rig| {
                rig.set_ctl(|c| {
                    c.generation = 5;
                    c.epoch = 7;
                });
                let f = Flow::v4(40030);
                rig.handshake(f, ISN, 0);
                rig.data(f, S0, 2, MSS);
                let c = rig.conn(f);
                assert_eq!((c.gen_seen, c.act_epoch), (5, 7));
                rig.ack(f, S0 + MSS, 32768, &[]);
                let s = rig.stat();
                assert_eq!((s.act, s.act_own, s.rtt_cnt), (1, 1, 1));
                assert_eq!((s.ep1, s.fmax1, s.rtt_min1), (7, i64::from(MSS), s.rtt_sum));
                assert_eq!((s.ep0, s.fmax0, s.rtt_max1), (0, 0, s.rtt_sum));
                assert_eq!(rig.maps.interfaces(), Ok(BTreeSet::from([IF])));
                rig.maps.forget(IF).unwrap();
                assert_eq!(rig.maps.interfaces(), Ok(BTreeSet::new()));
                rig.data(f, S0 + 2 * MSS, 1, MSS);
                assert_eq!(rig.maps.stat(IF), Ok(None));
                assert_eq!(rig.conn(f).snd_nxt, S0 + 2 * MSS);
            });
        }

        /// The VLAN of a frame (its tag in the metadata, as the bridge
        /// leaves it) keys its connection.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn the_vlan_of_a_frame_keys_its_connection() {
            for access in Access::ALL {
                println!("{access:?}");
                let rig = Rig::new(access, Some(30));
                let f = Flow::v4(40040);
                rig.handshake(f, ISN, 0);
                rig.data(f, S0, 2, MSS);
                rig.ack(f, S0 + MSS, 32768, &[]);
                let conns = rig.maps.conns().unwrap();
                let tagged = ConnKey::new(IF, 30, f.local, f.remote);
                assert_eq!(conns.iter().map(|(k, _)| *k).collect::<Vec<_>>(), [tagged]);
                assert_eq!(conns[0].1.snd_una, S0 + MSS);
            }
        }

        /// The TCP header behind IPv4 options (a router alert) is found, in
        /// both directions.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn tcp_behind_ipv4_options_is_found() {
            variants(|rig| {
                let f = Flow::v4(40050);
                let with_options = |mut frame: Vec<u8>| {
                    frame.splice(34..34, [0x94, 4, 0, 0]);
                    frame[14] = 0x46;
                    let len = u16::from_be_bytes([frame[16], frame[17]]) + 4;
                    frame[16..18].copy_from_slice(&len.to_be_bytes());
                    frame
                };
                let mss = u16::try_from(MSS).unwrap();
                let syn = Seg::syn(ISN, 0, TH_SYN, Some(7), mss);
                rig.out(&with_options(f.out(&syn)), Meta::default());
                let synack = Seg::syn(RISN, S0, TH_SYN | TH_ACK, Some(7), mss);
                rig.back(&with_options(f.back(&synack)));
                rig.out(&with_options(f.out(&Seg::data(S0, MSS))), Meta::default());
                rig.back(&with_options(f.back(&Seg::ack(S0 + MSS, 32768, &[]))));
                let c = rig.conn(f);
                assert_eq!(
                    (c.hs_out, c.hs_in, c.mss),
                    (HS_SYN | HS_WS, HS_SYNACK | HS_WS, mss)
                );
                assert_eq!((c.snd_nxt, c.snd_una), (S0 + MSS, S0 + MSS));
                assert_eq!(rig.stat().delivered, u64::from(MSS));
            });
        }

        /// What is no TCP by its first bytes ([`not_tcp`]: UDP of IPv4 and
        /// IPv6, ARP, TCP of IPv6 behind an extension header, which `parse`
        /// does not walk) passes no gate: its bytes count as no TCP also
        /// where the lease of the tunnel ran out, as long as the tunnel has
        /// counters, and no connection gets an entry. A fragment of TCP
        /// (its protocol says TCP) waits for the gate as before. On the way
        /// in each passes as it was.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn what_is_no_tcp_by_its_first_bytes_passes_no_gate() {
            variants(|rig| {
                let ip = |last: u16| IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 4, last));
                let f6 = Flow {
                    local: SocketAddr::new(ip(1), 40070),
                    remote: SocketAddr::new(ip(2), PORT),
                };
                let mut udp6 = f6.out(&Seg::data(S0, 100));
                udp6[20] = 17;
                let mut behind_ext = f6.out(&Seg::data(S0, 100));
                behind_ext[20] = 0;
                let mut arp = vec![0xff; 6];
                arp.extend([2, 0, 0, 0, 0, 1, 8, 6]);
                arp.resize(60, 0);
                let mut fragment = Flow::v4(40071).out(&Seg::data(S0, MSS));
                fragment[20..22].copy_from_slice(&185_u16.to_be_bytes());
                rig.set_ctl(|c| c.lease_ns = 0);
                let frames = [udp(100), udp6, behind_ext, arp];
                for frame in &frames {
                    rig.out(frame, Meta::default());
                    rig.back(frame);
                }
                rig.out(&fragment, Meta::default());
                let len: usize = frames.iter().map(Vec::len).sum();
                let s = rig.stat();
                assert_eq!((s.nontcp_bytes, s.sent), (u64::try_from(len).unwrap(), 0));
                assert!(rig.maps.conns().unwrap().is_empty());
                rig.set_ctl(|_| {});
                rig.out(&fragment, Meta::default());
                let len = len + fragment.len();
                assert_eq!(rig.stat().nontcp_bytes, u64::try_from(len).unwrap());
            });
        }

        /// A fragment of IPv4 (the first, a later one) counts as no TCP.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn a_fragment_is_no_tcp() {
            variants(|rig| {
                let f = Flow::v4(40060);
                rig.handshake(f, ISN, 0);
                let mut len = 0;
                for flags_offset in [0x2000_u16, 185] {
                    let mut frame = f.out(&Seg::data(S0, MSS));
                    frame[20..22].copy_from_slice(&flags_offset.to_be_bytes());
                    rig.out(&frame, Meta::default());
                    len += frame.len();
                }
                let s = rig.stat();
                assert_eq!((s.nontcp_bytes, s.sent), (u64::try_from(len).unwrap(), 0));
                assert_eq!(rig.conn(f).snd_nxt, S0);
            });
        }

        /// The window scale of a SYN is read where its option ends the
        /// header and the frame (3 bytes); one above 14 is taken as 14 (RFC
        /// 7323).
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn a_window_scale_that_ends_a_syn_is_read() {
            variants(|rig| {
                for (port, ws, shift) in [(40070, 9, 9), (40071, 15, 14)] {
                    let f = Flow::v4(port);
                    let options = |ws| vec![2, 4, 0x05, 0xa8, 4, 2, 1, 1, 1, 3, 3, ws];
                    let syn = Seg {
                        options: options(6),
                        ..Seg::syn(ISN, 0, TH_SYN, None, 0)
                    };
                    rig.out(&f.out(&syn), Meta::default());
                    let synack = Seg {
                        options: options(ws),
                        ..Seg::syn(RISN, S0, TH_SYN | TH_ACK, None, 0)
                    };
                    rig.back(&f.back(&synack));
                    let c = rig.conn(f);
                    assert_eq!((c.hs_out, c.hs_in), (HS_SYN | HS_WS, HS_SYNACK | HS_WS));
                    assert_eq!((c.rshift, c.mss, c.mss_in), (shift, 1448, 1448), "{ws}");
                }
            });
        }

        // The departure times and the windows (P2 and P3 of the prototype):
        // the cases of `test_rwnd.py` that hold its rules of safety. The
        // rates are lower than there (a frame of 1448 bytes every 11.6 ms):
        // the times stay ahead of the clock also where a test run is slow
        // (a kernel in QEMU).

        /// ns per KiB at 1 Mbit/s, 100 Mbit/s, 200 Mbit/s.
        const NPK1: u32 = 8_192_000;
        const NPK100: u32 = 81_920;
        const NPK200: u32 = 40_960;
        /// A segment of [`MSS`] at those rates (ns).
        const SPACE1: u64 = (MSS as u64 * NPK1 as u64) >> 10;
        const SPACE100: u64 = (MSS as u64 * NPK100 as u64) >> 10;
        const SPACE200: u64 = (MSS as u64 * NPK200 as u64) >> 10;
        /// The cut of the probe (16.16): (1 - h) 0.98 with h 5 %.
        const H_CUT: u32 = 61_014;

        /// The control entry of a tunnel whose programs act and pace
        /// (`BASE_CTL` and `pace_ctl` of the prototype): an allowance as good
        /// as without end, a new connection at 1 Mbit/s, the line at 200,
        /// lead limits of 1 s.
        fn pacing() -> TunCtl {
            TunCtl {
                lease_ns: u64::MAX,
                flags: CF_ON | CF_PACE,
                generation: 1,
                epoch: 1,
                allow: 1 << 30,
                fair: 1 << 30,
                grow_k: 1 << 15,
                head: 12 * MSS,
                slack: 2 * MSS,
                floor: 2 * MSS,
                init_cap: 16 * MSS,
                free_npk: NPK1,
                line_npk: NPK200,
                lead_max: 1_000_000_000,
                lead_ramp: 1_000_000_000,
                ..TunCtl::default()
            }
        }

        /// The same without pacing (fq is not the root qdisc): the windows
        /// alone.
        fn acting() -> TunCtl {
            TunCtl {
                flags: CF_ON,
                ..pacing()
            }
        }

        impl Rig {
            /// The control entry of the tunnel: `ctl`.
            fn control(&self, ctl: TunCtl) {
                self.maps.set_ctl(IF, &ctl).unwrap();
            }

            /// What the programs keep of the tunnel.
            fn state(&self) -> TunState {
                self.maps.state(IF).unwrap().unwrap_or_default()
            }

            /// `frame` out into the tunnel (as it was): its departure time
            /// after the block (0: none).
            fn depart(&self, frame: &[u8], meta: Meta) -> u64 {
                let (run, ctx) = test_run_skb(&self.egress, frame, &skb(meta), 1).unwrap();
                assert_eq!(run.ret, TC_ACT_UNSPEC as u32, "the frame goes on");
                assert_eq!(run.out, frame, "as it was");
                let at = usize::try_from(SKB_TSTAMP).unwrap();
                u64::from_ne_bytes(ctx[at..at + 8].try_into().unwrap())
            }

            /// The departure times of `n` segments of `flow` from `seq` on.
            fn times(&self, flow: Flow, seq: u32, n: u32) -> Vec<u64> {
                (0..n)
                    .map(|i| {
                        self.depart(&flow.out(&Seg::data(seq + i * MSS, MSS)), Meta::default())
                    })
                    .collect()
            }

            /// `frame` back from the tunnel: the verdict, the frame after
            /// the block.
            fn answer(&self, frame: &[u8]) -> (u32, Vec<u8>) {
                let (run, _) =
                    test_run_skb(&self.ingress, frame, &skb(Meta::default()), 1).unwrap();
                (run.ret, run.out)
            }

            /// The handshake of `flow` under `ctl`, its time past (idle for
            /// two segments at 1 Mbit/s).
            fn paced(&self, flow: Flow, ctl: TunCtl) {
                self.control(ctl);
                self.handshake(flow, ISN, 0);
                std::thread::sleep(Duration::from_nanos(2 * SPACE1));
            }
        }

        /// `test` on the blocks of each variant, the departure times stored
        /// and through the helper where the kernel has it (5.18 on).
        fn stamps(test: impl Fn(&Rig)) {
            let helper = restricted(crate::sys::bpf::probe_tstamp).is_ok();
            for access in Access::ALL {
                for stamp in Stamp::ALL {
                    if stamp == Stamp::Helper && !helper {
                        continue;
                    }
                    println!("{access:?} {stamp:?}");
                    test(&Rig::with(access, stamp, None));
                }
            }
        }

        /// Waits until the time `t` passed.
        fn after(t: u64) {
            while crate::sys::pacer::monotonic_ns() <= t {
                std::thread::sleep(Duration::from_millis(1));
            }
        }

        /// The departure times of a paced connection, never earlier than
        /// its last nor than a time of the sender's own
        /// (`t_p2_spacing`, `t_p2_own_time`, `t_p2_stale_time`,
        /// `t_p2_recreated_entry`): the first frame after idle leaves at
        /// once (no time), each after it at the previous time and its
        /// payload at the rate of the connection; the latest time of the
        /// tunnel (`t_hi`) rounded up, the leads counted. An own time later
        /// than that is kept, an earlier one never taken (the frame goes
        /// behind the queue), nor one in the past; once the queue left, an
        /// own time below `t_last` is raised to it (stale), one after it is
        /// kept. An entry made anew while its queue waits starts behind
        /// `t_hi`.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn departure_times_are_never_earlier_than_t_last_or_an_own_time() {
            stamps(|rig| {
                let f = Flow::v4(40200);
                rig.paced(f, pacing());
                let now = crate::sys::pacer::monotonic_ns();
                let times = rig.times(f, S0, 10);
                assert_eq!(times[0], 0, "after idle: at once");
                assert!(times[1] > now);
                let gaps: Vec<u64> = times[1..].windows(2).map(|w| w[1] - w[0]).collect();
                assert_eq!(gaps, [SPACE1; 8], "at the rate of the connection");
                assert_eq!(rig.conn(f).t_last, times[9]);
                let t_hi = rig.state().t_hi;
                assert!(t_hi > times[9] && t_hi - times[9] <= 1 << 20, "t_hi");
                let s = rig.stat();
                let leads = [
                    s.lead_b0, s.lead_b1, s.lead_b2, s.lead_b3, s.lead_b4, s.lead_b5,
                ];
                assert_eq!(leads.iter().sum::<u64>(), 10, "{leads:?}");
                assert!(
                    s.lead_b0 >= 1 && s.lead_b5 >= 1 && s.lead_sum > 0,
                    "{leads:?}"
                );
                assert_eq!(s.seterr, 0);

                // Own times: later, earlier, in the past.
                let g = Flow::v4(40201);
                rig.paced(
                    g,
                    TunCtl {
                        free_npk: NPK100,
                        ..pacing()
                    },
                );
                rig.times(g, S0, 5);
                let own = rig.conn(g).t_last + 30_000_000;
                let at = |i: u32, tstamp: u64| {
                    let meta = Meta {
                        tstamp,
                        ..Meta::default()
                    };
                    rig.depart(&g.out(&Seg::data(S0 + i * MSS, MSS)), meta)
                };
                assert_eq!(at(5, own), own, "a later own time as it is");
                assert_eq!(rig.conn(g).t_last, own);
                let early = crate::sys::pacer::monotonic_ns() + 1_000_000;
                assert_eq!(at(6, early), own + SPACE100, "an earlier one: behind");
                assert_eq!(at(7, 12_345), own + 2 * SPACE100, "one in the past: none");
                let last = rig.conn(g).t_last;
                after(last + 2 * SPACE100);
                assert_eq!(at(8, last - 50_000), last, "stale: raised to t_last");
                assert_eq!((rig.conn(g).t_last, rig.stat().stale), (last, 1));
                assert_eq!(at(9, last + 1000), last + 1000, "at or after it: as it is");
                assert_eq!((rig.conn(g).t_last, rig.stat().stale), (last + 1000, 1));
                assert_eq!(at(10, 0), 0, "none: none");

                // An entry lost while its queue waits.
                let h = Flow::v4(40202);
                rig.paced(h, pacing());
                let last = *rig.times(h, S0, 10).last().unwrap();
                rig.maps.evict(&h.key()).unwrap();
                let t_hi = rig.state().t_hi;
                let t = rig.depart(&h.out(&Seg::data(S0 + 10 * MSS, MSS)), Meta::default());
                assert!(last <= t_hi && t_hi <= last + (1 << 20));
                assert_eq!(t, t_hi + SPACE1, "made anew: behind t_hi");
                let c = rig.conn(h);
                assert_eq!(
                    (c.flags & CN_PACEONLY, rig.stat().paceonly_new),
                    (CN_PACEONLY, 1)
                );
            });
        }

        /// Off (the lease lapsed, ON cleared, MEASURE set) with a queue
        /// waiting in fq: the next frames go behind it at the line rate,
        /// never earlier; once it left no time is written
        /// (`t_p2_off_drain`). A drain at a line rate too low ends: no time
        /// past `off_ns` and `lead_max`, frozen before it (never earlier),
        /// then none (`t_p2_off_deadline`). Without PACE (fq is not the
        /// root qdisc) no time at all, no lead (`t_p2_no_pace_flag`).
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn nothing_is_written_after_the_off_deadline_or_without_pace() {
            stamps(|rig| {
                for (port, mode) in [(40210, "lease"), (40211, "on"), (40212, "measure")] {
                    let f = Flow::v4(port);
                    rig.paced(f, pacing());
                    let next = rig.data(f, S0, 20, MSS);
                    let queue = rig.conn(f).t_last;
                    let now = crate::sys::pacer::monotonic_ns();
                    rig.control(match mode {
                        "lease" => TunCtl {
                            lease_ns: now,
                            ..pacing()
                        },
                        "on" => TunCtl {
                            flags: CF_PACE,
                            off_ns: now,
                            ..pacing()
                        },
                        _ => TunCtl {
                            flags: CF_ON | CF_PACE | CF_MEASURE,
                            off_ns: now,
                            ..pacing()
                        },
                    });
                    let times = rig.times(f, next, 5);
                    let gaps: Vec<u64> = [queue]
                        .iter()
                        .chain(&times)
                        .collect::<Vec<_>>()
                        .windows(2)
                        .map(|w| w[1] - w[0])
                        .collect();
                    assert!(queue > now, "{mode}");
                    assert_eq!(
                        gaps, [SPACE200; 5],
                        "{mode}: behind the queue, the line rate"
                    );
                    after(rig.conn(f).t_last);
                    let t = rig.depart(&f.out(&Seg::data(next + 5 * MSS, MSS)), Meta::default());
                    assert_eq!(t, 0, "{mode}: the queue left: none");
                }

                // The deadline.
                let ctl = TunCtl {
                    line_npk: NPK1,
                    lead_max: 200_000_000,
                    lead_ramp: 200_000_000,
                    ..pacing()
                };
                let f = Flow::v4(40213);
                rig.paced(f, ctl);
                let next = rig.data(f, S0, 5, MSS);
                let now = crate::sys::pacer::monotonic_ns();
                rig.control(TunCtl {
                    flags: CF_PACE,
                    off_ns: now,
                    ..ctl
                });
                let times = rig.times(f, next, 25);
                let deadline = now + 200_000_000;
                assert!(times[0] > now);
                assert!(times.windows(2).all(|w| w[1] >= w[0]), "never earlier");
                assert!(times.windows(2).any(|w| w[1] - w[0] == SPACE1), "drained");
                assert!(
                    times.iter().all(|&t| t <= deadline),
                    "none past the deadline"
                );
                assert!(times[15..].iter().all(|&t| t == times[24]), "frozen");
                after(rig.conn(f).t_last);
                let t = rig.depart(&f.out(&Seg::data(next + 25 * MSS, MSS)), Meta::default());
                assert_eq!(t, 0, "then none");

                // No PACE.
                let f = Flow::v4(40214);
                rig.paced(f, acting());
                let leads = rig.stat().lead_sum;
                assert_eq!(rig.times(f, S0, 10), [0; 10], "no time without PACE");
                assert_eq!(rig.stat().lead_sum, leads, "no lead");
            });
        }

        /// The window the box gives a connection (`t_handshake_and_rewrite`,
        /// `t_never_shrink_never_above`, `t_no_creep`, `t_lease`): at the
        /// first ACK the edge of the handshake held (rounded down to the
        /// scale), the TCP checksum right, nothing else changed; with less
        /// allowance the edge still never moves left (by a unit of the
        /// scale at most) nor creeps right, the allowance follows the
        /// tunnel; a receiver's window below it, a zero window and every
        /// window once the lease lapsed pass as they are.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn the_window_edge_never_moves_left_and_the_checksum_stays_right() {
            variants(|rig| {
                rig.control(acting());
                let f = Flow::v4(40220);
                rig.handshake(f, ISN, 0);
                rig.data(f, S0, 10, MSS);
                let ack = f.back(&Seg::ack(S0 + 2 * MSS, 32768, &[]));
                let (ret, out) = rig.answer(&ack);
                let edge = ISN + 1 + 64240;
                assert_eq!(ret, TC_ACT_UNSPEC as u32);
                assert_eq!(window_of(&out), (edge - (S0 + 2 * MSS)) / 128, "held");
                assert!(tcp_ok(&ack) && tcp_ok(&out), "the checksum right");
                assert_eq!((&out[..48], &out[52..]), (&ack[..48], &ack[52..]));
                let c = rig.conn(f);
                assert_eq!(
                    (c.re_adv, c.state & ST_OURS, c.cap),
                    (edge, ST_OURS, 16 * MSS)
                );
                assert_eq!(rig.stat().rewritten, 1);

                rig.control(TunCtl {
                    allow: 4 * MSS,
                    fair: 4 * MSS,
                    ..acting()
                });
                for i in 3..9 {
                    let ack = S0 + i * MSS;
                    let (_, out) = rig.answer(&f.back(&Seg::ack(ack, 32768, &[])));
                    let e = ack + window_of(&out) * 128;
                    assert!(
                        edge - 128 < e && e <= edge,
                        "ACK {i}: {e}, never left, no creep"
                    );
                    assert!(tcp_ok(&out), "ACK {i}");
                    assert!(rig.conn(f).cap <= 4 * MSS, "ACK {i}");
                }
                assert_eq!(rig.conn(f).re_adv, edge);

                rig.control(acting());
                for win in [10, 0] {
                    let ack = f.back(&Seg::ack(S0 + 9 * MSS, win, &[]));
                    assert_eq!(rig.answer(&ack), (TC_ACT_UNSPEC as u32, ack), "{win}");
                }
                rig.control(TunCtl {
                    lease_ns: 1,
                    ..acting()
                });
                let ack = f.back(&Seg::ack(S0 + 10 * MSS, 32768, &[]));
                assert_eq!(rig.answer(&ack), (TC_ACT_UNSPEC as u32, ack), "lapsed");
            });
        }

        /// The options of MPTCP in a handshake, as Linux sends them: an
        /// `MP_CAPABLE` of version 1 (HMAC-SHA256) in the SYN, with the key
        /// of the side in the SYN-ACK; an `MP_JOIN` with a token and a
        /// nonce in the SYN, a truncated HMAC and a nonce in the SYN-ACK.
        const MP_CAPABLE_SYN: [u8; 4] = [30, 4, 0x01, 0x01];
        const MP_CAPABLE_SYNACK: [u8; 12] = [30, 12, 0x01, 0x01, 1, 2, 3, 4, 5, 6, 7, 8];
        const MP_JOIN_SYN: [u8; 12] = [30, 12, 0x10, 1, 9, 9, 9, 9, 1, 1, 1, 1];
        const MP_JOIN_SYNACK: [u8; 16] = [30, 16, 0x10, 1, 7, 7, 7, 7, 7, 7, 7, 7, 2, 2, 2, 2];

        /// A subflow of MPTCP keeps the window of its receiver: by RFC 8684
        /// that is the window of the MPTCP connection, shared by all its
        /// subflows, and an allowance of the subflow's own held the whole
        /// connection to about it. An option of MPTCP in both halves of the
        /// handshake makes one, whichever side opens it (`MP_CAPABLE` from
        /// behind the box, its option last; `MP_JOIN` from the other side,
        /// its option first): its ACKs pass as they came, while the window
        /// of a TCP connection beside it is rewritten to its allowance,
        /// which leaves the room of what the subflow has in flight (it
        /// counts in the tunnel's sum as any connection). An option in the
        /// SYN that the SYN-ACK does not answer (MPTCP fell back to TCP)
        /// makes none.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn a_subflow_of_mptcp_keeps_the_receiver_s_window() {
            variants(|rig| {
                rig.control(TunCtl {
                    allow: 20 * MSS,
                    fair: 20 * MSS,
                    ..acting()
                });
                let mss = u16::try_from(MSS).unwrap();
                // The SYN-ACKs with a window of 4 segments: the edge of the
                // handshake holds no allowance back.
                let small = u16::try_from(4 * MSS).unwrap();
                let open = |f: Flow, syn: &[u8], synack: &[u8]| {
                    let mut s = Seg::syn(ISN, 0, TH_SYN, Some(7), mss);
                    s.options.extend(syn);
                    rig.out(&f.out(&s), Meta::default());
                    let mut s = Seg {
                        win: small,
                        ..Seg::syn(RISN, S0, TH_SYN | TH_ACK, Some(7), mss)
                    };
                    s.options.extend(synack);
                    rig.back(&f.back(&s));
                    let ack = Seg {
                        win: 502,
                        ..Seg::data(S0, 0)
                    };
                    rig.out(&f.out(&ack), Meta::default());
                };
                let passes = |f: Flow, ack: u32, what: &str| {
                    let ack = f.back(&Seg::ack(ack, 32768, &[]));
                    assert_eq!(rig.answer(&ack), (TC_ACT_UNSPEC as u32, ack), "{what}");
                };

                // A subflow from behind the box.
                let sub = Flow::v4(40240);
                open(sub, &MP_CAPABLE_SYN, &MP_CAPABLE_SYNACK);
                let c = rig.conn(sub);
                assert_eq!(
                    (c.hs_out, c.hs_in),
                    (HS_SYN | HS_WS | HS_MP, HS_SYNACK | HS_WS | HS_MP)
                );
                rig.data(sub, S0, 12, MSS);
                passes(sub, S0 + 2 * MSS, "MP_CAPABLE");
                let c = rig.conn(sub);
                assert_eq!(c.state & (ST_CTRL | ST_MPTCP | ST_OURS), ST_CTRL | ST_MPTCP);
                assert_eq!(c.re_adv, S0 + 2 * MSS + (32768 << 7), "the receiver's");
                let s = rig.stat();
                assert_eq!(
                    (s.rewritten, s.inflight, s.delivered),
                    (0, i64::from(10 * MSS), u64::from(2 * MSS))
                );

                // TCP beside it: its allowance is the room the subflow's
                // 10 segments leave of 20, and the slack of 2.
                let tcp = Flow::v4(40241);
                open(tcp, &[], &[]);
                rig.data(tcp, S0, 6, MSS);
                let ack = tcp.back(&Seg::ack(S0 + 2 * MSS, 32768, &[]));
                let (ret, out) = rig.answer(&ack);
                assert_eq!(ret, TC_ACT_UNSPEC as u32);
                assert_eq!(window_of(&out), (12 * MSS).div_ceil(128), "rewritten");
                assert!(tcp_ok(&out), "the checksum right");
                let c = rig.conn(tcp);
                assert_eq!((c.hs_out & HS_MP, c.hs_in & HS_MP, c.cap), (0, 0, 12 * MSS));
                assert_eq!(c.state & (ST_MPTCP | ST_OURS), ST_OURS);
                assert_eq!(rig.stat().rewritten, 1);
                passes(sub, S0 + 4 * MSS, "the subflow's next ACK");

                // A subflow the other side opens, MP_JOIN first among the
                // options.
                let join = Flow::v4(40242);
                let mut syn = Seg::syn(RISN, 0, TH_SYN, Some(7), mss);
                syn.options = [&MP_JOIN_SYN[..], &syn.options[..]].concat();
                rig.back(&join.back(&syn));
                let mut synack = Seg {
                    win: small,
                    ..Seg::syn(ISN, RISN + 1, TH_SYN | TH_ACK, Some(7), mss)
                };
                synack.options = [&MP_JOIN_SYNACK[..], &synack.options[..]].concat();
                rig.out(&join.out(&synack), Meta::default());
                let c = rig.conn(join);
                assert_eq!(
                    (c.hs_in, c.hs_out),
                    (HS_SYN | HS_WS | HS_MP, HS_SYNACK | HS_WS | HS_MP)
                );
                rig.data(join, S0, 4, MSS);
                passes(join, S0 + MSS, "MP_JOIN");
                assert_eq!(rig.conn(join).state & (ST_MPTCP | ST_OURS), ST_MPTCP);

                // MPTCP that fell back: TCP.
                let fallback = Flow::v4(40243);
                open(fallback, &MP_CAPABLE_SYN, &[]);
                rig.data(fallback, S0, 4, MSS);
                let ack = fallback.back(&Seg::ack(S0 + MSS, 32768, &[]));
                let (_, out) = rig.answer(&ack);
                assert!(window_of(&out) < 32768, "rewritten");
                let c = rig.conn(fallback);
                assert_eq!((c.hs_out & HS_MP, c.hs_in & HS_MP), (HS_MP, 0));
                assert_eq!(c.state & (ST_MPTCP | ST_OURS), ST_OURS);

                // Each counts in the tunnel's sum: 8, 4, 3 and 3 segments.
                let s = rig.stat();
                assert_eq!((s.rewritten, s.inflight), (2, i64::from(18 * MSS)));
                assert_eq!(rig.in_flight(), 18 * MSS);
            });
        }

        /// A sender behind the box (`Sender` of `test_rwnd.py`): it sends
        /// what the window allows (its congestion window without end), the
        /// ACKs come back for `n` segments at a time, their windows as the
        /// box leaves them.
        struct Sender {
            flow: Flow,
            una: u32,
            nxt: u32,
            edge: u32,
        }

        impl Sender {
            /// After the handshake, the receiver's window `rwin`.
            fn new(rig: &Rig, port: u16, rwin: u16) -> Self {
                let flow = Flow::v4(port);
                let mss = u16::try_from(MSS).unwrap();
                rig.out(
                    &flow.out(&Seg::syn(ISN, 0, TH_SYN, Some(7), mss)),
                    Meta::default(),
                );
                let synack = Seg {
                    win: rwin,
                    ..Seg::syn(RISN, S0, TH_SYN | TH_ACK, Some(7), mss)
                };
                rig.back(&flow.back(&synack));
                let ack = Seg {
                    win: 502,
                    ..Seg::data(S0, 0)
                };
                rig.out(&flow.out(&ack), Meta::default());
                Self {
                    flow,
                    una: S0,
                    nxt: S0,
                    edge: S0 + u32::from(rwin),
                }
            }

            fn send(&mut self, rig: &Rig) {
                while self.nxt + MSS <= self.edge {
                    self.nxt = rig.data(self.flow, self.nxt, 1, MSS);
                }
            }

            fn ack(&mut self, rig: &Rig, n: u32) -> bool {
                if self.nxt - self.una < n * MSS {
                    return false;
                }
                self.una += n * MSS;
                let (_, out) = rig.answer(&self.flow.back(&Seg::ack(self.una, 32768, &[])));
                self.edge = self.una + window_of(&out) * 128;
                true
            }

            /// Sends and acks until `n` rounds of the connection ended.
            fn rounds(&mut self, rig: &Rig, n: u32) {
                let first = rig.conn(self.flow).round_no;
                for _ in 0..2000 {
                    if rig.conn(self.flow).round_no >= first + n {
                        return;
                    }
                    self.send(rig);
                    if !self.ack(rig, 2) {
                        self.send(rig);
                    }
                }
                panic!("{n} rounds");
            }
        }

        /// A connection at its allowance (its window rewritten, 40
        /// segments) for three rounds, on a tunnel of its own (the entries
        /// of the tunnel new); then the daemon starts generation 5 with
        /// `flags` (`CF_CUT`: the cut armed), and the sender sends 4
        /// segments of it (`cut_setup` of `test_rwnd.py`): the sender,
        /// where the data of the generation starts, the control entry.
        fn cut_setup(rig: &Rig, port: u16, flags: u32) -> (Sender, u32, TunCtl) {
            rig.maps.forget(IF).unwrap();
            let cap = 40 * MSS;
            let ctl = TunCtl {
                allow: cap,
                fair: cap,
                init_cap: cap,
                grow_k: 0,
                generation: 4,
                cut_segs: 3,
                h_cut: H_CUT,
                ..acting()
            };
            rig.control(ctl);
            let mut snd = Sender::new(rig, port, u16::try_from(10 * MSS).unwrap());
            snd.rounds(rig, 3);
            let ctl = TunCtl {
                generation: 5,
                flags: CF_ON | flags,
                retrans_at_gen: rig.stat().retrans_ctl,
                ..ctl
            };
            rig.control(ctl);
            snd.ack(rig, 2);
            snd.ack(rig, 2);
            let g0 = snd.nxt;
            snd.send(rig);
            let c = rig.conn(snd.flow);
            assert_eq!((c.gen_seen, c.gen_nxt), (5, g0));
            assert!(snd.nxt - g0 >= 4 * MSS);
            (snd, g0, ctl)
        }

        /// The cut of the probe (`t_p3_cut`): the retransmissions of the
        /// connections whose window the box sets, of data of this
        /// generation, at 0.8 of their cap, reach `cut_segs`: the window of
        /// the tunnel falls to `h_cut` of its in flight, the allowance in
        /// the next ACK (the edge held); once per generation, a new one
        /// takes it back. None where the cut is not armed, the tunnel only
        /// measures, or the data is of the generation before.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn the_probe_is_cut_once_per_generation() {
            variants(|rig| {
                let (mut snd, g0, ctl) = cut_setup(rig, 40230, CF_CUT);
                let flow = snd.flow;
                let resend = |seq: u32| {
                    rig.data(flow, seq, 1, MSS);
                };
                resend(g0);
                resend(g0 + MSS);
                assert_eq!((rig.state().cut, rig.stat().retrans_ctl), (0, 2), "2 of 3");
                resend(g0 + 2 * MSS);
                let (s, t) = (rig.stat(), rig.state());
                let f = u64::try_from(s.inflight).unwrap();
                let allow = (f * u64::from(H_CUT)) >> 16;
                assert_eq!(t.cut, (u64::from(5 ^ CUT_TAG) << 32) | allow, "the cut");
                assert_eq!((t.cut_inflight, t.cut_retrans), (f, 3));
                let cap = rig.conn(flow).cap;
                let edge = snd.edge;
                snd.ack(rig, 1);
                let lowered = rig.conn(flow).cap;
                assert!(lowered < cap && u64::from(lowered) <= allow + u64::from(2 * MSS));
                assert!(snd.edge > edge - 128, "the edge held");
                resend(g0 + 3 * MSS);
                assert_eq!(rig.state().cut, t.cut, "once per generation");
                rig.control(TunCtl {
                    generation: 6,
                    ..ctl
                });
                snd.ack(rig, 1);
                assert!(rig.conn(flow).cap >= lowered, "a new generation");

                for (port, flags, measure, before) in [
                    (40231, 0, false, false),
                    (40232, CF_CUT, true, false),
                    (40233, CF_CUT, false, true),
                ] {
                    let (snd, g0, ctl) = cut_setup(rig, port, flags);
                    if measure {
                        rig.control(TunCtl {
                            flags: ctl.flags | CF_MEASURE,
                            ..ctl
                        });
                    }
                    let from = if before { snd.una } else { g0 };
                    for i in 0..4 {
                        rig.data(snd.flow, from + i * MSS, 1, MSS);
                    }
                    let s = rig.stat();
                    let counted = if before { 0 } else { 4 };
                    assert_eq!((s.retrans_segs, s.retrans_ctl), (4, counted), "{port}");
                    assert_eq!(rig.state().cut, 0, "{port}: no cut");
                }
            });
        }

        /// The hold of the ACKs (an experiment, [`crate::sys::win::HOLD_ENV`])
        /// with the programs of the daemon on the real path of the kernel.
        #[allow(unsafe_code)]
        mod hold {
            use std::os::fd::FromRawFd as _;
            use std::time::Instant;

            use super::*;
            use crate::sys::hook::AckHold;
            use crate::sys::netlink::Netlink;
            use crate::sys::pacer::{TunCtl, kernel_maps};
            use crate::sys::tc::TcOps as _;
            use crate::sys::{LinkUpdate, NetOps as _};

            /// The target of the hold (below its cap of 30 ms, which would
            /// bound it otherwise).
            const TARGET_MS: u32 = 25;
            /// The sender's clock of timestamps at the start of the test
            /// (ms; any value).
            const TS_BASE: u32 = 7_000_000;

            /// A packet socket on interface `index` for `protocol` (host
            /// order; 0: one that only sends), a receive timeout of 300 ms.
            fn socket(index: u32, protocol: u16) -> OwnedFd {
                // SAFETY: plain socket calls; results checked.
                unsafe {
                    let fd =
                        libc::socket(libc::AF_PACKET, libc::SOCK_RAW, i32::from(protocol.to_be()));
                    assert!(fd >= 0, "socket");
                    let mut addr: libc::sockaddr_ll = std::mem::zeroed();
                    addr.sll_family = libc::AF_PACKET as u16;
                    addr.sll_protocol = protocol.to_be();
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
                let n =
                    unsafe { libc::send(fd.as_raw_fd(), frame.as_ptr().cast(), frame.len(), 0) };
                assert_eq!(usize::try_from(n).ok(), Some(frame.len()), "send");
            }

            /// The frames from the other side of the connections (port
            /// [`PORT`]) that arrive, `n` at most, each with when.
            fn receive(fd: &OwnedFd, n: usize) -> Vec<(Instant, Vec<u8>)> {
                let mut out = Vec::new();
                while out.len() < n {
                    let mut buf = vec![0u8; 2048];
                    // SAFETY: `buf` lives for the call, with its length.
                    let got = unsafe {
                        libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0)
                    };
                    let at = Instant::now();
                    let Ok(got) = usize::try_from(got) else { break };
                    buf.truncate(got);
                    if buf.len() >= 54 && buf[12..14] == [8, 0] && buf[34..36] == PORT.to_be_bytes()
                    {
                        out.push((at, buf));
                    }
                }
                out
            }

            /// NOP NOP and the timestamp option.
            fn ts(val: u32, ecr: u32) -> Vec<u8> {
                let mut o = vec![1, 1, 8, 10];
                o.extend(val.to_be_bytes());
                o.extend(ecr.to_be_bytes());
                o
            }

            /// Data of the local end with its timestamp `val`.
            fn data(seq: u32, val: u32) -> Seg {
                Seg {
                    options: ts(val, 1),
                    ..Seg::data(seq, 1000)
                }
            }

            /// A pure ACK of the other end, `win` its mark, echoing `ecr`.
            fn ack(ack: u32, win: u16, ecr: u32) -> Seg {
                Seg::ack(ack, win, &ts(5, ecr))
            }

            /// The ms since `start`, on the sender's clock of timestamps.
            fn clock(start: Instant) -> u32 {
                TS_BASE + u32::try_from(start.elapsed().as_millis()).unwrap()
            }

            /// Opens connection `flow` (the box sees its handshake), the
            /// SYN-ACK read where it came out.
            fn open(flow: Flow, out: &OwnedFd, back: &OwnedFd, seen: &OwnedFd) {
                let mss = u16::try_from(MSS).unwrap();
                send(out, &flow.out(&Seg::syn(ISN, 0, TH_SYN, Some(7), mss)));
                let synack = Seg::syn(RISN, S0, TH_SYN | TH_ACK, Some(7), mss);
                send(back, &flow.back(&synack));
                send(out, &flow.out(&Seg::data(S0, 0)));
                assert_eq!(receive(seen, 1).len(), 1, "the SYN-ACK");
            }

            /// A veth pair whose end `wlhb` is the tunnel with the programs
            /// of the daemon (both ways, the hold through the daemon's ifb
            /// with its fq, [`crate::sys::hold_dev::ensure`], the tunnel
            /// measuring), frames out into it sent on `wlhb`, frames back
            /// from it sent on `wlha`, what comes out of the receive path
            /// of `wlhb` read there (the held frames come back past its
            /// taps, to the sockets of a protocol).
            ///
            /// A connection opens, sends two segments 20 ms apart; then
            /// back: an ACK of no connection, an ACK that echoes the
            /// second segment (held to its time plus the target), one that
            /// echoes the first (whose own time is earlier: no earlier than
            /// the one before), a segment with payload and another ACK.
            /// The first, the data and the ACK after it at once (the data
            /// ends the hold, counted, and nothing after it waits), the two
            /// held ACKs after about the target, in order; every frame as
            /// it was sent.
            /// A second connection whose segment passes late (it fills a
            /// gap) and a third that sends a segment again: their holds
            /// end (counted), and their next ACKs pass at once.
            #[tokio::test]
            #[ignore = "needs CAP_NET_ADMIN, CAP_NET_RAW, CAP_BPF and the module ifb"]
            async fn held_acks_come_out_after_the_target_in_order() {
                if crate::sys::bpf::probe_tstamp().is_err() {
                    println!("no bpf_skb_set_tstamp on this kernel: no hold of the ACKs");
                    return;
                }
                let release = release();
                let mut numbers = release.split(['.', '-']).map(|n| n.parse::<u32>().ok());
                let version = numbers.next().flatten().zip(numbers.next().flatten());
                if let Err(e) = crate::sys::win::hold_kernel(version) {
                    println!("{release}: {e}: no hold of the ACKs");
                    return;
                }
                let net = Netlink::connect().unwrap();
                let ifb = crate::sys::hold_dev::ensure(&net, 0)
                    .await
                    .expect("the device of the hold (the module ifb)")
                    .index;
                net.create_veth("wlha", "wlhb", [2, 0, 0, 0, 0, 1])
                    .await
                    .unwrap();
                let links = net.links().await.unwrap();
                let index = |n: &str| links.iter().find(|l| l.name == n).unwrap().index;
                let (a, b) = (index("wlha"), index("wlhb"));
                for i in [a, b] {
                    let up = LinkUpdate {
                        up: Some(true),
                        ..LinkUpdate::default()
                    };
                    net.update_link(i, &up).await.unwrap();
                }
                net.add_clsact(b).await.unwrap();
                let hold = AckHold {
                    ifindex: ifb,
                    target_ns: TARGET_MS * 1_000_000,
                    window_ns: 3_000_000_000,
                };
                for direction in [Direction::Ingress, Direction::Egress] {
                    let spec = HookSpec {
                        pacer_hold: Some(hold),
                        stamp: Stamp::Helper,
                        ..HookSpec::measuring(direction)
                    };
                    net.set_hook(b, &spec).await.unwrap();
                }
                let maps = kernel_maps().unwrap();
                let ctl = TunCtl {
                    lease_ns: u64::MAX,
                    flags: CF_MEASURE,
                    ..TunCtl::default()
                };
                maps.set_ctl(b, &ctl).unwrap();
                let (out, back, seen) = (socket(b, 0), socket(a, 0), socket(b, 0x0800));
                receive(&seen, usize::MAX);

                let flow = Flow::v4(40_001);
                let start = Instant::now();
                open(flow, &out, &back, &seen);
                let v1 = clock(start);
                send(&out, &flow.out(&data(S0, v1)));
                std::thread::sleep(Duration::from_millis(20));
                let v2 = clock(start);
                send(&out, &flow.out(&data(S0 + 1000, v2)));
                let second = Instant::now();

                let other = Flow::v4(40_002).back(&ack(S0, 999, v2));
                let sent = [
                    other,
                    flow.back(&ack(S0 + 1000, 1001, v2)),
                    flow.back(&ack(S0 + 2000, 1002, v1)),
                    flow.back(&Seg {
                        options: ts(6, v2),
                        flags: TH_ACK | TH_PSH,
                        win: 1003,
                        payload: 100,
                        ..Seg::ack(S0 + 2000, 0, &[])
                    }),
                    flow.back(&ack(S0 + 2000, 1004, v2)),
                ];
                let sending = Instant::now();
                for f in &sent {
                    send(&back, f);
                }
                let came = receive(&seen, sent.len());
                let frames: Vec<&Vec<u8>> = came.iter().map(|(_, f)| f).collect();
                assert_eq!(
                    frames,
                    [&sent[0], &sent[3], &sent[4], &sent[1], &sent[2]],
                    "the data and the ACK after it first, then the held ACKs in order, as sent"
                );
                let ms = |at: Instant, from: Instant| at.duration_since(from).as_secs_f64() * 1e3;
                let at_once = ms(came[0].0, sending);
                assert!(
                    at_once < 10.0,
                    "the frame of no connection at once: {at_once:.2} ms"
                );
                let data_at = ms(came[1].0, sending);
                assert!(data_at < 10.0, "the data at once: {data_at:.2} ms");
                let after_data = ms(came[2].0, sending);
                assert!(
                    after_data < 10.0,
                    "the ACK after the data at once: {after_data:.2} ms"
                );
                // The second segment passed at `second` (its timestamp's ms
                // up to 1 ms before): held until then plus the target.
                let held = ms(came[3].0, second);
                let target = f64::from(TARGET_MS);
                assert!(
                    (target - 1.5..target + 20.0).contains(&held),
                    "held {held:.2} ms after its data, the target {target} ms"
                );
                let behind = ms(came[4].0, came[3].0);
                assert!(behind < 5.0, "the other right behind it: {behind:.2} ms");
                let stat = maps.stat(b).unwrap().expect("the counters of the tunnel");
                assert_eq!((stat.hold_acks, stat.hold_data), (2, 1), "{stat:?}");
                assert!(
                    stat.hold_max >= u64::from(TARGET_MS - 3) * 1000,
                    "the longest hold {} µs",
                    stat.hold_max
                );
                println!(
                    "hold: no connection {at_once:.2} ms, the data {data_at:.2} ms, the ACK after \
                     it {after_data:.2} ms; the first held {held:.2} ms after its data (target \
                     {target} ms), the last {behind:.2} ms behind it; counted {} held, the \
                     longest {} µs",
                    stat.hold_acks, stat.hold_max
                );

                // A segment late (the box saw the one after it first), and
                // a segment sent again: the hold ends; the next ACK passes
                // at once.
                for (port, segs) in [(40_003, [S0 + 1000, S0]), (40_004, [S0, S0])] {
                    let flow = Flow::v4(port);
                    open(flow, &out, &back, &seen);
                    let v = clock(start);
                    for seq in segs {
                        send(&out, &flow.out(&data(seq, v)));
                    }
                    let sending = Instant::now();
                    send(&back, &flow.back(&ack(S0 + 2000, 1005, v)));
                    let came = receive(&seen, 1);
                    assert_eq!(came.len(), 1, "the ACK after the hold");
                    let at_once = ms(came[0].0, sending);
                    assert!(at_once < 10.0, "after the hold at once: {at_once:.2} ms");
                }
                let stat = maps.stat(b).unwrap().unwrap();
                assert_eq!(
                    (
                        stat.hold_acks,
                        stat.hold_retrans,
                        stat.hold_late,
                        stat.hold_data,
                        stat.hold_window,
                        stat.hold_odd
                    ),
                    (2, 1, 1, 1, 0, 0),
                    "{stat:?}"
                );
                net.delete_link(a).await.unwrap();
                net.delete_link(ifb).await.unwrap();
            }
        }
    }

    /// What the blocks cost on the running kernel, each alone in its
    /// program, the tunnel measuring: ns per run of a test run
    /// (`BPF_PROG_TEST_RUN`) on the frames of a connection, beside the empty
    /// program. A measurement, not one of the kernel tests:
    /// `scripts/bpf-cost.sh` (pinned to a core, nothing else running).
    mod cost {
        use std::os::fd::OwnedFd;

        use super::in_kernel::{Flow, IF, ISN, MSS, Meta, Rig, S0, Seg, sack, skb, udp};
        use super::*;
        use crate::sys::bpf::{restricted, restricted_perfmon, test_run_skb};
        use crate::sys::hook::HookSpec;
        use crate::sys::pacer::PacerMaps as _;

        /// Runs per call, the kernel's mean of them one value.
        const REPEAT: u32 = 1_000_000;
        /// Calls of [`REPEAT`] runs per frame (their median).
        const CALLS: usize = 3;
        /// Calls of one run each, every one on a fresh frame (their median).
        const SINGLE: u32 = 1001;

        /// The frames, the rows of the table.
        const CASES: [&str; 10] = [
            "new data (a fresh segment each run)",
            "ACK of a segment (a fresh one each run)",
            "ACK of a segment with a SACK block (a fresh one each run)",
            "old data (the same segment again: sent again)",
            "the same ACK again (nothing new acked)",
            "the same ACK with a SACK block again",
            "no TCP (UDP, 100 bytes; the same again)",
            "no TCP on the way in (UDP, 100 bytes; the same again)",
            "no control entry: the gate off (the same ACK again)",
            "the empty program: a fresh segment / the same again",
        ];

        /// The median of `values`.
        fn median(mut values: Vec<u32>) -> u32 {
            values.sort_unstable();
            values[values.len() / 2]
        }

        /// ns per run of `prog` on `frame`, [`REPEAT`] runs on one skb (the
        /// median of [`CALLS`] calls).
        fn repeated(prog: &OwnedFd, frame: &[u8]) -> u32 {
            let call = || {
                let (run, _) = test_run_skb(prog, frame, &skb(Meta::default()), REPEAT).unwrap();
                run.ns
            };
            median((0..CALLS).map(|_| call()).collect())
        }

        /// ns of one run of `prog` on each of `frames` (their median; with
        /// the kernel's timer around it).
        fn single(prog: &OwnedFd, frames: impl Iterator<Item = Vec<u8>>) -> u32 {
            let call = |frame: Vec<u8>| {
                let (run, _) = test_run_skb(prog, &frame, &skb(Meta::default()), 1).unwrap();
                run.ns
            };
            median(frames.map(call).collect())
        }

        /// ns per run of each of [`CASES`] in the variant `access`, with the
        /// capabilities of the service (and `CAP_PERFMON` where `perfmon`);
        /// `None` where the kernel refuses it. One connection: its
        /// handshake, then [`SINGLE`] new segments, each acked, as many
        /// again, each acked with a SACK block of the one after the next.
        fn column(access: Access, perfmon: bool) -> Option<Vec<String>> {
            let rig = Rig::load(access, Stamp::Store, perfmon, None).ok()?;
            let insns = crate::sys::hookgen::program(&HookSpec::new(Direction::Egress));
            let load = || crate::sys::bpf::load(&insns, "test_empty").unwrap();
            let empty = if perfmon {
                restricted_perfmon(load)
            } else {
                restricted(load)
            };
            let f = Flow::v4(40030);
            let at = |i: u32| S0 + i * MSS;
            let data = |i: u32| f.out(&Seg::data(at(i), MSS));
            let ack = |i: u32, blocks: &[(u32, u32)]| {
                let options = if blocks.is_empty() {
                    Vec::new()
                } else {
                    sack(blocks, true)
                };
                f.back(&Seg::ack(at(i), 32768, &options))
            };
            rig.handshake(f, ISN, 0);
            let new = single(&rig.egress, (0..SINGLE).map(data));
            let acked = single(&rig.ingress, (1..=SINGLE).map(|i| ack(i, &[])));
            rig.data(f, at(SINGLE), SINGLE + 2, MSS);
            let sacked = single(
                &rig.ingress,
                (SINGLE + 1..=2 * SINGLE).map(|i| ack(i, &[(at(i + 1), at(i + 2))])),
            );
            let last = 2 * SINGLE;
            let old = repeated(&rig.egress, &data(last + 1));
            let again = repeated(&rig.ingress, &ack(last, &[]));
            let again_sacked = repeated(&rig.ingress, &ack(last, &[(at(last + 1), at(last + 2))]));
            let other = repeated(&rig.egress, &udp(100));
            let other_in = repeated(&rig.ingress, &udp(100));
            rig.maps.forget(IF).unwrap();
            let off = repeated(&rig.ingress, &ack(last, &[]));
            let floor = single(&empty, (0..SINGLE).map(data));
            let floor_repeated = repeated(&empty, &data(0));
            let mut out: Vec<String> = [
                new,
                acked,
                sacked,
                old,
                again,
                again_sacked,
                other,
                other_in,
                off,
            ]
            .iter()
            .map(u32::to_string)
            .collect();
            out.push(format!("{floor} / {floor_repeated}"));
            Some(out)
        }

        /// The barriers against a speculative store bypass (Spectre v4) the
        /// verifier put into the program `prog`: the instructions
        /// `BPF_ST | BPF_NOSPEC` of its translated code (an LFENCE each in
        /// the JIT of x86, nothing on arm64). Without `CAP_PERFMON` it puts
        /// one after each store onto the stack that spills a pointer or
        /// writes a slot that is not yet plain data (one never written, one
        /// that holds a spilled register: with `CAP_BPF` a store of 8 bytes
        /// of a bounded value spills it); a store into a value of a map
        /// gets none.
        pub(in crate::sys) fn barriers(prog: &OwnedFd) -> usize {
            use crate::sys::bpf::{ATTR_SIZE, put32, put64, sys_bpf};
            use std::os::fd::AsRawFd as _;
            const BPF_OBJ_GET_INFO_BY_FD: libc::c_long = 15;
            // `struct bpf_prog_info` up to `xlated_prog_insns`.
            let get = |info: &mut [u8; 40]| {
                let mut attr = [0u8; ATTR_SIZE];
                put32(&mut attr, 0, u32::try_from(prog.as_raw_fd()).unwrap());
                put32(&mut attr, 4, 40);
                put64(&mut attr, 8, info.as_mut_ptr() as u64);
                sys_bpf(BPF_OBJ_GET_INFO_BY_FD, &mut attr).unwrap();
            };
            let mut info = [0u8; 40];
            get(&mut info);
            let len = u32::from_ne_bytes(info[20..24].try_into().unwrap());
            let mut code = vec![0u8; usize::try_from(len).unwrap()];
            let mut info = [0u8; 40];
            info[20..24].copy_from_slice(&len.to_ne_bytes());
            info[32..40].copy_from_slice(&(code.as_mut_ptr() as u64).to_ne_bytes());
            get(&mut info);
            code.chunks(8).filter(|i| i[0] == ST | 0xc0).count()
        }

        /// The barriers of each block of the pacer ([`barriers`]), each
        /// alone in its program: without lanes and with 4, in both
        /// variants, with the capabilities of the service and with
        /// `CAP_PERFMON` (`refused` where the kernel takes the variant only
        /// with it).
        fn barrier_rows() -> Vec<String> {
            use crate::sys::lanes::{PIN_KEY_SIZE, PIN_VALUE_SIZE, PINS_MAP};
            use std::os::fd::AsRawFd as _;
            let maps = restricted(crate::sys::pacer::KernelMaps::create).unwrap();
            let pins = restricted(|| {
                crate::sys::bpf::Map::lru_hash(PINS_MAP, PIN_KEY_SIZE, PIN_VALUE_SIZE, 64)
            })
            .unwrap();
            let lanes = crate::sys::hook::PacerLanes {
                base: 77,
                peer: std::net::Ipv4Addr::new(192, 0, 2, 2),
                n: 4,
            };
            let mut rows = Vec::new();
            for (what, direction, with) in [
                ("data (out)", Direction::Egress, None),
                ("ACKs (in)", Direction::Ingress, None),
                ("data (out), 4 lanes", Direction::Egress, Some(lanes)),
                ("ACKs (in), 4 lanes", Direction::Ingress, Some(lanes)),
            ] {
                let mut cells = Vec::new();
                for perfmon in [false, true] {
                    for access in Access::ALL {
                        let spec = HookSpec {
                            access,
                            pacer_lanes: with,
                            ..HookSpec::measuring(direction)
                        };
                        let mut insns = super::in_kernel::program(&spec, &maps, None);
                        set_maps(&mut insns, &[(MAP_LANES, pins.fd().as_raw_fd())]);
                        let load = || crate::sys::bpf::load(&insns, "test_pacer");
                        let prog = if perfmon {
                            restricted_perfmon(load)
                        } else {
                            restricted(load)
                        };
                        cells.push(prog.map_or("refused".into(), |p| barriers(&p).to_string()));
                    }
                }
                rows.push(format!("| {what} | {} |", cells.join(" | ")));
            }
            rows
        }

        /// ns per run of each frame through both blocks, in both variants,
        /// with the capabilities of the service and with `CAP_PERFMON` as
        /// well (the verifier hardens a program against Spectre without
        /// it: the cost of that).
        #[test]
        #[ignore = "a measurement: scripts/bpf-cost.sh"]
        fn per_frame() {
            let columns: Vec<(String, Option<Vec<String>>)> = [false, true]
                .into_iter()
                .flat_map(|perfmon| Access::ALL.map(|access| (access, perfmon)))
                .map(|(access, perfmon)| {
                    let name = match access {
                        Access::Helper => "helpers",
                        Access::Direct => "direct",
                    };
                    let caps = if perfmon { ", CAP_PERFMON" } else { "" };
                    (format!("{name}{caps}"), column(access, perfmon))
                })
                .collect();
            let names: Vec<&str> = columns.iter().map(|(n, _)| n.as_str()).collect();
            let head = format!("| Frame | {} |", names.join(" | "));
            let line = format!("|---|{}", "---:|".repeat(columns.len()));
            let rows: Vec<String> = CASES
                .iter()
                .enumerate()
                .map(|(i, case)| {
                    let cells: Vec<String> = columns
                        .iter()
                        .map(|(_, c)| c.as_ref().map_or("refused".into(), |c| c[i].clone()))
                        .collect();
                    format!("| {case} | {} |", cells.join(" | "))
                })
                .collect();
            println!("--- bpf-cost begin ---");
            println!(
                "The blocks of the pacer (each alone in its program, the tunnel measuring), \
                 ns per run: one run on a fresh frame (the median of {SINGLE} calls; the \
                 kernel's timer included), or the same frame again (the mean of {REPEAT} \
                 runs, the median of {CALLS} calls):"
            );
            println!();
            println!("{head}\n{line}\n{}", rows.join("\n"));
            println!();
            println!(
                "The barriers against a speculative store bypass in each block of the pacer \
                 (`BPF_ST | BPF_NOSPEC` in the translated program, an LFENCE each on x86; in \
                 the code, not per frame):"
            );
            println!();
            println!("{}", head.replace("| Frame |", "| Block |"));
            println!("{line}\n{}", barrier_rows().join("\n"));
            println!("--- bpf-cost end ---");
        }

        /// The cores this thread may run on.
        #[allow(unsafe_code)]
        fn allowed_cores() -> Vec<usize> {
            // SAFETY: a zeroed cpu_set_t is a valid empty set; the kernel
            // writes at most its size.
            unsafe {
                let mut set: libc::cpu_set_t = std::mem::zeroed();
                if libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &raw mut set)
                    != 0
                {
                    return vec![0];
                }
                (0..libc::CPU_SETSIZE as usize)
                    .filter(|&c| libc::CPU_ISSET(c, &set))
                    .collect()
            }
        }

        /// Pins this thread to `core`.
        #[allow(unsafe_code)]
        fn pin(core: usize) {
            // SAFETY: as in `allowed_cores`.
            unsafe {
                let mut set: libc::cpu_set_t = std::mem::zeroed();
                libc::CPU_SET(core, &mut set);
                assert_eq!(
                    libc::sched_setaffinity(
                        0,
                        std::mem::size_of::<libc::cpu_set_t>(),
                        &raw const set
                    ),
                    0,
                    "pin to core {core}"
                );
            }
        }

        /// K7: ns per run of the frames that only count (the same ACK again,
        /// the same segment again: sent again), from N threads at once,
        /// each pinned to a core of its own and with a connection of its
        /// own, all on the same tunnel: what the values every CPU writes
        /// cost when many CPUs write them (with `CAP_PERFMON`, through
        /// helpers).
        #[test]
        #[ignore = "a measurement: scripts/bpf-cost.sh --threads"]
        fn contention() {
            let rig = Rig::load(Access::Helper, Stamp::Store, true, None).unwrap();
            let at = |i: u32| S0 + i * MSS;
            let cores = allowed_cores();
            // Each thread's connection: its segment sent again, its ACK.
            let frames: Vec<(Vec<u8>, Vec<u8>)> = (0..cores.len().min(16))
                .map(|k| {
                    let f = Flow::v4(40030 + u16::try_from(k).unwrap());
                    rig.handshake(f, ISN, 0);
                    rig.data(f, at(0), 64, MSS);
                    rig.ack(f, at(1), 32768, &[]);
                    (
                        f.back(&Seg::ack(at(1), 32768, &[])),
                        f.out(&Seg::data(at(1), MSS)),
                    )
                })
                .collect();
            let runs = REPEAT / 4;
            let mut rows = Vec::new();
            for n in [1usize, 2, 4, 8, 16] {
                if n > cores.len() {
                    break;
                }
                let mut cells = Vec::new();
                for (prog, egress) in [(&rig.ingress, false), (&rig.egress, true)] {
                    let per_thread: Vec<u32> = std::thread::scope(|scope| {
                        let handles: Vec<_> = cores[..n]
                            .iter()
                            .zip(&frames)
                            .map(|(&core, (ack, data))| {
                                let frame = if egress { data } else { ack };
                                scope.spawn(move || {
                                    pin(core);
                                    let (run, _) =
                                        test_run_skb(prog, frame, &skb(Meta::default()), runs)
                                            .unwrap();
                                    run.ns
                                })
                            })
                            .collect();
                        handles.into_iter().map(|h| h.join().unwrap()).collect()
                    });
                    let mean = per_thread.iter().map(|&v| u64::from(v)).sum::<u64>()
                        / per_thread.len() as u64;
                    cells.push(mean.to_string());
                }
                rows.push(format!("| {n} | {} |", cells.join(" | ")));
            }
            println!("--- bpf-cost begin ---");
            println!(
                "The blocks of the pacer from N threads at once, each on a core of its own with \
                 a connection of its own, the same tunnel, ns per run (the mean of {runs} runs per thread, \
                 the mean over the threads; helpers, CAP_PERFMON):"
            );
            println!();
            println!("| Threads | the same ACK again | the same segment again (sent again) |");
            println!("|---:|---:|---:|");
            println!("{}", rows.join("\n"));
            println!("--- bpf-cost end ---");
        }
    }
}
