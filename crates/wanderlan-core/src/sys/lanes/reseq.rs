//! The resequencing of striped lanes, an experiment ([`RESEQ_ENV`], off
//! unless set; it means something only where the lanes stripe the flows,
//! [`super::STRIPE_ENV`], and both boxes of a tunnel run it).
//!
//! Striped over lanes whose one-way delays differ by a few ms (and jitter),
//! the packets of a flow arrive out of order, and the sender's TCP takes
//! the reordering for loss (a device's CUBIC fell to a tenth). Here the
//! sender stamps each large packet of a striped flow with the time it
//! leaves, and the receiver lets each such packet on at that time on its
//! own clock (by an offset it learns) plus a delay `D` that covers the
//! spread of the lanes: fq on the device of the hold
//! ([`crate::sys::win::HOLD_DEVICE`]) keeps the packets of each flow
//! sorted by that time (since Linux 4.20 a flow's packets that come out of
//! time order go into its tree, `t_root`), so they leave in the order they
//! were sent, `D` after the earliest they could have come.
//!
//! | Block | Hook | Does |
//! |---|---|---|
//! | [`emit_check`], [`emit_stamp`] (in [`super::emit_steer`], [`crate::sys::hook::Steer::stamp`]) | egress of `wlg<t>` | a packet of a striped flow of [`MIN_LEN`] bytes or more (an skb: a GSO packet's segments share the stamp), with a plain VXLAN header and no UDP checksum, gets the stamp and goes round the lanes; any other packet of it (a pure ACK, ...) goes on the flow's lane, unstamped, and never waits |
//! | [`emit_receive`] | ingress of `wlg<t>` and of each lane device that hands on what it decrypts itself (not those that redirect to `wlg<t>`, [`super::emit_to_base`]) | a stamped VXLAN packet: the stamp cleared (else the VXLAN socket drops it), counted; with a device of the hold its time computed, and where that is still to come (by more than [`LEAD_TICKS`]) the packet gets it as its departure time and goes through the device of the hold, else on at once (late) |
//!
//! The stamp: `CLOCK_MONOTONIC` (`bpf_ktime_get_ns`) in ticks of 1024 ns
//! ([`tick`]), 32 bits, wrapping (after 73 minutes). It goes into the
//! reserved bits of the VXLAN header (8 bytes: flags, 3 reserved, VNI, 1
//! reserved): the flags become [`STAMPED`] (the VNI flag and the marker
//! [`MARK`], a reserved bit no extension of Linux uses), bytes 1 to 3 take
//! the low 24 bits of the stamp (the order of the host: x86-64 and arm64
//! read them alike), byte 7 its high 8 ([`stamped`], [`unstamped`]). The
//! sender stamps only a header that is plain (flags the VNI flag alone,
//! the reserved bytes 0) and a packet without a UDP checksum (VXLAN over
//! IPv4 sends none, and WireGuard tells the receiver every checksum holds):
//! nothing else changes. The receiver writes the plain header back with
//! `BPF_F_RECOMPUTE_CSUM` (a sum over the packet stays right). Linux's
//! `vxlan_rcv` drops a packet with reserved bits set: a box that receives
//! stamps without this experiment drops them, so both run it.
//!
//! The offset: `d` = the tick when it came less its stamp (wrapping) is the
//! offset of the two clocks plus the packet's one-way delay. A tunnel's
//! offset is the earliest `d` of the last one to two half windows
//! ([`HALF_SHIFT`]: 2^32 ns, 4.3 s; [`Window`]), compared as ticks that
//! wrap ([`earlier`]): it follows drift and a path that changes, and a path
//! that becomes faster at once. A packet's lag is `d` less the offset (how
//! far behind the fastest lane it came); its time is `D` less its lag from
//! now, never later than `now + D` (a lag that wraps or is `D` or more:
//! late, on at once; [`release`]). The state of a tunnel ([`STATE_MAP`],
//! one entry per network device and peer, made by the program) is shared
//! by the CPUs: they read it per packet and write it only at a new earliest
//! `d` and at the turn of a half window, plain stores, racy by design (a
//! lost earliest comes again with the next packet; a turn two CPUs make
//! both keeps one of their minima).
//!
//! The device of the hold is an ifb (Ethernet): a packet of a WireGuard
//! device (IP without a MAC header) gets 14 zero bytes in front
//! (`bpf_skb_change_head`) before the redirect, which the ifb takes off
//! again when it hands the packet back to the receive path of the device
//! it came in on, past its taps and filters, on to IP, UDP and VXLAN (the
//! departure time goes at the local delivery). The ifb drops what a
//! redirect from the incoming side did not mark before Linux 6.5
//! ([`crate::sys::win::HOLD_KERNEL_MIN`]): there, or without the device,
//! the block only clears the stamps ([`Reseq::hold`] `None`).
//!
//! Counters per tunnel and CPU ([`STAT_MAP`], [`ReseqStat`]): the stamped
//! packets, those held, those late, those only cleared, the waits and lags
//! (summed in ticks, their most); the daemon logs them every 10 s.

use std::net::Ipv4Addr;
use std::sync::{Arc, OnceLock, PoisonError, RwLock};

use super::super::bpf::*;
use super::super::hook::{LaneReseq, Reseq};
use super::{Fam, S_HDR, S_KEY, S_TUP, S_VAL, lookup, plain_udp, port16, update_with};

/// The environment variable of the experiment: `D` in ms (1 to
/// [`DELAY_MAX_MS`]), how long after the earliest a stamped packet can
/// come it is let on (about the spread of the lanes' one-way delays plus
/// their jitter). 0, unset or anything else: off, nothing stamped or
/// cleared.
pub const RESEQ_ENV: &str = "WANDERLAN_LANE_RESEQ";
/// The most `D` may be (ms).
pub const DELAY_MAX_MS: u32 = 200;
/// The packets of a striped flow that are stamped and go round the lanes:
/// this many bytes or more (`skb->len` at the egress of `wlg<t>`, the
/// outer IPv4 packet; a GSO packet's whole). The smaller ones (pure ACKs,
/// 100 to 160 bytes with their options) stay on the flow's lane and never
/// wait: a held ACK would add `2 D` to the round trip.
pub const MIN_LEN: i32 = 1000;
/// The VNI flag of the VXLAN header.
pub const VXLAN_I: u8 = 0x08;
/// The marker of a stamp in the flags of the VXLAN header (a reserved bit,
/// not one of GBP, GPE or RCO).
pub const MARK: u8 = 0x40;
/// The flags of a stamped VXLAN header.
pub const STAMPED: u8 = VXLAN_I | MARK;
/// A tick of the stamps: 2^10 ns.
pub const TICK_SHIFT: i32 = 10;
/// A half window of the offset: 2^32 ns (4.3 s).
pub const HALF_SHIFT: i32 = 32;
/// A packet whose time comes within this many ticks (8 µs) passes at once.
pub const LEAD_TICKS: u32 = 8;
/// A lag counted is at most this many ticks (1.07 s): a clock that jumped
/// would make the mean meaningless.
pub const LAG_CAP_TICKS: u32 = 1 << 20;

/// The state of the tunnels (hash): key [`key`] (8 bytes), value
/// [`Window`] (16 bytes), made by the programs.
pub const STATE_MAP: &str = "wl_reseq";
/// The counters (a hash with a value per CPU): key [`key`], value
/// [`ReseqStat`] (64 bytes).
pub const STAT_MAP: &str = "wl_reseq_st";
/// Entries of both: tunnels with lanes.
pub const MAP_SIZE: u32 = 64;

// The packet at the egress or ingress of a WireGuard device: IPv4 from
// offset 0, UDP, VXLAN.
const UDP: i16 = 20;
const VXLAN: i16 = 28;
/// The bytes the blocks read: IP, UDP and the VXLAN header.
pub(super) const HDR_LEN: i32 = 36;
// Fields of a window.
const W_START: i16 = 0;
const W_CUR: i16 = 8;
const W_PREV: i16 = 12;
// Fields of the counters.
const ST_SEEN: i16 = 0;
const ST_HELD: i16 = 8;
const ST_LATE: i16 = 16;
const ST_CLEARED: i16 = 24;
const ST_HOLD: i16 = 32;
const ST_HOLD_MAX: i16 = 40;
const ST_LAG: i16 = 48;
const ST_LAG_MAX: i16 = 56;
const ST_SIZE: i16 = 64;
/// The steering: whether a packet is stamped (0: not; else its VNI word
/// with bit 31 set, [`emit_check`]).
pub(super) const S_VX: i16 = S_TUP + 16;
/// The receive: a new window (16 bytes), the zeros of new counters (64).
const S_STATE: i16 = S_TUP + 16;
const S_ZERO: i16 = S_VAL + 8;
/// `bpf_skb_store_bytes`: the sum of a packet that has one follows.
const BPF_F_RECOMPUTE_CSUM: i32 = 1;
/// `BPF_NOEXIST`.
const BPF_NOEXIST: i32 = 1;

/// `D` of this process (ms), once set ([`start`]).
static DELAY_MS: OnceLock<u32> = OnceLock::new();
/// The device of the hold, while it is in place ([`set_hold`]).
static HOLD: RwLock<Option<u32>> = RwLock::new(None);

/// At the start of the daemon: `D` from `value`, the value of
/// [`RESEQ_ENV`] ([`delay_of`]). Once per process.
pub fn start(value: Option<&str>) -> u32 {
    *DELAY_MS.get_or_init(|| delay_of(value))
}

/// `D` of this process (ms): 0 (off) where [`start`] did not set one.
pub fn delay_ms() -> u32 {
    DELAY_MS.get().copied().unwrap_or(0)
}

/// The `D` a value of [`RESEQ_ENV`] asks for: a number of 1 to
/// [`DELAY_MAX_MS`]; 0 for nothing, 0 and anything else.
pub fn delay_of(value: Option<&str>) -> u32 {
    value
        .and_then(|v| v.trim().parse().ok())
        .filter(|d| (1..=DELAY_MAX_MS).contains(d))
        .unwrap_or(0)
}

/// The device the held packets go through (its index), or none: the
/// stamps are only cleared.
pub fn set_hold(index: Option<u32>) {
    *HOLD.write().unwrap_or_else(PoisonError::into_inner) = index;
}

/// The resequencing as the reconcile makes the programs of the lanes from
/// it: `None` where it is off.
pub fn state() -> Option<LaneReseq> {
    let ms = delay_ms();
    (ms > 0).then(|| LaneReseq {
        delay_ns: ms * 1_000_000,
        hold: *HOLD.read().unwrap_or_else(PoisonError::into_inner),
    })
}

/// The tick of `ns` (`CLOCK_MONOTONIC`): 1024 ns, 32 bits, wrapping.
#[allow(clippy::cast_possible_truncation)]
pub fn tick(ns: u64) -> u32 {
    (ns >> TICK_SHIFT) as u32
}

/// True if the tick `a` comes before `b` (ticks that wrap: within 2^31 of
/// each other).
pub fn earlier(a: u32, b: u32) -> bool {
    a.wrapping_sub(b) > 0x7fff_ffff
}

/// The VXLAN header `h` with the stamp `stamp`, as the steering writes it;
/// `None` where it is not plain (it stays as it is, unstamped).
pub fn stamped(h: [u8; 8], stamp: u32) -> Option<[u8; 8]> {
    if h[..4] != [VXLAN_I, 0, 0, 0] || h[7] != 0 {
        return None;
    }
    let s = stamp.to_le_bytes();
    Some([STAMPED, s[0], s[1], s[2], h[4], h[5], h[6], s[3]])
}

/// The stamp of the VXLAN header `h` and the header without it, as the
/// receive reads and writes them; `None`: no stamp.
pub fn unstamped(h: [u8; 8]) -> Option<(u32, [u8; 8])> {
    (h[0] == STAMPED).then(|| {
        (
            u32::from_le_bytes([h[1], h[2], h[3], h[7]]),
            [VXLAN_I, 0, 0, 0, h[4], h[5], h[6], 0],
        )
    })
}

/// The window of a tunnel's offset ([`STATE_MAP`]): the start of the half
/// window (ns), the earliest `d` in it and in the one before.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Window {
    pub start_ns: u64,
    pub cur: u32,
    pub prev: u32,
}

impl Window {
    /// The size of a value of the map.
    pub const SIZE: usize = 16;

    /// The window of a tunnel's first stamped packet, `d` at `now_ns`.
    pub fn new(now_ns: u64, d: u32) -> Self {
        Self {
            start_ns: now_ns,
            cur: d,
            prev: d,
        }
    }

    /// The packet with `d` at `now_ns` seen: the offset after it, as the
    /// program has it. A half window on, the earliest of the one before
    /// stays; two or more on (a pause), the offset of before the pause
    /// stays for the half window that starts: the first burst after a
    /// pause comes all at once (the line hands it on in batches), each
    /// of its later packets would be a new earliest and wait `D` from
    /// when it came, in the order they came, not in the order they were
    /// sent. A `d` earlier than the earliest is the new earliest at once.
    /// A time before the start (another CPU turned the window with a
    /// later time) is in the window.
    pub fn observe(&mut self, now_ns: u64, d: u32) -> u32 {
        let elapsed = now_ns.wrapping_sub(self.start_ns) as i64;
        let halves = if elapsed <= 0 {
            0
        } else {
            elapsed >> HALF_SHIFT
        };
        if halves > 0 {
            let before = if earlier(self.prev, self.cur) {
                self.prev
            } else {
                self.cur
            };
            self.prev = if halves == 1 { self.cur } else { before };
            self.cur = d;
            self.start_ns = now_ns;
        } else if earlier(d, self.cur) {
            self.cur = d;
        }
        if earlier(self.prev, self.cur) {
            self.prev
        } else {
            self.cur
        }
    }

    /// Its bytes in the map.
    pub fn to_bytes(self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[..8].copy_from_slice(&self.start_ns.to_ne_bytes());
        out[8..12].copy_from_slice(&self.cur.to_ne_bytes());
        out[12..].copy_from_slice(&self.prev.to_ne_bytes());
        out
    }

    /// It from the bytes of a value of the map.
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        let b: [u8; Self::SIZE] = b.get(..Self::SIZE)?.try_into().ok()?;
        Some(Self {
            start_ns: u64::from_ne_bytes(b[..8].try_into().ok()?),
            cur: u32::from_ne_bytes(b[8..12].try_into().ok()?),
            prev: u32::from_ne_bytes(b[12..].try_into().ok()?),
        })
    }
}

/// What becomes of a stamped packet ([`release`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// It waits `wait` ticks, until `at_ns` (`CLOCK_MONOTONIC`).
    Hold { wait: u32, at_ns: u64 },
    /// Its time has come (or comes within [`LEAD_TICKS`]): on at once.
    Late,
}

/// The lag of a packet with `d` behind the tunnel's offset `offset`
/// (ticks; one that wraps is a large one).
pub fn lag(d: u32, offset: u32) -> u32 {
    d.wrapping_sub(offset)
}

/// What becomes of a stamped packet of lag `lag` ([`lag`]) at `now_ns`
/// with `D` = `delay_ns`: it waits `D` less its lag, until the tick of now
/// plus that (so packets of one stamp get one time); a lag of `D` or more
/// less [`LEAD_TICKS`]: late. Never longer than `D`.
pub fn release(now_ns: u64, lag: u32, delay_ns: u32) -> Verdict {
    let d = delay_ns >> TICK_SHIFT;
    if lag >= d.saturating_sub(LEAD_TICKS) {
        return Verdict::Late;
    }
    let wait = d - lag;
    Verdict::Hold {
        wait,
        at_ns: ((now_ns >> TICK_SHIFT) + u64::from(wait)) << TICK_SHIFT,
    }
}

/// The key of a tunnel in [`STATE_MAP`] and [`STAT_MAP`]: the network's
/// WireGuard device (ifindex), the peer's inner address (as on the wire).
pub fn key(base: u32, peer: Ipv4Addr) -> [u8; 8] {
    let mut k = [0u8; 8];
    k[..4].copy_from_slice(&base.to_ne_bytes());
    k[4..].copy_from_slice(&peer.octets());
    k
}

/// The counters of a tunnel ([`STAT_MAP`]), summed over the CPUs (the
/// most: the most of them).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReseqStat {
    /// Stamped packets that came.
    pub seen: u64,
    /// Those that waited in the device of the hold.
    pub held: u64,
    /// Those whose time had come: on at once.
    pub late: u64,
    /// Those only cleared (no device of the hold).
    pub cleared: u64,
    /// The waits of those held (ticks), and the longest.
    pub hold_ticks: u64,
    pub hold_max: u64,
    /// The lags of all that came to a device of the hold (ticks, each at
    /// most [`LAG_CAP_TICKS`]), and the largest.
    pub lag_ticks: u64,
    pub lag_max: u64,
}

impl ReseqStat {
    /// The size of a value of the map.
    pub const SIZE: usize = ST_SIZE as usize;

    /// The counters of one CPU's copy.
    fn from_bytes(b: &[u8]) -> Self {
        let at = |i: i16| {
            let i = usize::try_from(i).unwrap_or(0);
            b.get(i..i + 8)
                .and_then(|x| x.try_into().ok())
                .map_or(0, u64::from_ne_bytes)
        };
        Self {
            seen: at(ST_SEEN),
            held: at(ST_HELD),
            late: at(ST_LATE),
            cleared: at(ST_CLEARED),
            hold_ticks: at(ST_HOLD),
            hold_max: at(ST_HOLD_MAX),
            lag_ticks: at(ST_LAG),
            lag_max: at(ST_LAG_MAX),
        }
    }

    /// The copies of the CPUs as one.
    fn merged(copies: impl IntoIterator<Item = Self>) -> Self {
        copies.into_iter().fold(Self::default(), |a, c| Self {
            seen: a.seen + c.seen,
            held: a.held + c.held,
            late: a.late + c.late,
            cleared: a.cleared + c.cleared,
            hold_ticks: a.hold_ticks + c.hold_ticks,
            hold_max: a.hold_max.max(c.hold_max),
            lag_ticks: a.lag_ticks + c.lag_ticks,
            lag_max: a.lag_max.max(c.lag_max),
        })
    }
}

/// A tunnel in the maps: the network's device (ifindex), the peer's inner
/// address.
pub type Tunnel = (u32, Ipv4Addr);

/// The descriptors of the maps of the resequencing, for
/// [`super::super::hookgen::load`].
#[derive(Debug, Clone, Copy)]
pub struct ReseqFds<'a> {
    pub state: std::os::fd::BorrowedFd<'a>,
    pub stat: std::os::fd::BorrowedFd<'a>,
}

/// The maps of the resequencing of this process: made at the first program
/// that receives stamps, kept while it runs, never pinned.
#[derive(Debug)]
pub struct ReseqMaps {
    pub(crate) state: Map,
    pub(crate) stat: Map,
}

impl ReseqMaps {
    /// Makes them.
    pub fn create() -> Result<Self, String> {
        Ok(Self {
            state: Map::hash(STATE_MAP, 8, Window::SIZE as u32, MAP_SIZE)?,
            stat: Map::percpu_hash(STAT_MAP, 8, ReseqStat::SIZE as u32, MAP_SIZE)?,
        })
    }

    /// Their descriptors.
    pub fn fds(&self) -> ReseqFds<'_> {
        ReseqFds {
            state: self.state.fd(),
            stat: self.stat.fd(),
        }
    }

    /// The counters of each tunnel ([`Tunnel`]).
    pub fn stats(&self) -> Result<Vec<(Tunnel, ReseqStat)>, String> {
        let size = ReseqStat::SIZE.next_multiple_of(8);
        Ok(self
            .stat
            .entries()
            .map_err(|e| format!("{STAT_MAP}: {e}"))?
            .into_iter()
            .filter_map(|(k, v)| {
                let k: [u8; 8] = k.try_into().ok()?;
                let base = u32::from_ne_bytes([k[0], k[1], k[2], k[3]]);
                let peer = Ipv4Addr::new(k[4], k[5], k[6], k[7]);
                let stat = ReseqStat::merged(v.chunks(size).map(ReseqStat::from_bytes));
                Some(((base, peer), stat))
            })
            .collect())
    }

    /// The window of the tunnel to `peer` through the device `base`.
    pub fn window(&self, base: u32, peer: Ipv4Addr) -> Result<Option<Window>, String> {
        Ok(self
            .state
            .lookup(&key(base, peer))
            .map_err(|e| format!("{STATE_MAP}: {e}"))?
            .and_then(|v| Window::from_bytes(&v)))
    }
}

/// The maps of the resequencing of this process, made at the first call
/// (an error is kept: the kernel takes no program that receives stamps
/// then).
pub fn kernel_maps() -> Result<Arc<ReseqMaps>, String> {
    static MAPS: OnceLock<Result<Arc<ReseqMaps>, String>> = OnceLock::new();
    MAPS.get_or_init(|| ReseqMaps::create().map(Arc::new))
        .clone()
}

// --- The steering ------------------------------------------------------------

/// The steering, with the header `h` read ([`HDR_LEN`] bytes): whether the
/// packet may be stamped, onto the stack at [`S_VX`] (0: not; else its VNI
/// word with bit 31 set): [`MIN_LEN`] bytes or more, no UDP checksum, a
/// plain VXLAN header. r2 to r4 used; `h` stays.
pub(super) fn emit_check(a: &mut Asm, h: Bytes) {
    let store = a.label();
    a.movi(R4, 0);
    a.ldx(Size::W, R2, R6, SKB_LEN);
    a.jmpi(JLT, R2, MIN_LEN, store);
    h.ldx(a, Size::H, R2, UDP + 6);
    a.jmpi(JNE, R2, 0, store);
    h.ldx(a, Size::W, R2, VXLAN);
    a.jmp32i(JNE, R2, u32::from(VXLAN_I), store);
    h.ldx(a, Size::W, R3, VXLAN + 4);
    a.mov(R2, R3);
    a.alu32i(RSH, R2, 24);
    a.jmpi(JNE, R2, 0, store);
    a.mov(R4, R3);
    a.alu32i(OR, R4, 0x8000_0000);
    a.bind(store);
    a.stx(Size::DW, R10, S_VX, R4);
}

/// The steering: where [`emit_check`] said so, the stamp of now into the
/// VXLAN header ([`stamped`]). r0 to r5 used; r6 to r9 stay.
pub(super) fn emit_stamp(a: &mut Asm) {
    let done = a.label();
    a.ldx(Size::DW, R2, R10, S_VX);
    a.jmpi(JEQ, R2, 0, done);
    a.call(KTIME_GET_NS);
    a.alui(RSH, R0, TICK_SHIFT);
    // Flags and the low 24 bits; the VNI and the high 8.
    a.mov(R3, R0);
    a.alu32i(LSH, R3, 8);
    a.alu32i(OR, R3, u32::from(STAMPED));
    a.mov(R4, R0);
    a.alu32i(AND, R4, 0xff00_0000);
    a.ldx(Size::DW, R2, R10, S_VX);
    a.alu32i(AND, R2, 0x00ff_ffff);
    a.alu32(OR, R2, R4);
    a.alui(LSH, R2, 32);
    a.alu(OR, R2, R3);
    a.stx(Size::DW, R10, S_VAL, R2);
    a.mov(R1, R6);
    a.movi(R2, i32::from(VXLAN));
    a.mov(R3, R10);
    a.alui(ADD, R3, i32::from(S_VAL));
    a.movi(R4, 8);
    a.movi(R5, 0);
    a.call(SKB_STORE_BYTES);
    a.bind(done);
}

// --- The receive ---------------------------------------------------------------

/// The block of the ingress of a network's WireGuard device and of its lane
/// devices (see the module doc): a stamped VXLAN packet to the inner port
/// `r.port` loses its stamp (dropped where that fails: the VXLAN socket
/// would drop it), is counted, and with a device of the hold waits there
/// until its time; everything else on to `next`, untouched.
pub(in crate::sys) fn emit_receive(
    a: &mut Asm,
    access: Access,
    r: &Reseq,
    next: Label,
    drop: Label,
) {
    a.ldx(Size::W, R2, R6, SKB_PROTOCOL);
    a.jmpi(JNE, R2, be16(0x0800), next);
    let h = read(a, access, (0, HDR_LEN), S_HDR, R5, next);
    plain_udp(a, h, Fam { v6: false }, false, next);
    h.ldx(a, Size::H, R2, UDP + 2);
    a.jmpi(JNE, R2, port16(r.port), next);
    h.ldx(a, Size::W, R7, VXLAN);
    a.mov(R2, R7);
    a.alu32i(AND, R2, 0xff);
    a.jmpi(JNE, R2, i32::from(STAMPED), next);
    h.ldx(a, Size::W, R8, VXLAN + 4);
    // The key: the network's device, the source (the peer's inner address).
    h.ldx(a, Size::W, R2, 12);
    a.alui(LSH, R2, 32);
    match i32::try_from(r.base) {
        Ok(base) => a.movi(R3, base),
        Err(_) => a.ld_imm64(R3, u64::from(r.base)),
    }
    a.alu(OR, R2, R3);
    a.stx(Size::DW, R10, S_KEY, R2);
    // The plain header (the VNI flag, the VNI), and the stamp into r7.
    a.mov(R2, R8);
    a.alu32i(AND, R2, 0x00ff_ffff);
    a.alui(LSH, R2, 32);
    a.alui(OR, R2, i32::from(VXLAN_I));
    a.stx(Size::DW, R10, S_VAL, R2);
    a.alu32i(RSH, R7, 8);
    a.alu32i(AND, R8, 0xff00_0000);
    a.alu32(OR, R7, R8);
    a.mov(R1, R6);
    a.movi(R2, i32::from(VXLAN));
    a.mov(R3, R10);
    a.alui(ADD, R3, i32::from(S_VAL));
    a.movi(R4, 8);
    a.movi(R5, BPF_F_RECOMPUTE_CSUM);
    a.call(SKB_STORE_BYTES);
    a.jmpi(JNE, R0, 0, drop);
    // The counters of this CPU into r8.
    stat_entry(a, next);
    add1(a, ST_SEEN);
    let Some(ifb) = r.hold else {
        add1(a, ST_CLEARED);
        a.ja(next);
        return;
    };
    // r9 now, r7 d: how far behind the sender's clock it came (ticks).
    a.call(KTIME_GET_NS);
    a.mov(R9, R0);
    a.mov(R2, R0);
    a.alui(RSH, R2, TICK_SHIFT);
    a.alu32(SUB, R2, R7);
    a.mov(R7, R2);
    let offset = a.label();
    window(a, offset);
    a.bind(offset);
    // r7 its lag (r2 the offset), counted, at most LAG_CAP_TICKS.
    a.alu32(SUB, R7, R2);
    let capped = a.label();
    a.mov(R3, R7);
    a.jmp32i(JLE, R3, LAG_CAP_TICKS, capped);
    a.movi(R3, i32::try_from(LAG_CAP_TICKS).unwrap_or(i32::MAX));
    a.bind(capped);
    add(a, ST_LAG, R3);
    most(a, ST_LAG_MAX, R3);
    // Late: on at once.
    let late = a.label();
    let d = r.delay_ns >> TICK_SHIFT;
    a.jmp32i(JGE, R7, d.saturating_sub(LEAD_TICKS), late);
    // r7 the wait: D less the lag; its time the tick of now plus it.
    a.movi(R2, i32::try_from(d).unwrap_or(i32::MAX));
    a.alu32(SUB, R2, R7);
    a.mov(R7, R2);
    a.mov(R2, R9);
    a.alui(RSH, R2, TICK_SHIFT);
    a.alu(ADD, R2, R7);
    a.alui(LSH, R2, TICK_SHIFT);
    a.mov(R1, R6);
    a.movi(R3, BPF_SKB_CLOCK_MONOTONIC);
    a.call(SKB_SET_TSTAMP);
    a.jmpi(JNE, R0, 0, late);
    // A MAC header for the ifb (14 zero bytes; it takes them off again).
    a.mov(R1, R6);
    a.movi(R2, ETH);
    a.movi(R3, 0);
    a.call(SKB_CHANGE_HEAD);
    a.jmpi(JNE, R0, 0, late);
    add1(a, ST_HELD);
    add(a, ST_HOLD, R7);
    most(a, ST_HOLD_MAX, R7);
    a.movi(R1, i32::try_from(ifb).unwrap_or(0));
    a.movi(R2, 0);
    a.call(REDIRECT);
    a.exit();
    a.bind(late);
    add1(a, ST_LATE);
    a.ja(next);
}

/// r8 = this CPU's counters of the tunnel at [`S_KEY`], made where there
/// are none; on to `next` where they cannot be. r0 to r5 used.
fn stat_entry(a: &mut Asm, next: Label) {
    let have = a.label();
    lookup(a, MAP_RESEQ_ST, S_KEY);
    a.jmpi(JNE, R0, 0, have);
    for at in (0..ST_SIZE).step_by(8) {
        a.sti(Size::DW, R10, S_ZERO + at, 0);
    }
    a.movi(R4, BPF_NOEXIST);
    update_with(a, MAP_RESEQ_ST, S_KEY, S_ZERO);
    lookup(a, MAP_RESEQ_ST, S_KEY);
    a.jmpi(JEQ, R0, 0, next);
    a.bind(have);
    a.mov(R8, R0);
}

/// One more in the counter at `at` of r8. r2 used.
fn add1(a: &mut Asm, at: i16) {
    a.ldx(Size::DW, R2, R8, at);
    a.alui(ADD, R2, 1);
    a.stx(Size::DW, R8, at, R2);
}

/// `reg` added to the counter at `at` of r8. r2 used.
fn add(a: &mut Asm, at: i16, reg: u8) {
    a.ldx(Size::DW, R2, R8, at);
    a.alu(ADD, R2, reg);
    a.stx(Size::DW, R8, at, R2);
}

/// The counter at `at` of r8 at least `reg`. r2 used.
fn most(a: &mut Asm, at: i16, reg: u8) {
    let done = a.label();
    a.ldx(Size::DW, R2, R8, at);
    a.jmp(JGE, R2, reg, done);
    a.stx(Size::DW, R8, at, reg);
    a.bind(done);
}

/// The window of the tunnel at [`S_KEY`] ([`Window::observe`]) with `d` in
/// r7 at the time in r9: r2 = the offset, then on to `offset`. A tunnel
/// without one gets one (its offset `d`). r0 to r5 used.
fn window(a: &mut Asm, offset: Label) {
    let known = a.label();
    lookup(a, MAP_RESEQ, S_KEY);
    a.jmpi(JNE, R0, 0, known);
    a.stx(Size::DW, R10, S_STATE, R9);
    a.mov(R2, R7);
    a.mov(R3, R7);
    a.alui(LSH, R3, 32);
    a.alu(OR, R2, R3);
    a.stx(Size::DW, R10, S_STATE + 8, R2);
    a.movi(R4, BPF_NOEXIST);
    update_with(a, MAP_RESEQ, S_KEY, S_STATE);
    a.mov(R2, R7);
    a.ja(offset);
    a.bind(known);
    let same = a.label();
    let pick = a.label();
    // Half windows on (a time before the start: none).
    a.ldx(Size::DW, R2, R0, W_START);
    a.mov(R3, R9);
    a.alu(SUB, R3, R2);
    a.jmpi(JSLE, R3, 0, same);
    a.alui(RSH, R3, HALF_SHIFT);
    a.jmpi(JEQ, R3, 0, same);
    // A turn: the earliest of the half before (two or more on, a pause:
    // the offset of before it, the earlier of the two halves), d the
    // earliest of the new one.
    let keep = a.label();
    a.ldx(Size::W, R4, R0, W_CUR);
    a.jmpi(JEQ, R3, 1, keep);
    a.ldx(Size::W, R5, R0, W_PREV);
    a.mov(R2, R5);
    a.alu32(SUB, R2, R4);
    a.jmp32i(JLE, R2, 0x7fff_ffff, keep);
    a.mov(R4, R5);
    a.bind(keep);
    a.stx(Size::W, R0, W_PREV, R4);
    a.stx(Size::W, R0, W_CUR, R7);
    a.stx(Size::DW, R0, W_START, R9);
    a.mov(R5, R7);
    a.ja(pick);
    // In the window: d the new earliest where it is earlier.
    a.bind(same);
    a.ldx(Size::W, R4, R0, W_PREV);
    a.ldx(Size::W, R5, R0, W_CUR);
    a.mov(R2, R7);
    a.alu32(SUB, R2, R5);
    a.jmp32i(JLE, R2, 0x7fff_ffff, pick);
    a.stx(Size::W, R0, W_CUR, R7);
    a.mov(R5, R7);
    // The offset: the earlier of the two halves (r4, r5).
    a.bind(pick);
    a.mov(R2, R5);
    a.mov(R3, R4);
    a.alu32(SUB, R3, R5);
    a.jmp32i(JLE, R3, 0x7fff_ffff, offset);
    a.mov(R2, R4);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_delay_is_a_number_of_1_to_200_ms_or_off() {
        assert_eq!(delay_of(Some("12")), 12);
        assert_eq!(delay_of(Some(" 200 ")), 200);
        for off in [
            None,
            Some(""),
            Some("0"),
            Some("201"),
            Some("-3"),
            Some("5ms"),
        ] {
            assert_eq!(delay_of(off), 0, "{off:?}");
        }
    }

    /// The stamp goes into the reserved bits of a plain header and comes
    /// out again, the header plain as before; a header with other flags
    /// or reserved bits is left alone, and one without the marker has no
    /// stamp.
    #[test]
    fn a_stamp_goes_into_the_reserved_bits_and_comes_out_again() {
        let plain = [VXLAN_I, 0, 0, 0, 0x12, 0x34, 0x56, 0];
        for stamp in [0, 1, 0x00ab_cdef, 0xff00_0000, u32::MAX, 0x8765_4321] {
            let h = stamped(plain, stamp).unwrap();
            assert_eq!(h[0], STAMPED);
            assert_eq!(&h[4..7], &plain[4..7], "the VNI stays");
            assert_eq!(unstamped(h), Some((stamp, plain)));
        }
        assert_eq!(
            stamped(plain, 0x8765_4321),
            Some([0x48, 0x21, 0x43, 0x65, 0x12, 0x34, 0x56, 0x87])
        );
        for other in [
            [0x88, 0, 0, 0, 1, 2, 3, 0],
            [VXLAN_I, 0, 1, 0, 1, 2, 3, 0],
            [VXLAN_I, 0, 0, 0, 1, 2, 3, 9],
        ] {
            assert_eq!(stamped(other, 5), None);
        }
        assert_eq!(unstamped(plain), None);
        assert_eq!(unstamped([0x88, 1, 2, 3, 4, 5, 6, 7]), None);
    }

    /// Ticks that wrap: within 2^31 of each other the earlier is the one
    /// before, across the wrap too.
    #[test]
    fn ticks_wrap() {
        assert_eq!(tick(1024 * 7 + 1023), 7);
        assert_eq!(tick((1u64 << 42) + 1024 * 3), 3, "32 bits of ticks");
        assert!(earlier(1, 2) && !earlier(2, 1) && !earlier(5, 5));
        assert!(earlier(u32::MAX - 10, 5), "across the wrap");
        assert!(!earlier(5, u32::MAX - 10));
        assert_eq!(lag(3, u32::MAX - 2), 6);
    }

    /// The offset is the earliest d of this and the last half window: a
    /// smaller d at once, a larger one only once the earlier ones are out
    /// of both halves; after a long pause the offset of before it stays
    /// for one more half window; across the wrap of the ticks as well.
    #[test]
    fn the_offset_is_the_earliest_of_two_half_windows() {
        let half = 1u64 << HALF_SHIFT;
        for base in [5_000u32, u32::MAX - 3_000] {
            let at = |t: u32| base.wrapping_add(t);
            let t0 = 1_000_000_000_000u64;
            let mut w = Window::new(t0, at(1000));
            assert_eq!(w.observe(t0 + 10, at(1200)), at(1000));
            assert_eq!(w.observe(t0 + 20, at(900)), at(900), "earlier: at once");
            // A half on: the earliest of the half before stays.
            assert_eq!(w.observe(t0 + half + 5, at(1500)), at(900));
            assert_eq!(w.prev, at(900));
            assert_eq!(w.observe(t0 + half + 9, at(1400)), at(900));
            // Another half on: the old earliest is gone.
            assert_eq!(w.observe(t0 + 2 * half + 10, at(1600)), at(1400));
            // A long pause: the offset of before it (1400) stays for the
            // half that starts, d (later) its earliest.
            assert_eq!(w.observe(t0 + 9 * half, at(2000)), at(1400));
            assert_eq!(
                w,
                Window {
                    start_ns: t0 + 9 * half,
                    cur: at(2000),
                    prev: at(1400),
                }
            );
            // A time before the start (another CPU turned it later).
            assert_eq!(w.observe(t0 + 9 * half - 50, at(1990)), at(1400));
            assert_eq!(w.start_ns, t0 + 9 * half);
            // The next half: the old offset is out.
            assert_eq!(w.observe(t0 + 10 * half + 1, at(2100)), at(1990));
            // A pause where the newer half had the earlier d: that one.
            let mut w = Window {
                start_ns: t0,
                cur: at(800),
                prev: at(1000),
            };
            assert_eq!(w.observe(t0 + 5 * half, at(1200)), at(800));
            assert_eq!(w.prev, at(800));
        }
        let w = Window {
            start_ns: 7,
            cur: 8,
            prev: 9,
        };
        assert_eq!(Window::from_bytes(&w.to_bytes()), Some(w));
    }

    /// A packet waits D less its lag, until a time on the ticks (packets of
    /// one stamp get one time); one with a lag of D or more (less the
    /// lead) is late, also one whose lag wrapped; none waits longer than
    /// D.
    #[test]
    fn a_packet_waits_d_less_its_lag() {
        let delay_ns = 10_000_000;
        let d = delay_ns >> TICK_SHIFT;
        let now = 77_000_000_123u64;
        assert_eq!(
            release(now, 0, delay_ns),
            Verdict::Hold {
                wait: d,
                at_ns: ((now >> 10) + u64::from(d)) << 10
            }
        );
        let Verdict::Hold { wait, at_ns } = release(now, 2000, delay_ns) else {
            panic!("held");
        };
        assert_eq!(wait, d - 2000);
        assert!(at_ns > now && at_ns <= now + u64::from(delay_ns));
        assert_eq!(at_ns % 1024, 0);
        assert!(matches!(
            release(now, d - LEAD_TICKS - 1, delay_ns),
            Verdict::Hold { wait, .. } if wait == LEAD_TICKS + 1
        ));
        assert_eq!(release(now, d - LEAD_TICKS, delay_ns), Verdict::Late);
        assert_eq!(release(now, d + 5, delay_ns), Verdict::Late);
        // A d before the offset (wrapped): late, never held for long.
        assert_eq!(release(now, lag(10, 20), delay_ns), Verdict::Late);
        // Stamps in order give times in order, whatever their lags.
        let offset = 4_000u32;
        let arrive = [(3u32, 100u32), (1, 400), (4, 4), (2, 250)];
        let mut times: Vec<(u32, u64)> = arrive
            .iter()
            .map(|&(stamp, delay)| {
                let now_t = u64::from(stamp) * 1000 + u64::from(delay) + u64::from(offset);
                let d = tick(now_t << 10).wrapping_sub(stamp * 1000);
                match release(now_t << 10, lag(d, offset), delay_ns) {
                    Verdict::Hold { at_ns, .. } => (stamp, at_ns),
                    Verdict::Late => panic!("late"),
                }
            })
            .collect();
        times.sort_by_key(|(_, at)| *at);
        assert_eq!(
            times.iter().map(|(s, _)| *s).collect::<Vec<_>>(),
            [1, 2, 3, 4]
        );
    }

    #[test]
    fn the_counters_are_laid_out_as_the_program_writes_them() {
        let mut b = vec![0u8; ReseqStat::SIZE];
        for (i, v) in [1u64, 2, 3, 4, 5, 6, 7, 8].iter().enumerate() {
            b[i * 8..i * 8 + 8].copy_from_slice(&v.to_ne_bytes());
        }
        let one = ReseqStat::from_bytes(&b);
        assert_eq!(
            one,
            ReseqStat {
                seen: 1,
                held: 2,
                late: 3,
                cleared: 4,
                hold_ticks: 5,
                hold_max: 6,
                lag_ticks: 7,
                lag_max: 8,
            }
        );
        let two = ReseqStat::merged([one, one]);
        assert_eq!((two.seen, two.hold_max, two.lag_ticks), (2, 6, 14));
        assert_eq!(
            key(3, Ipv4Addr::new(10, 1, 2, 3)),
            [3, 0, 0, 0, 10, 1, 2, 3]
        );
    }

    mod in_kernel {
        use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
        use std::time::{Duration, Instant};

        use super::*;
        use crate::sys::bpf::{SKB_SIZE, restricted, restricted_perfmon, test_run_skb};
        use crate::sys::hook::HookSpec;
        use crate::sys::hookgen::program;
        use crate::sys::pacer::monotonic_ns;
        use crate::sys::tc::Direction;

        /// The inner port of the tests (VXLAN through the tunnel).
        const PORT: u16 = 51829;
        /// `D` of the tests.
        const DELAY_NS: u32 = 10_000_000;
        /// A ms in ticks (about).
        const MS: u32 = 1_000_000 >> TICK_SHIFT;
        /// `TC_ACT_REDIRECT`, `TC_ACT_UNSPEC` as a test run returns them.
        const REDIRECT_ACT: u32 = 7;
        const UNSPEC: u32 = u32::MAX;

        /// An IPv4 packet of `len` bytes from `src` to `dst`, UDP to `port`
        /// without a checksum, its VXLAN header `h`, then `id` (a header
        /// checksum that holds).
        fn frame(
            src: Ipv4Addr,
            dst: Ipv4Addr,
            port: u16,
            h: [u8; 8],
            id: u32,
            len: u16,
        ) -> Vec<u8> {
            let mut f = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0];
            f[2..4].copy_from_slice(&len.to_be_bytes());
            f.extend_from_slice(&src.octets());
            f.extend_from_slice(&dst.octets());
            let sum = f
                .chunks(2)
                .map(|w| u32::from(u16::from_be_bytes([w[0], w[1]])))
                .sum::<u32>();
            let sum = (sum & 0xffff) + (sum >> 16);
            let sum = !u16::try_from((sum & 0xffff) + (sum >> 16)).unwrap();
            f[10..12].copy_from_slice(&sum.to_be_bytes());
            f.extend_from_slice(&40_000u16.to_be_bytes());
            f.extend_from_slice(&port.to_be_bytes());
            f.extend_from_slice(&(len - 20).to_be_bytes());
            f.extend_from_slice(&[0, 0]);
            f.extend_from_slice(&h);
            f.extend_from_slice(&id.to_be_bytes());
            f.resize(usize::from(len), 0xab);
            f
        }

        /// The plain VXLAN header of the tests (VNI 0x123456).
        const PLAIN: [u8; 8] = [VXLAN_I, 0, 0, 0, 0x12, 0x34, 0x56, 0];

        /// The program of the receive alone (the network's device 7), in
        /// the variant `access`, with `maps`.
        fn receive(access: Access, hold: Option<u32>, maps: &ReseqMaps) -> OwnedFd {
            let spec = HookSpec {
                reseq: Some(Reseq {
                    port: PORT,
                    base: 7,
                    delay_ns: DELAY_NS,
                    hold,
                }),
                access,
                ..HookSpec::new(Direction::Ingress)
            };
            let mut insns = program(&spec);
            set_maps(
                &mut insns,
                &[
                    (MAP_RESEQ, maps.state.fd().as_raw_fd()),
                    (MAP_RESEQ_ST, maps.stat.fd().as_raw_fd()),
                ],
            );
            let direct_without = restricted(probe_direct).is_ok();
            let load = || load(&insns, "test_reseq").unwrap();
            if access == Access::Direct && !direct_without {
                restricted_perfmon(load)
            } else {
                restricted(load)
            }
        }

        /// The receive of stamped frames in test runs (the source 8.0.0.1
        /// makes a test run's Ethernet type IPv4): the stamp cleared; the
        /// first one (after a run that warms the program up) sets the
        /// offset and waits `D`, one 3 ms behind it
        /// waits `D` less 3 ms (its time the stamp plus the offset plus
        /// `D`, exactly), each with 14 zero bytes in front, redirected; one
        /// 20 ms behind is late, on at once; one earlier than the offset is
        /// its new earliest and waits `D`. An unstamped frame and a stamped
        /// one to another port pass untouched. Without the device of the
        /// hold only cleared. All counted.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn the_receive_clears_the_stamp_and_gives_the_time_of_the_hold() {
            if restricted(probe_tstamp).is_err() {
                println!("no bpf_skb_set_tstamp on this kernel: no hold");
                return;
            }
            let src = Ipv4Addr::new(8, 0, 0, 1);
            let dst = Ipv4Addr::new(10, 99, 0, 2);
            let d_t = DELAY_NS >> TICK_SHIFT;
            for access in Access::ALL {
                let maps = restricted(ReseqMaps::create).unwrap();
                let prog = receive(access, Some(9), &maps);
                let offset = || {
                    let w = restricted(|| maps.window(7, src)).unwrap().unwrap();
                    if earlier(w.prev, w.cur) {
                        w.prev
                    } else {
                        w.cur
                    }
                };
                // The longest a run took from its stamp to its end (ns).
                let longest = std::cell::Cell::new(0u64);
                // One frame stamped `behind` ticks ago (wrapping): what
                // the program returned, the frame, its time, and the
                // ticks before and after.
                let run = |behind: u32, port: u16| {
                    let now_ns = monotonic_ns();
                    let stamp = tick(now_ns).wrapping_sub(behind);
                    let f = frame(src, dst, port, stamped(PLAIN, stamp).unwrap(), 1, 1200);
                    let before = monotonic_ns();
                    let (run, ctx) = test_run_skb(&prog, &f, &[0u8; SKB_SIZE], 1).unwrap();
                    let after = monotonic_ns();
                    longest.set(longest.get().max(after - now_ns));
                    let at = u64::from_ne_bytes(ctx[152..160].try_into().unwrap());
                    (run.ret, run.out, stamp, at, (before, after), f)
                };
                // A run first that is then forgotten (its window and
                // counters deleted): the first run of a program takes
                // longer than the next ones, in an emulated kernel (QEMU:
                // it translates the program's code then) by ms, and the
                // first frame's time from its stamp to the program is the
                // offset the others wait by (on 6.1 in QEMU it was more
                // than the 3 ms the second frame is behind).
                run(0, PORT);
                restricted(|| {
                    maps.state.delete(&key(7, src))?;
                    maps.stat.delete(&key(7, src))
                })
                .unwrap();
                longest.set(0);
                let cleared = |f: &[u8]| {
                    let mut f = f.to_vec();
                    f[28..36].copy_from_slice(&PLAIN);
                    f
                };
                let held = |out: &[u8], f: &[u8]| {
                    assert_eq!(out[..14], [0; 14], "{access:?}: a MAC header in front");
                    assert_eq!(out[14..], cleared(f)[..], "{access:?}: the stamp cleared");
                };
                // The first: the offset its d, a wait of D.
                let (ret, out, stamp, at, (before, after), f) = run(0, PORT);
                assert_eq!(ret, REDIRECT_ACT, "{access:?}");
                held(&out, &f);
                let off = offset();
                assert_eq!(off, tick(before).wrapping_sub(stamp).max(off), "{access:?}");
                assert!(!earlier(tick(after), stamp.wrapping_add(off)), "{access:?}");
                assert_eq!(
                    tick(at),
                    stamp.wrapping_add(off).wrapping_add(d_t),
                    "{access:?}"
                );
                assert!(
                    at > before && at <= after + u64::from(DELAY_NS),
                    "{access:?}"
                );
                // 3 ms behind: its time the stamp plus the offset plus D.
                let (ret, out, stamp, at, (before, after), f) = run(3 * MS, PORT);
                assert_eq!(ret, REDIRECT_ACT, "{access:?}");
                held(&out, &f);
                assert_eq!(
                    tick(at),
                    stamp.wrapping_add(off).wrapping_add(d_t),
                    "{access:?}"
                );
                // As a time of CLOCK_MONOTONIC: D less 3 ms from now, give
                // or take how much longer or shorter this run took from its
                // stamp to the program than the first (its d the offset):
                // at most the longer of the two, `longest` (on the host
                // µs; in an emulated kernel, QEMU, tenths of a ms). (The
                // exact check of the hold is the one in ticks above, which
                // alone tells a hold of D from one of D less 3 ms; this one
                // checks the clock. With runs under the 3 ms between the
                // two a hold of none or of far longer is ms off here all
                // the same; one of D only with runs under half of them, but
                // a run in an emulated kernel may take that long.)
                let slack = longest.get() + 100_000;
                let three = u64::from((3 * MS) << TICK_SHIFT);
                assert!(slack < three, "{access:?}: runs of {slack} ns");
                let wait = at.saturating_sub(after)..at.saturating_sub(before) + 1;
                let want = u64::from(DELAY_NS) - three;
                assert!(
                    wait.start <= want + slack && wait.end + slack >= want,
                    "{access:?}: a wait of {wait:?} ns, about {want} (give or take {slack})"
                );
                println!("{access:?}: a wait of {wait:?} ns, about {want} (give or take {slack})");
                // 20 ms behind: late, cleared, on at once, no time.
                let (ret, out, _, at, _, f) = run(20 * MS, PORT);
                assert_eq!((ret, at), (UNSPEC, 0), "{access:?}");
                assert_eq!(out, cleared(&f), "{access:?}");
                // Unstamped, or to another port: untouched.
                let f = frame(src, dst, PORT, PLAIN, 2, 1200);
                let (r, ctx) = test_run_skb(&prog, &f, &[0u8; SKB_SIZE], 1).unwrap();
                assert_eq!(
                    (r.ret, r.out, ctx[152..160].to_vec()),
                    (UNSPEC, f, vec![0; 8])
                );
                let (ret, out, _, at, _, f) = run(0, PORT + 1);
                assert_eq!((ret, out, at), (UNSPEC, f, 0), "{access:?}");
                // Earlier than the offset: its new earliest (its d, between
                // the ticks before and after its run, as the first's), a
                // wait of D.
                let (ret, out, stamp, at, (before, after), f) = run(0u32.wrapping_sub(MS), PORT);
                assert_eq!(ret, REDIRECT_ACT, "{access:?}");
                held(&out, &f);
                let off = offset();
                assert_eq!(off, tick(before).wrapping_sub(stamp).max(off), "{access:?}");
                assert!(
                    !earlier(tick(after), stamp.wrapping_add(off)),
                    "{access:?}: {off}"
                );
                assert_eq!(
                    tick(at),
                    stamp.wrapping_add(off).wrapping_add(d_t),
                    "{access:?}"
                );
                let stats = restricted(|| maps.stats()).unwrap();
                assert_eq!(stats.len(), 1, "{access:?}");
                let ((base, peer), st) = stats[0];
                assert_eq!((base, peer), (7, src), "{access:?}");
                assert_eq!(
                    (st.seen, st.held, st.late, st.cleared),
                    (4, 3, 1, 0),
                    "{access:?}: {st:?}"
                );
                // After a pause (the window started three halves ago, its
                // halves the offset and 2 ms after it): the offset of before
                // stays, the frame (no lag) its new half's earliest. (Its
                // start wrapping: a kernel booted for the tests, in QEMU,
                // may not have run three halves yet; the program takes
                // the time since the start wrapping as well.)
                let off = offset();
                let w = Window {
                    start_ns: monotonic_ns().wrapping_sub(3 * (1u64 << HALF_SHIFT)),
                    cur: off.wrapping_add(2 * MS),
                    prev: off,
                };
                restricted(|| maps.state.update(&key(7, src), &w.to_bytes())).unwrap();
                let (ret, out, stamp, at, (before, _), f) = run(0, PORT);
                assert_eq!(ret, REDIRECT_ACT, "{access:?}");
                held(&out, &f);
                let w = restricted(|| maps.window(7, src)).unwrap().unwrap();
                assert_eq!(w.prev, off, "{access:?}: the offset of before the pause");
                assert_eq!(
                    w.cur,
                    tick(w.start_ns).wrapping_sub(stamp),
                    "{access:?}: the new half's earliest"
                );
                assert!(w.start_ns >= before, "{access:?}");
                assert_eq!(offset(), off, "{access:?}");
                assert_eq!(
                    tick(at),
                    stamp.wrapping_add(off).wrapping_add(d_t),
                    "{access:?}"
                );
                // The same pause where the later half had the earlier d.
                let w = Window {
                    start_ns: monotonic_ns().wrapping_sub(3 * (1u64 << HALF_SHIFT)),
                    cur: off,
                    prev: off.wrapping_add(2 * MS),
                };
                restricted(|| maps.state.update(&key(7, src), &w.to_bytes())).unwrap();
                let (ret, _, _, _, _, _) = run(0, PORT);
                assert_eq!(ret, REDIRECT_ACT, "{access:?}");
                let w = restricted(|| maps.window(7, src)).unwrap().unwrap();
                assert_eq!(w.prev, off, "{access:?}: the earlier half");
                assert_eq!(offset(), off, "{access:?}");
                assert_eq!(st.hold_max, u64::from(d_t), "{access:?}: {st:?}");
                // (The 3 ms of the second and the 20 ms of the late one up
                // to the ticks of the runs: how much longer or shorter each
                // took from its stamp to the program than the first, as
                // above.)
                let runs = 200 + (longest.get() >> TICK_SHIFT);
                let want = u64::from(3 * d_t - 3 * MS);
                assert!(st.hold_ticks.abs_diff(want) < runs, "{access:?}: {st:?}");
                assert!(
                    st.lag_max.abs_diff(u64::from(20 * MS)) < runs,
                    "{access:?}: {st:?}"
                );

                // Without the device of the hold: only cleared, no window.
                let maps = restricted(ReseqMaps::create).unwrap();
                let prog = receive(access, None, &maps);
                let stamp = tick(monotonic_ns());
                let f = frame(src, dst, PORT, stamped(PLAIN, stamp).unwrap(), 3, 1200);
                let (run, ctx) = test_run_skb(&prog, &f, &[0u8; SKB_SIZE], 1).unwrap();
                assert_eq!((run.ret, run.out), (UNSPEC, cleared(&f)), "{access:?}");
                assert_eq!(ctx[152..160], [0; 8], "{access:?}");
                assert_eq!(restricted(|| maps.window(7, src)).unwrap(), None);
                let st = restricted(|| maps.stats()).unwrap()[0].1;
                assert_eq!(
                    (st.seen, st.held, st.late, st.cleared),
                    (1, 0, 0, 1),
                    "{st:?}"
                );
            }
        }

        /// The release of the running kernel as (major, minor).
        fn version() -> (String, Option<(u32, u32)>) {
            let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
                .map(|r| r.trim().to_string())
                .unwrap_or_default();
            let mut numbers = release.split(['.', '-']).map(|n| n.parse::<u32>().ok());
            let version = numbers.next().flatten().zip(numbers.next().flatten());
            (release, version)
        }

        /// A packet socket that sends IPv4 packets out of the device
        /// `index` (its receive buffer small: it reads nothing).
        #[allow(unsafe_code)]
        fn sender(index: u32) -> OwnedFd {
            let protocol = 0x0800u16.to_be();
            // SAFETY: plain socket calls; results checked.
            unsafe {
                let fd = libc::socket(libc::AF_PACKET, libc::SOCK_DGRAM, i32::from(protocol));
                assert!(fd >= 0, "socket");
                let mut addr: libc::sockaddr_ll = std::mem::zeroed();
                addr.sll_family = libc::AF_PACKET as u16;
                addr.sll_protocol = protocol;
                addr.sll_ifindex = i32::try_from(index).unwrap();
                let len = std::mem::size_of::<libc::sockaddr_ll>() as u32;
                assert_eq!(libc::bind(fd, (&raw const addr).cast(), len), 0, "bind");
                OwnedFd::from_raw_fd(fd)
            }
        }

        #[allow(unsafe_code)]
        fn send(fd: &OwnedFd, f: &[u8]) {
            // SAFETY: `f` lives for the call.
            let n = unsafe { libc::send(fd.as_raw_fd(), f.as_ptr().cast(), f.len(), 0) };
            assert_eq!(usize::try_from(n).ok(), Some(f.len()), "send");
        }

        /// What arrives at `sock`, `n` at most: when, the VXLAN header, the
        /// id.
        fn arrive(sock: &std::net::UdpSocket, n: usize) -> Vec<(Instant, [u8; 8], u32)> {
            let mut out = Vec::new();
            let mut buf = [0u8; 2048];
            while out.len() < n {
                let Ok(got) = sock.recv(&mut buf) else { break };
                let at = Instant::now();
                assert!(got >= 12, "{got} bytes");
                let h: [u8; 8] = buf[..8].try_into().unwrap();
                out.push((at, h, u32::from_be_bytes(buf[8..12].try_into().unwrap())));
            }
            out
        }

        /// The resequencing on the real path of the kernel: two WireGuard
        /// devices through the loopback, the receive on the ingress of the
        /// one that receives with the daemon's device of the hold (an ifb
        /// with its fq); frames go into the one that sends as IPv4 packets
        /// (through a packet socket), and a UDP socket on the inner port
        /// reads what comes out of the receive path.
        ///
        /// Four frames stamped 3, 2, 1 and 0 ms ago, sent at once in the
        /// order 1, 3, 0, 2 ms, between them an unstamped one and one
        /// stamped 20 ms ago (late): the unstamped and the late one come
        /// at once, the others after about `D` less their age, in the
        /// order of their stamps; every one with its stamp cleared.
        #[tokio::test]
        #[ignore = "needs CAP_NET_ADMIN, CAP_NET_RAW, CAP_BPF, WireGuard and the module ifb"]
        async fn stamped_frames_come_out_of_the_hold_in_the_order_they_were_sent() {
            use crate::identity::WgSecret;
            use crate::sys::netlink::Netlink;
            use crate::sys::tc::TcOps as _;
            use crate::sys::{LinkUpdate, NetOps as _, WgPeerSet};

            if probe_tstamp().is_err() {
                println!("no bpf_skb_set_tstamp on this kernel: no hold");
                return;
            }
            let (release, version) = version();
            if let Err(e) = crate::sys::win::hold_kernel(version) {
                println!("{release}: {e}: no hold");
                return;
            }
            let net = Netlink::connect().unwrap();
            let mtu = u32::from(crate::mtu::WIREGUARD_MTU);
            for name in ["wlrqa", "wlrqb"] {
                if let Err(e) = net.create_wireguard(name, mtu).await {
                    assert!(net.wireguard_unavailable().is_some(), "{e}");
                    println!("no WireGuard: {e}");
                    return;
                }
            }
            let hold = crate::sys::hold_dev::ensure(&net, 0)
                .await
                .expect("the device of the hold (the module ifb)");
            let links = net.links().await.unwrap();
            let index = |n: &str| links.iter().find(|l| l.name == n).unwrap().index;
            let (a, b) = (index("wlrqa"), index("wlrqb"));
            let (sa, sb) = (
                WgSecret::from_bytes([0x41; 32]),
                WgSecret::from_bytes([0x42; 32]),
            );
            let (ia, ib) = (Ipv4Addr::new(10, 211, 0, 1), Ipv4Addr::new(10, 211, 0, 2));
            let peer = |key: &WgSecret, port: u16, inner: Ipv4Addr| WgPeerSet {
                public_key: key.public_key(),
                psk: WgSecret::from_bytes([0x43; 32]),
                endpoint: Some(std::net::SocketAddr::from(([127, 0, 0, 1], port))),
                keepalive: 0,
                inner,
                range: None,
            };
            for (i, name, me, port, other, other_port, inner) in [
                (a, "wlrqa", &sa, 51961, &sb, 51962, ib),
                (b, "wlrqb", &sb, 51962, &sa, 51961, ia),
            ] {
                net.set_wireguard(i, name, me, port).await.unwrap();
                net.set_wg_peers(i, name, &[peer(other, other_port, inner)], &[])
                    .await
                    .unwrap();
                let up = LinkUpdate {
                    up: Some(true),
                    ..LinkUpdate::default()
                };
                net.update_link(i, &up).await.unwrap();
            }
            net.add_inner_address(b, "wlrqb", ib).await.unwrap();
            net.set_inner_route(b, "wlrqb", ia, true, None)
                .await
                .unwrap();
            net.add_clsact(b).await.unwrap();
            let spec = HookSpec {
                reseq: Some(Reseq {
                    port: PORT,
                    base: b,
                    delay_ns: DELAY_NS,
                    hold: Some(hold.index),
                }),
                ..HookSpec::new(Direction::Ingress)
            };
            net.set_hook(b, &spec).await.unwrap();
            let sock = std::net::UdpSocket::bind((ib, PORT)).unwrap();
            sock.set_read_timeout(Some(Duration::from_millis(300)))
                .unwrap();
            let out = sender(a);
            let f = |h: [u8; 8], id: u32| frame(ia, ib, PORT, h, id, 1200);
            let stamp =
                |behind: u32| stamped(PLAIN, tick(monotonic_ns()).wrapping_sub(behind)).unwrap();

            // The handshake (the first frame waits for it), then a stamped
            // frame: the offset of the tunnel.
            let mut through = false;
            for _ in 0..10 {
                send(&out, &f(PLAIN, 100));
                if !arrive(&sock, 1).is_empty() {
                    through = true;
                    break;
                }
            }
            assert!(through, "nothing came through the tunnel");
            while !arrive(&sock, 1).is_empty() {}
            send(&out, &f(stamp(0), 101));
            let came = arrive(&sock, 1);
            assert_eq!(came.len(), 1, "the first stamped frame");
            assert_eq!((came[0].1, came[0].2), (PLAIN, 101));
            // The path (ms): the longest of three unstamped frames (which
            // the program lets pass untouched) from their sending through
            // the tunnel to the socket, timed here: on the host µs, in an
            // emulated kernel (QEMU) ms, and more after the tests before
            // this one. (Not the tunnel's offset: that is the program's,
            // under test, and a d too large would widen the bounds below
            // by as much for each frame.)
            let path = (102..105)
                .map(|id| {
                    let sent = Instant::now();
                    send(&out, &f(PLAIN, id));
                    let came = arrive(&sock, 1);
                    assert_eq!(came.len(), 1, "the unstamped frame {id}");
                    assert_eq!((came[0].1, came[0].2), (PLAIN, id));
                    came[0].0.duration_since(sent).as_secs_f64() * 1e3
                })
                .fold(0.0, f64::max);

            // The stamps of these from one tick: taken frame by frame, they
            // would be as far apart as building the frames takes, in an
            // emulated kernel (QEMU) more than the 1 ms between them, and
            // their order (which the hold follows) another than the ids'.
            // Those held count from it, those at once from the sending.
            let stamped_at = Instant::now();
            let now = tick(monotonic_ns());
            let stamp = |behind: u32| stamped(PLAIN, now.wrapping_sub(behind)).unwrap();
            let sent = [
                f(stamp(MS), 2),
                f(PLAIN, 10),
                f(stamp(3 * MS), 0),
                f(stamp(20 * MS), 20),
                f(stamp(0), 3),
                f(stamp(2 * MS), 1),
            ];
            let sending = Instant::now();
            for frame in &sent {
                send(&out, frame);
            }
            let came = arrive(&sock, sent.len());
            let ids: Vec<u32> = came.iter().map(|c| c.2).collect();
            assert_eq!(
                ids,
                [10, 20, 0, 1, 2, 3],
                "at once, then in the order of the stamps"
            );
            for (_, h, id) in &came {
                assert_eq!(*h, PLAIN, "{id}: the stamp cleared");
            }
            let ms = |at: Instant| at.duration_since(sending).as_secs_f64() * 1e3;
            let held_ms = |at: Instant| at.duration_since(stamped_at).as_secs_f64() * 1e3;
            let d = f64::from(DELAY_NS) / 1e6;
            // Each frame of the burst may have had the path's time before
            // it: so much later the frames may come (where the path is slow:
            // that none waited in the hold the order and the counters tell).
            let queue = path * sent.len() as f64;
            for c in &came[..2] {
                assert!(
                    ms(c.0) < 5.0 + queue,
                    "{}: at once, {:.2} ms (the path {path:.2} ms)",
                    c.2,
                    ms(c.0)
                );
            }
            for c in &came[2..] {
                let want = d - 3.0 + f64::from(c.2);
                assert!(
                    (want - 1.0..want + 15.0 + queue).contains(&held_ms(c.0)),
                    "{}: after {:.2} ms, about {want} ms (the path {path:.2} ms)",
                    c.2,
                    held_ms(c.0)
                );
            }
            let stats = kernel_maps().unwrap().stats().unwrap();
            let st = stats
                .iter()
                .find(|(k, _)| *k == (b, ia))
                .map(|(_, s)| *s)
                .expect("the counters of the tunnel");
            assert_eq!(
                (st.seen, st.held, st.late, st.cleared),
                (6, 5, 1, 0),
                "{st:?}"
            );
            println!(
                "the path {path:.2} ms; at once {:.2} and {:.2} ms; held {} ms after the stamps' tick (D {d} ms less 3, 2, 1, 0 ms); {st:?}",
                ms(came[0].0),
                ms(came[1].0),
                came[2..]
                    .iter()
                    .map(|c| format!("{:.2}", held_ms(c.0)))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            net.delete_link(a).await.unwrap();
            net.delete_link(b).await.unwrap();
            if hold.made {
                net.delete_link(hold.index).await.unwrap();
            }
        }
    }
}
