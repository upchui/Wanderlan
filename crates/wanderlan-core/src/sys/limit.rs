//! The send limit of an encrypted tunnel (setting `shape` on a tunnel inside
//! WireGuard): everything the box sends into the tunnel, the VXLAN packets
//! and the connections of the lane relay, over all lanes together, leaves
//! at no more than a rate.
//!
//! The block runs last in the program on the way out of the network's
//! WireGuard device and of each of its lane devices ([`emit`]), after the
//! compression, the legs' packets without their MPTCP option
//! ([`super::headers`]) and the cutting of the frames larger than the path
//! ([`super::bundle`]): there every packet to the peer passes once, whatever lane
//! it takes, with the size it has inside WireGuard. It counts what the
//! packet takes on the path (the IP packets of WireGuard) and gives it a
//! departure time from clocks all lanes share; wanderlan's fq on those
//! devices ([`super::shape`]) keeps it until then. No qdisc the lanes would
//! have to go through one after the other, no second queue.
//!
//! * The **clock of the tunnel** (`M`) moves on by the time every byte takes
//!   at the rate, whoever sent it: the sum does not get above the rate.
//! * The **lane relay's connections** (TCP of this box) leave by it. Their
//!   packets belong to sockets of this box: what waits in fq holds the
//!   socket back (TCP small queues), and one that would wait too long is
//!   refused, so that TCP keeps it and sends it later: nothing is lost on
//!   the way. Too long is [`WAIT_TCP_NS`], or the time the least windows of
//!   all flows take ([`FLOW_LEAST_KIB`] each): less, and many connections
//!   would only wait for their timers and send the same again.
//! * **The rest** (VXLAN: UDP, TCP the relay does not split) leaves by a
//!   clock of its own (`R`), so that it does not wait for what the relay has
//!   waiting: at the rate, or at half of it while a packet of the relay waits
//!   for longer than [`AHEAD_NS`]. So the relay has half the rate where it wants
//!   it. Nor does what it sends now and then wait for a flood of the rest:
//!   where that has had packets waiting for [`STANDS_NS`] and the relay sent
//!   within [`RECENT_NS`], the rest goes at half the rate too while the clock of
//!   the tunnel is ahead by more than [`AHEAD_NS`]. (Up to 1.5.2 it did
//!   whenever that was ahead, by the rest itself too: a UDP stream that comes
//!   in bursts of 15 ms, as Windows sends it, got 60 % of the rate.)
//!   What would wait too long is dropped, as at the end of any line (the
//!   sender of a device sees it there).
//!   A frame that will be cut is asked before ([`admit`]): it goes whole or
//!   not at all, and its parts, which share their packets with those of
//!   other frames, are never dropped here.
//! * **Small flows first**: a flow that takes less than its share (a ping, a
//!   call, the start of a connection, the ACKs) leaves at once, whatever
//!   waits, and its time goes onto both clocks: the bulk gives way. What a
//!   flow took is kept by its hash in two rows of cells (the lesser one
//!   counts: only a flow that meets a large one in both is taken for one).
//!   A cell says until when its flow is a large one, and that is never
//!   before its last packet has left: no packet overtakes another of its
//!   flow, whatever becomes of the rate and of the number of flows
//!   meanwhile (both change how much a small flow may take).
//!   What goes first takes at most half the rate, and a quarter more where
//!   it is the relay's: a flood of small flows waits as the bulk does, and
//!   many connections leave a ping its place.
//!
//! **What arrives.** Where the limit is learned every packet carries the
//! number of its round, the [`ROUND_NS`] it left the block in, where nothing
//! else of its headers is ([`stamp`]; which place that is for which kind of
//! packet, and who has the bits around it: [`super::inner`]). The box at the
//! other end counts the packets of each round as they come in
//! ([`emit_count`]), first of all in its programs, and changes nothing. (The
//! fragments of a packet larger than the device takes have no number and
//! count at neither end; a box whose packets carry none counts them all the
//! same, and nobody asks for it.)
//! So both ends count the same packets: what is missing of a round
//! once everything had the time to arrive is lost, and nothing else. A
//! packet that comes late, on another lane or behind others is counted to
//! its own round whenever it comes, up to [`ROUNDS`] of them later. (Two
//! counters read at one moment cannot tell a packet that is late from one
//! that is lost.)
//!
//! The daemon writes the rate ([`Ctl`]) with a lease: where it hangs or
//! ends, the limit ends with the lease, and everything passes as without
//! one. Without a rate the block only counts (what `shape = "auto"`
//! learns from). Nothing here is loaded where no tunnel has the setting.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::os::fd::BorrowedFd;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use super::bpf::*;
use super::hook::Bundle;
use super::inner::{self, Place};
use super::{bundle, headers};
use crate::identity::SiteId;

// --- The layout ------------------------------------------------------------

/// The tunnels of the box that can have a limit (or learn one) at a time.
pub const SLOTS: u32 = 64;
/// The cells of a row of the flows of a slot.
const CELLS: u32 = 2048;
/// The cells of a slot: two rows.
const FLOWS: u32 = 2 * CELLS;

/// The map the daemon says the rates in (array, a [`Ctl`] per slot).
pub const CTL_MAP: &str = "wl_lim_ctl";
/// The map of the clocks of the slots (array).
pub const CLOCK_MAP: &str = "wl_lim_clock";
/// The map of the flows (array of u64, [`FLOWS`] per slot).
pub const FLOW_MAP: &str = "wl_lim_flow";
/// The map of the counters of the slots ([`Counters`], per CPU).
pub const COUNT_MAP: &str = "wl_lim_cnt";

/// The map of what left ([`Sent`], per CPU; [`ROUNDS`] of them per slot).
pub const SENT_MAP: &str = "wl_lim_sent";
/// The map of what arrived (packets, per CPU; [`ROUNDS`] of them per slot).
pub const GOT_MAP: &str = "wl_lim_got";

/// The tunnels of the box whose packets can be counted as they arrive
/// ([`assign_got`]).
pub const GOT_SLOTS: u32 = 128;
/// The numbers a round can have: each comes again after 4.3 s.
pub const ROUNDS: usize = 32;
/// A round is 2^27 ns of the monotonic clock of the box that sends.
pub const ROUND_SHIFT: u32 = 27;
pub const ROUND_NS: u64 = 1 << ROUND_SHIFT;
/// In `skb->tc_index` of a packet that was counted as it arrived and goes
/// through the program of a device of the network once more.
pub(super) const COUNTED: i32 = 0x774c;
/// The sizes of the values of the two.
const SENT_SIZE: u32 = 16;
const GOT_SIZE: u32 = 8;

/// What the IP packets of WireGuard add to a packet inside: the outer IPv4
/// or IPv6 header, UDP, the header and the tag of WireGuard.
pub const OVER_V4: u8 = 20 + 8 + 16 + 16;
pub const OVER_V6: u8 = 40 + 8 + 16 + 16;

/// How far behind the present a clock falls in a pause: that much may
/// leave at once after it.
const BURST_NS: i32 = 1_000_000;
/// The rest gives way while a packet of the relay waits for longer than this
/// ([`way`]), ...
const AHEAD_NS: i32 = 3_000_000;
/// ... or the tunnel's clock is ahead by more than that, where packets of the
/// rest have been waiting for so long without a pause (a flood, not a burst)
const STANDS_NS: i32 = 50_000_000;
/// ... and the last large packet of the relay left no longer ago than this.
const RECENT_NS: i32 = 100_000_000;
/// The least a connection keeps under way (KiB): four packets.
const FLOW_LEAST_KIB: i32 = 6;
/// The longest any packet waits, whatever the rate and the flows.
const WAIT_MOST_NS: i32 = 500_000_000;
/// An epoch is 2^27 ns (134 ms): how many flows there are is counted over
/// one.
const EPOCH_SHIFT: i32 = 27;
/// A flow is never ahead of the present by more than this: a flow that was
/// large is a small one again after it.
const FLOW_CAP_NS: i32 = 200_000_000;
/// ... and counts as a large one at this at the latest.
const FLOW_LARGE_NS: i32 = 150_000_000;
/// The flows the share of one is reckoned with, at least and at most.
const FLOWS_MIN: i32 = 8;
const FLOWS_MAX: i32 = 4096;
/// The longest the rest waits for its time.
pub const WAIT_REST_NS: u64 = 15_000_000;
/// The longest a packet of the lane relay waits (with many flows up to
/// [`WAIT_MOST_NS`]).
pub const WAIT_TCP_NS: u64 = 100_000_000;

/// The fields of a [`Ctl`].
mod ctl {
    pub const NPK: i16 = 0;
    pub const LEASE: i16 = 8;
    pub const WAIT_REST: i16 = 16;
    pub const WAIT_TCP: i16 = 24;
    pub const STAMP: i16 = 32;
    pub const SIZE: u32 = 40;
}

/// The clocks of a slot: of the tunnel, of the rest, of the small flows of
/// the rest and of the relay, the epoch, its flows for the epochs of even and
/// odd number, when the last packet of the relay leaves that took of the
/// tunnel's clock, and when last none of the rest waited.
mod clock {
    pub const M: i16 = 0;
    pub const R: i16 = 8;
    pub const X: [i16; 2] = [16, 24];
    pub const EPOCH: i16 = 32;
    pub const COUNT: [i16; 2] = [40, 48];
    pub const RELAY: i16 = 56;
    pub const EMPTY: i16 = 64;
    pub const SIZE: u32 = 72;
}

/// The counters of a slot ([`Counters`]).
mod count {
    pub const BYTES: i16 = 0;
    pub const PACKETS: i16 = 8;
    pub const FIRST: i16 = 16;
    pub const WAITED: i16 = 24;
    pub const WAIT_SUM: i16 = 32;
    pub const MAX_TCP: i16 = 40;
    pub const MAX_REST: i16 = 48;
    pub const HELD: i16 = 56;
    pub const DROPPED: i16 = 64;
    pub const DROPPED_BYTES: i16 = 72;
    pub const SIZE: u32 = 80;
}

// --- What the program is made from --------------------------------------------

/// The send limit in the program of a network's WireGuard device
/// ([`super::hook::HookSpec::limit`]); on the way in the count of what
/// arrives from the peers ([`emit_count`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limit {
    /// The packets are IP packets (a WireGuard device); else they come
    /// after an Ethernet header (the test runs).
    pub l3: bool,
    /// The peers whose tunnels have a limit or learn one; on the way in
    /// those whose packets are counted.
    pub peers: Vec<LimitPeer>,
}

/// A tunnel with a send limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct LimitPeer {
    /// The inner address of the peer: where everything in the tunnel goes.
    pub inner: Ipv4Addr,
    /// Its slot in the maps ([`assign`]; on the way in [`assign_got`]).
    pub slot: u8,
    /// What WireGuard and the path add to a packet ([`OVER_V4`],
    /// [`OVER_V6`]).
    pub over: u8,
}

// The stack (below what the blocks before used, or over what they are done
// with; every slot written with stores of 8 bytes only, but the first,
// which only helpers write).
/// The IP header (20 bytes), then the headers inside a GSO packet.
const S_H: i16 = -296;
const S_SLOT: i16 = -264;
const S_KEY: i16 = -256;
const S_NPK: i16 = -248;
const S_PROTO: i16 = -240;
const S_FLOWS: i16 = -232;
const S_SEGS: i16 = -224;
const S_EPOCH: i16 = -216;
const S_ROW: i16 = -208;
const S_BYTES: i16 = -200;
const S_HASH: i16 = -192;
const S_STAMP: i16 = -184;
const S_COUNT: i16 = -176;
const S_LEASE: i16 = -168;
const S_WAIT: i16 = -160;
const S_AT: i16 = -152;
/// Whether it is a packet of a leg without its option ([`inner::SHORT`]).
const S_SHORT: i16 = -144;
/// Those that hold a pointer to a value of a map (the checks of the tests
/// follow them).
#[cfg(test)]
pub(super) const SPILLS: [i16; 2] = [S_COUNT, S_ROW];

/// Adds the register `by` to the counter at `at` (r1, r2 used).
fn add(a: &mut Asm, at: i16, by: u8) {
    debug_assert!(by != R1 && by != R2);
    a.ldx(Size::DW, R1, R10, S_COUNT);
    a.ldx(Size::DW, R2, R1, at);
    a.alu(ADD, R2, by);
    a.stx(Size::DW, R1, at, R2);
}

/// One more in the counter at `at` (r1, r2 used).
fn add1(a: &mut Asm, at: i16) {
    a.ldx(Size::DW, R1, R10, S_COUNT);
    a.ldx(Size::DW, R2, R1, at);
    a.alui(ADD, R2, 1);
    a.stx(Size::DW, R1, at, R2);
}

/// Looks the u32 key at `key` on the stack up in `map`: its value in r0, on
/// to `none` where there is none. r1 to r5 used.
fn lookup(a: &mut Asm, map: i32, key: i16, none: Label) {
    a.ld_map_fd(R1, map);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(key));
    a.call(MAP_LOOKUP_ELEM);
    a.jmpi(JEQ, R0, 0, none);
}

/// Takes `cost` (a register other than r0 to r3, ns) from the clock at `at`
/// (r7 the clocks, r8 now): r1 = the time the packet may leave, the clock
/// on by the cost. A clock that fell further behind than [`BURST_NS`]
/// starts from there (one of the packets that come at once sets it; the
/// others add to it). r0, r2, r3 used.
fn take(a: &mut Asm, at: i16, cost: u8) {
    let done = a.label();
    a.mov(R1, cost);
    a.atomic_fetch_add(Size::DW, R7, at, R1);
    a.mov(R3, R8);
    a.alui(ADD, R3, -BURST_NS);
    a.jmp(JGE, R1, R3, done);
    a.mov(R0, R1);
    a.alu(ADD, R0, cost);
    a.mov(R2, R3);
    a.alu(ADD, R2, cost);
    a.cmpxchg(R7, at, R2);
    a.mov(R1, R3);
    a.bind(done);
}

/// `emit(relay)` for a packet of the rest (0) or of the relay (1) (r2 used
/// to tell).
fn by_kind(a: &mut Asm, mut emit: impl FnMut(&mut Asm, usize)) {
    let relay = a.label();
    let done = a.label();
    a.ldx(Size::DW, R2, R10, S_PROTO);
    a.jmpi(JEQ, R2, PROTO_TCP, relay);
    emit(a, 0);
    a.ja(done);
    a.bind(relay);
    emit(a, 1);
    a.bind(done);
}

/// `emit(cur)` for the epoch of even or of odd number, by the number on the
/// stack (r0 used to tell).
fn by_epoch(a: &mut Asm, mut emit: impl FnMut(&mut Asm, usize)) {
    let odd = a.label();
    let done = a.label();
    a.ldx(Size::DW, R0, R10, S_EPOCH);
    a.alui(AND, R0, 1);
    a.jmpi(JNE, R0, 0, odd);
    emit(a, 0);
    a.ja(done);
    a.bind(odd);
    emit(a, 1);
    a.bind(done);
}

/// r9 = the bytes the packet takes on the path (r9 before: what one packet
/// adds), on the stack how many packets it is ([`S_SEGS`]). One packet: padded to 16 bytes by WireGuard. A GSO packet: as
/// the segments it will be cut into, each with the headers of all. They are
/// read here: the kernel counted the length of the segments
/// (`qdisc_pkt_len_init`) before the program took the MPTCP option out, and
/// for what is inside VXLAN it looks at the wrong headers. r0 to r5, r8
/// used; on to `next` where the headers are not there.
fn wire_bytes(a: &mut Asm, off: i32, next: Label) {
    let gso = a.label();
    let counted = a.label();
    let inside = a.label();
    let tagged = a.label();
    let at_ip = a.label();
    let v6 = a.label();
    let l4 = a.label();
    let tcp = a.label();
    let udp = a.label();
    let sized = a.label();
    let some = a.label();
    len(a, off);
    a.sti(Size::DW, R10, S_SEGS, 1);
    a.ldx(Size::W, R1, R6, SKB_GSO_SIZE);
    a.jmpi(JNE, R1, 0, gso);
    a.alui(ADD, R2, 15);
    a.alui(RSH, R2, 4);
    a.alui(LSH, R2, 4);
    a.alu(ADD, R9, R2);
    a.ja(counted);

    a.bind(gso);
    a.movi(R8, off + 20);
    a.ldx(Size::DW, R1, R10, S_PROTO);
    a.jmpi(JEQ, R1, PROTO_TCP, tcp);

    // Inside VXLAN: r8 where the inner IP header is (IP, UDP, VXLAN, the
    // Ethernet header, its tag).
    a.bind(inside);
    load_bytes(a, off + 48, 8, S_H, next);
    a.ldx(Size::H, R2, R10, S_H);
    a.movi(R8, off + 50);
    a.jmpi(JEQ, R2, be16(0x8100), tagged);
    a.ja(at_ip);
    a.bind(tagged);
    a.ldx(Size::H, R2, R10, S_H + 4);
    a.movi(R8, off + 54);
    a.bind(at_ip);
    a.stx(Size::DW, R10, S_KEY, R2);
    a.mov(R2, R8);
    load_at(a, S_H, 16, next);
    a.ldx(Size::DW, R2, R10, S_KEY);
    a.jmpi(JEQ, R2, be16(0x86dd), v6);
    a.ldx(Size::B, R3, R10, S_H + 9);
    a.ldx(Size::B, R4, R10, S_H);
    a.alui(AND, R4, 0xf);
    a.alui(LSH, R4, 2);
    a.alu(ADD, R8, R4);
    a.ja(l4);
    a.bind(v6);
    a.ldx(Size::B, R3, R10, S_H + 6);
    a.alui(ADD, R8, 40);
    a.bind(l4);
    // r8: where TCP or UDP starts; then the headers of a segment.
    a.jmpi(JNE, R3, PROTO_TCP, udp);
    a.bind(tcp);
    a.mov(R2, R8);
    a.alui(ADD, R2, 12);
    load_at(a, S_H, 4, next);
    a.ldx(Size::B, R3, R10, S_H);
    a.alui(AND, R3, 0xf0);
    a.alui(RSH, R3, 2);
    a.alu(ADD, R8, R3);
    a.ja(sized);
    a.bind(udp);
    a.alui(ADD, R8, 8);
    a.bind(sized);
    if off != 0 {
        a.alui(SUB, R8, off);
    }
    // r3: the segments (a frame of a virtual machine may come without the
    // number, and so does a packet whose option was taken out).
    len(a, off);
    a.ldx(Size::W, R3, R6, SKB_GSO_SEGS);
    a.jmpi(JNE, R3, 0, some);
    a.movi(R3, 1);
    a.jmp(JLE, R2, R8, some);
    a.ldx(Size::W, R1, R6, SKB_GSO_SIZE);
    a.jmpi(JEQ, R1, 0, some);
    a.mov(R3, R2);
    a.alu(SUB, R3, R8);
    a.alu(ADD, R3, R1);
    a.alui(ADD, R3, -1);
    a.alu(DIV, R3, R1);
    a.bind(some);
    a.stx(Size::DW, R10, S_SEGS, R3);
    a.alu(MUL, R9, R3);
    a.alui(ADD, R3, -1);
    a.alu(MUL, R8, R3);
    a.alu(ADD, R9, R8);
    a.alu(ADD, R9, R2);
    a.bind(counted);
}

/// r2 = the length of the skb, without the `off` bytes before its IP
/// header.
fn len(a: &mut Asm, off: i32) {
    a.ldx(Size::W, R2, R6, SKB_LEN);
    if off != 0 {
        a.alui(SUB, R2, off);
    }
}

/// The protocol number of TCP, on the stack ([`S_PROTO`]) for every packet
/// of the lane relay.
const PROTO_TCP: i32 = 6;
/// On the stack for a packet with parts of frames cut ([`super::bundle`]).
const PARTS: i32 = 0x100;

/// What else the program does with the packets the limit sees.
#[derive(Clone, Copy)]
pub(super) struct Beside<'a> {
    /// The peers whose legs go without the MPTCP option
    /// ([`super::hook::Headers::peers`]): such a packet goes to the range
    /// of the peer's index.
    pub short: &'a [(Ipv4Addr, u8)],
    /// It cuts frames ([`super::bundle`]).
    pub cuts: bool,
}

/// On to `to` with what `set` does for the peer whose address is in r2: its
/// inner one, or (`short`, and `set` is told) one of its range: a packet
/// without its option, whose address holds data in its low bits. Else on
/// after it; r2 used.
fn by_address(
    a: &mut Asm,
    peers: &[LimitPeer],
    short: &[(Ipv4Addr, u8)],
    to: Label,
    set: impl Fn(&mut Asm, &LimitPeer, bool),
) {
    let is = |a: &mut Asm, p: &LimitPeer, addr: Ipv4Addr, short: bool| {
        let other = a.label();
        a.jmp32i(JNE, R2, u32::from_ne_bytes(addr.octets()), other);
        set(a, p, short);
        a.ja(to);
        a.bind(other);
    };
    for p in peers {
        is(a, p, p.inner, false);
    }
    let short: Vec<(&LimitPeer, Ipv4Addr)> = peers
        .iter()
        .filter_map(|p| {
            let (_, index) = short.iter().find(|(peer, _)| *peer == p.inner)?;
            Some((p, headers::range_of(*index)))
        })
        .collect();
    if !short.is_empty() {
        let prefix = u32::MAX << (32 - u32::from(headers::RANGE_PREFIX));
        a.alu32i(AND, R2, u32::from_ne_bytes(prefix.to_be_bytes()));
        for (p, range) in short {
            is(a, p, range, true);
        }
    }
}

/// The limit of the packets to the peers of `limit`: counted, given their
/// departure time; on to `next`, or to `drop` with one that would wait too
/// long. r6 the skb, an IP packet of a WireGuard device; every other
/// register used.
pub(super) fn emit(
    a: &mut Asm,
    access: Access,
    limit: &Limit,
    beside: Beside,
    next: Label,
    drop: Label,
) {
    let off = if limit.l3 { 0 } else { ETH };
    let peer = a.label();
    let passed = a.label();
    a.ldx(Size::W, R2, R6, SKB_PROTOCOL);
    a.jmpi(JNE, R2, be16(0x0800), next);
    let h = read(a, access, (off, 24), S_H, R5, next);
    h.ldx(a, Size::W, R2, 16);
    h.ldx(a, Size::B, R7, 9);
    if beside.cuts {
        let whole = a.label();
        a.jmpi(JNE, R7, i32::from(bundle::PROTO), whole);
        h.ldx(a, Size::B, R3, 20);
        a.alui(AND, R3, bundle::VERSION_BITS);
        a.jmpi(JNE, R3, bundle::VERSION, whole);
        a.movi(R7, PARTS);
        a.bind(whole);
    }
    a.sti(Size::DW, R10, S_SHORT, 0);
    by_address(a, &limit.peers, beside.short, peer, |a, p, short| {
        a.movi(R8, i32::from(p.slot));
        a.movi(R9, i32::from(p.over));
        // (Its pure ACKs have a protocol of their own.)
        if short {
            a.movi(R7, PROTO_TCP);
            a.sti(Size::DW, R10, S_SHORT, 1);
        }
    });
    a.ja(next);

    a.bind(peer);
    a.stx(Size::DW, R10, S_SLOT, R8);
    a.stx(Size::DW, R10, S_PROTO, R7);
    lookup(a, MAP_LIM_CTL, S_SLOT, next);
    a.ldx(Size::DW, R1, R0, ctl::NPK);
    a.stx(Size::DW, R10, S_NPK, R1);
    a.ldx(Size::DW, R1, R0, ctl::LEASE);
    a.stx(Size::DW, R10, S_LEASE, R1);
    a.ldx(Size::DW, R1, R0, ctl::STAMP);
    a.stx(Size::DW, R10, S_STAMP, R1);
    // (The longest wait of its kind.)
    let tcp = a.label();
    let waits = a.label();
    a.jmpi(JEQ, R7, PROTO_TCP, tcp);
    a.ldx(Size::DW, R1, R0, ctl::WAIT_REST);
    a.ja(waits);
    a.bind(tcp);
    a.ldx(Size::DW, R1, R0, ctl::WAIT_TCP);
    a.bind(waits);
    a.stx(Size::DW, R10, S_WAIT, R1);
    wire_bytes(a, off, next);
    a.stx(Size::DW, R10, S_BYTES, R9);
    lookup(a, MAP_LIM_CNT, S_SLOT, next);
    a.stx(Size::DW, R10, S_COUNT, R0);
    a.ldx(Size::DW, R1, R10, S_NPK);
    a.jmpi(JEQ, R1, 0, passed);
    a.call(KTIME_GET_NS);
    a.ldx(Size::DW, R1, R10, S_LEASE);
    a.jmp(JGT, R0, R1, passed);
    a.mov(R8, R0);
    // r8 now, r9 the time the packet takes at the rate, r7 the clocks.
    a.ldx(Size::DW, R1, R10, S_NPK);
    a.alu(MUL, R9, R1);
    a.alui(RSH, R9, 10);
    lookup(a, MAP_LIM_CLOCK, S_SLOT, passed);
    a.mov(R7, R0);
    epoch(a);
    let express = a.label();
    flow(a, express, passed);
    bulk(a, beside.cuts, passed, drop);

    // A small flow: at once, its time on both clocks.
    a.bind(express);
    take(a, clock::M, R9);
    take(a, clock::R, R9);
    add1(a, count::FIRST);
    a.bind(passed);
    a.ldx(Size::DW, R3, R10, S_BYTES);
    add(a, count::BYTES, R3);
    add1(a, count::PACKETS);
    a.ldx(Size::DW, R1, R10, S_STAMP);
    a.jmpi(JEQ, R1, 0, next);
    stamp(a, off, next);
    a.ja(next);
}

/// Counts the packet to the round that runs, and writes the number of that
/// where this kind of packet has room for it ([`inner`]). Every register but
/// r6 used.
fn stamp(a: &mut Asm, off: i32, next: Label) {
    a.call(KTIME_GET_NS);
    a.mov(R9, R0);
    a.alui(RSH, R9, ROUND_SHIFT as i32);
    a.alui(AND, R9, ROUNDS as i32 - 1);
    load_bytes(a, off, inner::READ, S_H, next);
    let short = a.label();
    let bundle = a.label();
    let written = a.label();
    let count = |a: &mut Asm| {
        a.ldx(Size::DW, R1, R10, S_SLOT);
        of_round(a, MAP_LIM_SENT, R9, next);
        for (at, what) in [(0, S_SEGS), (8, S_BYTES)] {
            a.ldx(Size::DW, R2, R10, what);
            a.ldx(Size::DW, R1, R0, at);
            a.alu(ADD, R1, R2);
            a.stx(Size::DW, R0, at, R1);
        }
    };
    // r9: the byte with the number in it.
    let put = |a: &mut Asm, place: Place, clear: i32| {
        a.alui(LSH, R9, place.up);
        a.ldx(Size::B, R1, R10, S_H + place.byte);
        a.alui(AND, R1, place.rest() & !clear);
        a.alu(OR, R9, R1);
    };
    let write = |a: &mut Asm, place: Place| {
        a.stx(Size::DW, R10, S_KEY, R9);
        a.mov(R1, R6);
        a.movi(R2, off + i32::from(place.byte));
        a.mov(R3, R10);
        a.alui(ADD, R3, i32::from(S_KEY));
        a.movi(R4, 1);
        a.movi(R5, 0);
        a.call(SKB_STORE_BYTES);
        a.ja(written);
    };
    a.ldx(Size::DW, R1, R10, S_SHORT);
    a.jmpi(JNE, R1, 0, short);
    a.ldx(Size::DW, R1, R10, S_PROTO);
    a.jmpi(JEQ, R1, PARTS, bundle);
    // The ID, with the checksum of the header. (A fragment needs its own.)
    a.ldx(Size::H, R1, R10, S_H + 6);
    a.alui(AND, R1, be16(0x3fff));
    a.jmpi(JNE, R1, 0, next);
    count(a);
    a.ldx(Size::B, R7, R10, S_H + inner::PLAIN.byte);
    put(a, inner::PLAIN, inner::PLAIN_CARRY);
    a.ldx(Size::B, R8, R10, S_H + inner::PLAIN.byte + 1);
    a.alui(LSH, R8, 8);
    a.mov(R1, R6);
    a.movi(R2, off + 10);
    a.mov(R3, R7);
    a.alu(OR, R3, R8);
    a.mov(R4, R9);
    a.alu(OR, R4, R8);
    a.movi(R5, 2);
    a.call(L3_CSUM_REPLACE);
    write(a, inner::PLAIN);
    for (label, place) in [(short, inner::SHORT), (bundle, inner::BUNDLE)] {
        a.bind(label);
        count(a);
        put(a, place, 0);
        write(a, place);
    }
    a.bind(written);
}

/// r0 = what is counted in `map` of the slot in r1 and the round in `round`;
/// on to `next` without it. Both are in the key: a number added to the
/// pointer into a value makes the verifier compare every number of the whole
/// program exactly, for a service without `CAP_PERFMON`, and it gives up on
/// programs of this size. r1 to r5 used.
fn of_round(a: &mut Asm, map: i32, round: u8, next: Label) {
    a.alui(MUL, R1, ROUNDS as i32);
    a.alu(ADD, R1, round);
    a.stx(Size::DW, R10, S_KEY, R1);
    lookup(a, map, S_KEY, next);
}

/// Counts what arrives from the peers of `count` to the round it carries the
/// number of ([`stamp`]); the packet stays as it is. (Packets the kernel put
/// together carry the same number, and say how many they are.) `short` as in
/// [`Beside`]: without their option they come from the range. On to `next`
/// always. r6 the skb; every other register used.
pub(super) fn emit_count(
    a: &mut Asm,
    access: Access,
    count: &Limit,
    short: &[(Ipv4Addr, u8)],
    next: Label,
) {
    let off = if count.l3 { 0 } else { ETH };
    let peer = a.label();
    let fresh = a.label();
    let numbered = a.label();
    let plain = a.label();
    // One that a program before this one counted ([`counted`]).
    a.ldx(Size::W, R2, R6, SKB_TC_INDEX);
    a.jmpi(JNE, R2, COUNTED, fresh);
    counted(a, false);
    a.ja(next);
    a.bind(fresh);
    a.ldx(Size::W, R2, R6, SKB_PROTOCOL);
    a.jmpi(JNE, R2, be16(0x0800), next);
    let h = read(a, access, (off, inner::READ), S_H, R5, next);
    h.ldx(a, Size::B, R7, inner::SHORT.byte);
    a.alui(AND, R7, ROUNDS as i32 - 1);
    h.ldx(a, Size::W, R2, 12);
    by_address(a, &count.peers, short, peer, |a, p, short| {
        a.movi(R9, i32::from(p.slot));
        a.movi(R8, i32::from(short));
    });
    a.ja(next);
    a.bind(peer);
    a.jmpi(JNE, R8, 0, numbered);
    h.ldx(a, Size::B, R2, 9);
    a.jmpi(JNE, R2, i32::from(bundle::PROTO), plain);
    h.ldx(a, Size::B, R2, 20);
    a.alui(AND, R2, bundle::VERSION_BITS);
    a.jmpi(JNE, R2, bundle::VERSION, plain);
    h.ldx(a, Size::B, R7, inner::BUNDLE.byte);
    a.alui(RSH, R7, inner::BUNDLE.up);
    a.ja(numbered);
    a.bind(plain);
    h.ldx(a, Size::H, R2, 6);
    a.alui(AND, R2, be16(0x3fff));
    a.jmpi(JNE, R2, 0, next);
    h.ldx(a, Size::B, R7, inner::PLAIN.byte);
    a.alui(RSH, R7, inner::PLAIN.up);
    a.bind(numbered);
    a.mov(R1, R9);
    of_round(a, MAP_LIM_GOT, R7, next);
    let one = a.label();
    a.ldx(Size::W, R2, R6, SKB_GSO_SEGS);
    a.jmpi(JNE, R2, 0, one);
    a.movi(R2, 1);
    a.bind(one);
    a.ldx(Size::DW, R1, R0, 0);
    a.alu(ADD, R1, R2);
    a.stx(Size::DW, R0, 0, R1);
}

/// Says of the packet (or no longer) that [`emit_count`] has counted it: right
/// before a program hands it to one that would do so again. r2 used.
pub(super) fn counted(a: &mut Asm, yes: bool) {
    a.movi(R2, if yes { COUNTED } else { 0 });
    a.stx(Size::W, R6, SKB_TC_INDEX, R2);
}

/// The epoch (r8 now, r7 the clocks): a new one starts from nothing (and
/// the one before it too, where none of it passed). On the stack the flows
/// of the one before. r0 to r3 used.
fn epoch(a: &mut Asm) {
    let same = a.label();
    let after = a.label();
    a.mov(R1, R8);
    a.alui(RSH, R1, EPOCH_SHIFT);
    a.stx(Size::DW, R10, S_EPOCH, R1);
    a.ldx(Size::DW, R2, R7, clock::EPOCH);
    a.jmp(JEQ, R1, R2, same);
    a.stx(Size::DW, R7, clock::EPOCH, R1);
    a.mov(R3, R1);
    a.alui(ADD, R3, -1);
    a.jmp(JEQ, R2, R3, after);
    for at in clock::COUNT {
        a.sti(Size::DW, R7, at, 0);
    }
    a.ja(same);
    a.bind(after);
    by_epoch(a, |a, cur| {
        a.sti(Size::DW, R7, clock::COUNT[cur], 0);
    });
    a.bind(same);
    by_epoch(a, |a, cur| {
        a.ldx(Size::DW, R1, R7, clock::COUNT[1 - cur]);
    });
    a.stx(Size::DW, R10, S_FLOWS, R1);
}

/// The two cells of the packet's flow: the one of the first row on the stack
/// at [`S_ROW`], the other in r0; on to `none` where they are not there. r1
/// to r5 used.
fn cells(a: &mut Asm, none: Label) {
    a.mov(R1, R6);
    a.call(GET_HASH_RECALC);
    a.zext32(R0);
    a.stx(Size::DW, R10, S_HASH, R0);
    for row in [0, 1] {
        a.ldx(Size::DW, R1, R10, S_HASH);
        if row == 1 {
            a.alui(RSH, R1, 16);
        }
        a.alui(AND, R1, CELLS as i32 - 1);
        a.ldx(Size::DW, R2, R10, S_SLOT);
        a.alui(MUL, R2, FLOWS as i32);
        a.alu(ADD, R1, R2);
        a.alui(ADD, R1, row * CELLS as i32);
        a.stx(Size::DW, R10, S_KEY, R1);
        lookup(a, MAP_LIM_FLOW, S_KEY, none);
        if row == 0 {
            a.stx(Size::DW, R10, S_ROW, R0);
        }
    }
}

/// r3 = twice the flows the share of one is reckoned with, r2 where the time
/// of a flow says that it is a large one (4.5 KiB of its share ahead).
fn share(a: &mut Asm) {
    a.ldx(Size::DW, R3, R10, S_FLOWS);
    let least = a.label();
    let most = a.label();
    a.jmpi(JGE, R3, FLOWS_MIN, least);
    a.movi(R3, FLOWS_MIN);
    a.bind(least);
    a.jmpi(JLE, R3, FLOWS_MAX, most);
    a.movi(R3, FLOWS_MAX);
    a.bind(most);
    a.alui(LSH, R3, 1);
    a.ldx(Size::DW, R2, R10, S_NPK);
    a.alu(MUL, R2, R3);
    a.alui(MUL, R2, 9);
    a.alui(RSH, R2, 1);
    let below = a.label();
    a.jmpi(JLE, R2, FLOW_LARGE_NS, below);
    a.movi(R2, FLOW_LARGE_NS);
    a.bind(below);
}

/// The flow of the packet: its cells on by what it takes of a share (twice
/// the time its bytes take at the rate, times the flows), and on to
/// `express` where it is a small one; else on after it, with its cells in
/// r4 and r5. r0 to r5 used.
///
/// The time of a flow runs ahead of the present by what it took, and a flow
/// is a large one from [`share`]'s r2 on. Its cells hold that time less r2,
/// the moment it becomes a small one: r2 is another one for the next packet
/// where the rate or the number of flows changed, and a time kept as it is
/// would make a small one of a flow whose packets still wait.
fn flow(a: &mut Asm, express: Label, passed: Label) {
    cells(a, passed);
    // r4, r5 the cells, r1 the flow's time, r3 twice the flows.
    a.mov(R5, R0);
    a.ldx(Size::DW, R4, R10, S_ROW);
    a.ldx(Size::DW, R1, R4, 0);
    a.ldx(Size::DW, R2, R5, 0);
    // The first packet of the flow in this epoch (the low byte of the
    // first cell says which epoch wrote it): one flow more.
    let seen = a.label();
    a.ldx(Size::DW, R0, R10, S_EPOCH);
    a.alu(XOR, R0, R1);
    a.alui(AND, R0, 0xff);
    a.jmpi(JEQ, R0, 0, seen);
    by_epoch(a, |a, cur| {
        a.movi(R3, 1);
        a.atomic_add(Size::DW, R7, clock::COUNT[cur], R3);
    });
    a.bind(seen);
    let lesser = a.label();
    let ahead = a.label();
    a.jmp(JLE, R1, R2, lesser);
    a.mov(R1, R2);
    a.bind(lesser);
    share(a);
    a.alu(ADD, R1, R2);
    a.jmp(JGE, R1, R8, ahead);
    a.mov(R1, R8);
    a.bind(ahead);
    // r0 what the packet takes of its share.
    a.mov(R0, R9);
    a.alu(MUL, R0, R3);
    a.stx(Size::DW, R10, S_KEY, R2);
    let large = a.label();
    let small = a.label();
    let full = a.label();
    let written = a.label();
    a.mov(R3, R1);
    a.alu(SUB, R3, R8);
    a.jmp(JGE, R3, R2, large);
    // A small one: where the small ones of its kind together are not above
    // half the rate, or a quarter (their clock runs at that; 64 KiB ahead
    // at most).
    let late = a.label();
    by_kind(a, |a, relay| a.ldx(Size::DW, R3, R7, clock::X[relay]));
    a.jmp(JGE, R3, R8, late);
    a.mov(R3, R8);
    a.bind(late);
    a.ldx(Size::DW, R2, R10, S_NPK);
    a.alui(LSH, R2, 6);
    a.alu(ADD, R2, R8);
    a.jmp(JGT, R3, R2, full);
    by_kind(a, |a, relay| {
        for _ in 0..[2, 4][relay] {
            a.alu(ADD, R3, R9);
        }
        a.stx(Size::DW, R7, clock::X[relay], R3);
    });
    a.movi(R2, 1);
    a.ja(small);
    a.bind(full);
    a.mov(R1, R8);
    a.alui(ADD, R1, FLOW_CAP_NS);
    a.bind(large);
    a.movi(R2, 0);
    a.bind(small);
    // Its cells on.
    a.alu(ADD, R1, R0);
    a.mov(R3, R8);
    a.alui(ADD, R3, FLOW_CAP_NS);
    a.jmp(JLE, R1, R3, written);
    a.mov(R1, R3);
    a.bind(written);
    a.ldx(Size::DW, R3, R10, S_KEY);
    a.alu(SUB, R1, R3);
    // A large one stays one until this packet has left (as the clock of its
    // kind stands, and the time it takes): the next one would go first, and
    // overtake it.
    let first = a.label();
    let longer = a.label();
    a.jmpi(JEQ, R2, 1, first);
    by_kind(a, |a, relay| {
        a.ldx(Size::DW, R3, R7, [clock::R, clock::M][relay]);
    });
    a.alu(ADD, R3, R9);
    a.movi(R2, 0);
    a.jmp(JGE, R1, R3, longer);
    a.mov(R1, R3);
    a.bind(longer);
    a.bind(first);
    // (Never back: the cell may be that of a larger flow too.)
    let less = a.label();
    let more = a.label();
    a.ldx(Size::DW, R3, R5, 0);
    a.jmp(JGE, R3, R1, less);
    a.stx(Size::DW, R5, 0, R1);
    a.bind(less);
    // (The first one without its low byte, but not before that time.)
    a.alui(ADD, R1, 0x100);
    a.ldx(Size::DW, R3, R4, 0);
    a.jmp(JGE, R1, R3, more);
    a.mov(R1, R3);
    a.bind(more);
    a.alui(RSH, R1, 8);
    a.alui(LSH, R1, 8);
    a.ldx(Size::DW, R3, R10, S_EPOCH);
    a.alui(AND, R3, 0xff);
    a.alu(OR, R1, R3);
    a.stx(Size::DW, R4, 0, R1);
    a.jmpi(JEQ, R2, 1, express);
}

/// The cells of the packet's flow (r4, r5) not before r1, the time it
/// leaves: later than [`flow`] reckoned where other cores took of the clock
/// meanwhile. r2, r3 used.
fn not_before(a: &mut Asm) {
    let [first, second] = [a.label(), a.label()];
    a.ldx(Size::DW, R2, R5, 0);
    a.jmp(JGE, R2, R1, second);
    a.stx(Size::DW, R5, 0, R1);
    a.bind(second);
    a.ldx(Size::DW, R2, R4, 0);
    a.jmp(JGE, R2, R1, first);
    a.alui(AND, R2, 0xff);
    a.mov(R3, R1);
    a.alui(ADD, R3, 0x100);
    a.alui(RSH, R3, 8);
    a.alui(LSH, R3, 8);
    a.alu(OR, R3, R2);
    a.stx(Size::DW, R4, 0, R3);
    a.bind(first);
}

/// A packet of a large flow (its cells in r4 and r5): its time from the
/// clock of its kind, or to `drop` where that is too far ahead (not one with
/// parts of frames, where the program cuts: [`admit`] let those go). Never
/// goes on after it.
fn bulk(a: &mut Asm, cuts: bool, passed: Label, drop: Label) {
    let relay = a.label();
    let held = a.label();
    let lost = a.label();
    a.ldx(Size::DW, R1, R10, S_PROTO);
    a.jmpi(JEQ, R1, PROTO_TCP, relay);
    // The rest: by its own.
    let goes = a.label();
    if cuts {
        a.jmpi(JEQ, R1, PARTS, goes);
    }
    too_late(a, clock::R, lost);
    a.bind(goes);
    way(a);
    take(a, clock::M, R9);
    take(a, clock::R, R4);
    a.ldx(Size::DW, R4, R10, S_ROW);
    not_before(a);
    depart(a, count::MAX_REST, passed);
    a.bind(lost);
    add1(a, count::DROPPED);
    a.ldx(Size::DW, R3, R10, S_BYTES);
    add(a, count::DROPPED_BYTES, R3);
    a.ja(drop);

    // The relay: by the clock of the tunnel. With many flows it waits as
    // long as the least each keeps under way takes.
    a.bind(relay);
    let few = a.label();
    let most = a.label();
    a.ldx(Size::DW, R1, R10, S_FLOWS);
    a.ldx(Size::DW, R2, R10, S_NPK);
    a.alu(MUL, R1, R2);
    a.alui(MUL, R1, FLOW_LEAST_KIB);
    a.jmpi(JLE, R1, WAIT_MOST_NS, most);
    a.movi(R1, WAIT_MOST_NS);
    a.bind(most);
    a.ldx(Size::DW, R2, R10, S_WAIT);
    a.jmp(JLE, R1, R2, few);
    a.stx(Size::DW, R10, S_WAIT, R1);
    a.bind(few);
    too_late(a, clock::M, held);
    take(a, clock::M, R9);
    a.stx(Size::DW, R7, clock::RELAY, R1);
    not_before(a);
    depart(a, count::MAX_TCP, passed);
    a.bind(held);
    add1(a, count::HELD);
    a.ja(drop);
}

/// r4 = the time a packet of the rest takes of its own clock: that at the rate
/// (r9), or twice as much where it gives way to the relay. r1 to r3 used.
fn way(a: &mut Asm) {
    let waits = a.label();
    let half = a.label();
    let full = a.label();
    a.ldx(Size::DW, R1, R7, clock::R);
    a.jmp(JGT, R1, R8, waits);
    a.stx(Size::DW, R7, clock::EMPTY, R8);
    a.bind(waits);
    a.mov(R4, R9);
    // A packet of the relay waits.
    a.mov(R2, R8);
    a.alui(ADD, R2, AHEAD_NS);
    a.ldx(Size::DW, R1, R7, clock::RELAY);
    a.jmp(JGT, R1, R2, half);
    // Its next one would, for a flood of the rest.
    a.mov(R3, R8);
    a.alui(ADD, R3, -RECENT_NS);
    a.jmp(JLE, R1, R3, full);
    a.ldx(Size::DW, R1, R7, clock::M);
    a.jmp(JLE, R1, R2, full);
    a.ldx(Size::DW, R1, R7, clock::EMPTY);
    a.alui(ADD, R1, STANDS_NS);
    a.jmp(JGT, R1, R8, full);
    a.bind(half);
    a.alui(LSH, R4, 1);
    a.bind(full);
}

/// On to `to` where the clock at `at` is ahead of now by more than the
/// longest wait. r1, r2 used.
fn too_late(a: &mut Asm, at: i16, to: Label) {
    a.ldx(Size::DW, R1, R7, at);
    a.ldx(Size::DW, R2, R10, S_WAIT);
    a.alu(ADD, R2, R8);
    a.jmp(JGT, R1, R2, to);
}

/// The packet leaves at r1 (at once where that is past): counted, with the
/// longest wait of its kind at `max`, then on to `passed`.
fn depart(a: &mut Asm, max: i16, passed: Label) {
    a.jmp(JLE, R1, R8, passed);
    a.stx(Size::DW, R10, S_AT, R1);
    a.mov(R3, R1);
    a.alu(SUB, R3, R8);
    add1(a, count::WAITED);
    add(a, count::WAIT_SUM, R3);
    let shorter = a.label();
    a.ldx(Size::DW, R1, R10, S_COUNT);
    a.ldx(Size::DW, R2, R1, max);
    a.jmp(JGE, R2, R3, shorter);
    a.stx(Size::DW, R1, max, R3);
    a.bind(shorter);
    a.ldx(Size::DW, R2, R10, S_AT);
    a.mov(R1, R6);
    a.movi(R3, BPF_SKB_CLOCK_MONOTONIC);
    a.call(SKB_SET_TSTAMP);
    a.ja(passed);
}

/// Whether a frame the next block will cut may go ([`bundle::emit_out`], to
/// the peers of both): on to `next`, or to `drop`, counted, where it would
/// wait too long. Each of its parts shares a packet with one of another
/// frame, so one dropped after the cut would cost two frames. Nothing is
/// written but the counters: the packets count as they leave ([`emit`]). r6
/// the skb; every other register used.
pub(super) fn admit(
    a: &mut Asm,
    access: Access,
    limit: &Limit,
    cut: &Bundle,
    next: Label,
    drop: Label,
) {
    let off = if limit.l3 { 0 } else { ETH };
    let peers: Vec<(&LimitPeer, i32)> = limit
        .peers
        .iter()
        .filter_map(|p| {
            let to = cut.peers.iter().find(|b| b.inner == p.inner)?;
            Some((p, bundle::whole(to)))
        })
        .collect();
    let Some(least) = peers.iter().map(|(_, whole)| *whole).min() else {
        return;
    };
    // (What was cut fits, and goes on here.)
    len(a, off);
    a.jmpi(JLE, R2, least, next);
    a.mov(R7, R2);
    a.ldx(Size::W, R2, R6, SKB_GSO_SIZE);
    a.jmpi(JNE, R2, 0, next);
    a.ldx(Size::W, R2, R6, SKB_PROTOCOL);
    a.jmpi(JNE, R2, be16(0x0800), next);
    let h = read(a, access, (off, 24), S_H, R5, next);
    h.ldx(a, Size::B, R3, 9);
    a.jmpi(JEQ, R3, PROTO_TCP, next);
    h.ldx(a, Size::W, R2, 16);
    let peer = a.label();
    for (p, whole) in peers {
        let other = a.label();
        a.jmp32i(JNE, R2, u32::from_ne_bytes(p.inner.octets()), other);
        a.jmpi(JLE, R7, whole, next);
        a.movi(R8, i32::from(p.slot));
        a.alui(ADD, R7, i32::from(p.over));
        a.ja(peer);
        a.bind(other);
    }
    a.ja(next);
    a.bind(peer);
    a.stx(Size::DW, R10, S_SLOT, R8);
    a.stx(Size::DW, R10, S_BYTES, R7);
    lookup(a, MAP_LIM_CTL, S_SLOT, next);
    a.ldx(Size::DW, R1, R0, ctl::NPK);
    a.jmpi(JEQ, R1, 0, next);
    a.stx(Size::DW, R10, S_NPK, R1);
    a.ldx(Size::DW, R9, R0, ctl::LEASE);
    a.ldx(Size::DW, R1, R0, ctl::WAIT_REST);
    a.stx(Size::DW, R10, S_WAIT, R1);
    a.call(KTIME_GET_NS);
    a.jmp(JGT, R0, R9, next);
    a.mov(R8, R0);
    lookup(a, MAP_LIM_CLOCK, S_SLOT, next);
    a.mov(R7, R0);
    let late = a.label();
    let lost = a.label();
    too_late(a, clock::R, late);
    a.ja(next);
    // A small flow goes all the same, where the small ones together have
    // not taken their part (as in [`flow`]).
    a.bind(late);
    cells(a, next);
    a.ldx(Size::DW, R1, R0, 0);
    a.ldx(Size::DW, R2, R10, S_ROW);
    a.ldx(Size::DW, R9, R2, 0);
    let lesser = a.label();
    a.jmp(JLE, R9, R1, lesser);
    a.mov(R9, R1);
    a.bind(lesser);
    a.jmp(JGE, R9, R8, lost);
    a.ldx(Size::DW, R3, R7, clock::X[0]);
    a.ldx(Size::DW, R2, R10, S_NPK);
    a.alui(LSH, R2, 6);
    a.alu(ADD, R2, R8);
    a.jmp(JLE, R3, R2, next);
    a.bind(lost);
    lookup(a, MAP_LIM_CNT, S_SLOT, drop);
    a.stx(Size::DW, R10, S_COUNT, R0);
    add1(a, count::DROPPED);
    a.ldx(Size::DW, R3, R10, S_BYTES);
    add(a, count::DROPPED_BYTES, R3);
    a.ja(drop);
}

// --- The daemon's side ----------------------------------------------------------

/// The rate of a limit that ends (a KiB in a ns): next to no time.
const NPK_ENDS: u64 = 1;

/// What the daemon says of a slot: the rate and until when it holds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Ctl {
    /// How long a KiB takes at the rate (ns); 0: no limit, only counted.
    pub npk: u64,
    /// The limit holds up to this time (`CLOCK_MONOTONIC`, ns).
    pub lease: u64,
    /// The longest waits (ns), of the rest and of the relay.
    pub wait_rest: u64,
    pub wait_tcp: u64,
    /// The packets carry the number of their round ([`stamp`]).
    pub stamp: bool,
}

impl Ctl {
    /// The limit `rate` (bit/s; 0: none) up to `lease`. A packet waits up to
    /// [`WAIT_REST_NS`] or [`WAIT_TCP_NS`], at a low rate the time 16 and 32
    /// KiB take (half a second at most): else not a few packets would fit.
    pub fn new(rate: u64, lease: u64) -> Self {
        if rate == 0 {
            return Self::default();
        }
        let npk = (1024 * 8 * 1_000_000_000_u64 / rate).max(1);
        let most = u64::from(WAIT_MOST_NS.unsigned_abs());
        Self {
            npk,
            lease,
            wait_rest: npk.saturating_mul(16).clamp(WAIT_REST_NS, most),
            wait_tcp: npk.saturating_mul(32).clamp(WAIT_TCP_NS, most),
            stamp: false,
        }
    }

    /// What follows on it where the limit ends at `now`: without any, the next
    /// packets of a flow would leave before those of it that still wait. So
    /// the clocks go on for the longest wait there is, and what comes
    /// takes nothing of them ([`NPK_ENDS`]): it leaves behind what waits, and
    /// nothing is refused. (A small flow may wait with the rest then, where
    /// the small ones had taken their part just before.)
    fn ended(self, now: u64) -> Self {
        let most = u64::from(WAIT_MOST_NS.unsigned_abs());
        match self.npk {
            0 => Self::default(),
            _ if now > self.lease => Self::default(),
            NPK_ENDS => self,
            _ => Self {
                npk: NPK_ENDS,
                lease: now + most,
                wait_rest: most,
                wait_tcp: most,
                stamp: false,
            },
        }
    }

    fn from_bytes(v: &[u8]) -> Self {
        let at = |at: i16| usize::try_from(at).map_or(0, |at| u64_at(v, at));
        Self {
            npk: at(ctl::NPK),
            lease: at(ctl::LEASE),
            wait_rest: at(ctl::WAIT_REST),
            wait_tcp: at(ctl::WAIT_TCP),
            stamp: at(ctl::STAMP) != 0,
        }
    }

    fn to_bytes(self) -> [u8; ctl::SIZE as usize] {
        let mut out = [0; ctl::SIZE as usize];
        for (at, v) in [
            (ctl::NPK, self.npk),
            (ctl::LEASE, self.lease),
            (ctl::WAIT_REST, self.wait_rest),
            (ctl::WAIT_TCP, self.wait_tcp),
            (ctl::STAMP, u64::from(self.stamp)),
        ] {
            let at = usize::try_from(at).unwrap_or(0);
            out[at..at + 8].copy_from_slice(&v.to_ne_bytes());
        }
        out
    }
}

/// What the programs counted of a slot, since its maps were made.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counters {
    /// The bytes that left (IP packets on the path), and the packets (a GSO
    /// packet is one).
    pub bytes: u64,
    pub packets: u64,
    /// Those of small flows, which left at once.
    pub first: u64,
    /// Those that waited for their time, the sum of their waits and the
    /// longest, of the relay and of the rest (ns).
    pub waited: u64,
    pub wait_sum: u64,
    pub max_tcp: u64,
    pub max_rest: u64,
    /// Packets of the relay its TCP kept for later.
    pub held: u64,
    /// Packets of the rest dropped, and their bytes.
    pub dropped: u64,
    pub dropped_bytes: u64,
}

impl Counters {
    /// Adds what one CPU counted.
    fn add(&mut self, v: &[u8]) {
        let get = |at: i16| u64_at(v, usize::try_from(at).unwrap_or(0));
        self.bytes += get(count::BYTES);
        self.packets += get(count::PACKETS);
        self.first += get(count::FIRST);
        self.waited += get(count::WAITED);
        self.wait_sum += get(count::WAIT_SUM);
        self.max_tcp = self.max_tcp.max(get(count::MAX_TCP));
        self.max_rest = self.max_rest.max(get(count::MAX_REST));
        self.held += get(count::HELD);
        self.dropped += get(count::DROPPED);
        self.dropped_bytes += get(count::DROPPED_BYTES);
    }
}

/// What left in the rounds of each number, since the maps were made.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Sent {
    pub packets: u64,
    /// IP packets on the path.
    pub bytes: u64,
}

/// The number of the value of 8 bytes at `at` of `v`.
fn u64_at(v: &[u8], at: usize) -> u64 {
    v.get(at..at + 8)
        .and_then(|b| b.try_into().ok())
        .map_or(0, u64::from_ne_bytes)
}

/// The round that runs at `now` (ns of the monotonic clock).
pub fn round_at(now: u64) -> u64 {
    now >> ROUND_SHIFT
}

/// The descriptors of the maps, for [`super::hookgen::load`].
#[derive(Debug, Clone, Copy)]
pub struct LimitFds<'a> {
    pub ctl: BorrowedFd<'a>,
    pub clock: BorrowedFd<'a>,
    pub flow: BorrowedFd<'a>,
    pub count: BorrowedFd<'a>,
    pub sent: BorrowedFd<'a>,
    pub got: BorrowedFd<'a>,
}

/// The maps of the send limits of this process (all networks; made at the
/// first program that uses them, never pinned).
#[derive(Debug)]
pub struct LimitMaps {
    ctl: Map,
    clock: Map,
    flow: Map,
    count: Map,
    sent: Map,
    got: Map,
    /// Which maps these are: what was counted begins anew with others.
    pub instance: u32,
}

impl LimitMaps {
    pub fn create() -> Result<Self, String> {
        Ok(Self {
            ctl: Map::array(CTL_MAP, ctl::SIZE, SLOTS)?,
            clock: Map::array(CLOCK_MAP, clock::SIZE, SLOTS)?,
            flow: Map::array(FLOW_MAP, 8, SLOTS * FLOWS)?,
            count: Map::percpu_array(COUNT_MAP, count::SIZE, SLOTS)?,
            sent: Map::percpu_array(SENT_MAP, SENT_SIZE, SLOTS * ROUNDS as u32)?,
            got: Map::percpu_array(GOT_MAP, GOT_SIZE, GOT_SLOTS * ROUNDS as u32)?,
            #[allow(clippy::cast_possible_truncation)]
            instance: (super::pacer::monotonic_ns() / 1000) as u32 ^ std::process::id() << 12,
        })
    }

    pub fn fds(&self) -> LimitFds<'_> {
        LimitFds {
            ctl: self.ctl.fd(),
            clock: self.clock.fd(),
            flow: self.flow.fd(),
            count: self.count.fd(),
            sent: self.sent.fd(),
            got: self.got.fd(),
        }
    }

    /// Says what holds for `slot`.
    pub fn set(&self, slot: u8, ctl: Ctl) -> Result<(), String> {
        self.ctl
            .update(&u32::from(slot).to_ne_bytes(), &ctl.to_bytes())
            .map_err(|e| format!("{CTL_MAP}: {e}"))
    }

    /// The limit of `slot` ends now, where it has one ([`Ctl::ended`]); with
    /// `stamp` its packets carry numbers as before.
    pub fn end(&self, slot: u8, stamp: bool) -> Result<(), String> {
        let was = self
            .ctl
            .lookup(&u32::from(slot).to_ne_bytes())
            .map_err(|e| format!("{CTL_MAP}: {e}"))?
            .map_or_else(Ctl::default, |v| Ctl::from_bytes(&v));
        let ended = was.ended(super::pacer::monotonic_ns());
        self.set(slot, Ctl { stamp, ..ended })
    }

    /// Whether the packets to the peer of `slot` carry numbers (the tests).
    #[cfg(test)]
    pub(super) fn stamps(&self, slot: u8) -> bool {
        let v = self.ctl.lookup(&u32::from(slot).to_ne_bytes()).unwrap();
        v.is_some_and(|v| u64_at(&v, usize::try_from(ctl::STAMP).unwrap()) != 0)
    }

    /// What was counted of `slot`.
    pub fn counters(&self, slot: u8) -> Result<Counters, String> {
        let mut out = Counters::default();
        for v in self
            .count
            .per_cpu(&u32::from(slot).to_ne_bytes())
            .map_err(|e| format!("{COUNT_MAP}: {e}"))?
        {
            out.add(&v);
        }
        Ok(out)
    }

    /// What left in the rounds of each number to the peer of `slot`.
    pub fn sent(&self, slot: u8) -> Result<[Sent; ROUNDS], String> {
        let mut out = [Sent::default(); ROUNDS];
        for (o, key) in out.iter_mut().zip(rounds_of(slot)) {
            for v in self
                .sent
                .per_cpu(&key)
                .map_err(|e| format!("{SENT_MAP}: {e}"))?
            {
                o.packets += u64_at(&v, 0);
                o.bytes += u64_at(&v, 8);
            }
        }
        Ok(out)
    }

    /// The packets that arrived of the rounds of each number from the peer
    /// of `slot` ([`assign_got`]).
    pub fn got(&self, slot: u8) -> Result<[u64; ROUNDS], String> {
        let mut out = [0; ROUNDS];
        for (o, key) in out.iter_mut().zip(rounds_of(slot)) {
            for v in self
                .got
                .per_cpu(&key)
                .map_err(|e| format!("{GOT_MAP}: {e}"))?
            {
                *o += u64_at(&v, 0);
            }
        }
        Ok(out)
    }
}

/// The keys of the rounds of `slot` ([`of_round`]).
fn rounds_of(slot: u8) -> impl Iterator<Item = [u8; 4]> {
    let first = u32::from(slot) * ROUNDS as u32;
    (first..first + ROUNDS as u32).map(u32::to_ne_bytes)
}

static MAPS: Mutex<Option<Arc<LimitMaps>>> = Mutex::new(None);

/// When the packet `socket` gave last came to this box (ns of the monotonic
/// clock), as the kernel noted it: a daemon that was held up gets to it
/// later. The first call has the kernel note it from then on, and says now,
/// as it does where nothing was noted.
#[allow(unsafe_code)]
pub fn came_ns(socket: std::os::fd::BorrowedFd<'_>) -> u64 {
    use std::os::fd::AsRawFd as _;
    use std::time::{SystemTime, UNIX_EPOCH};
    /// `SIOCGSTAMPNS_NEW` (linux/sockios.h).
    const STAMP: u32 = 0x8010_8907;
    let mut stamp = [0_i64; 2];
    // SAFETY: the kernel writes a `__kernel_timespec`, two i64, to `stamp`.
    let rc = unsafe { libc::ioctl(socket.as_raw_fd(), STAMP as _, stamp.as_mut_ptr()) };
    let now = super::pacer::monotonic_ns();
    let ago = || {
        let [secs, ns] = stamp.map(|v| u64::try_from(v).ok());
        let came = std::time::Duration::new(secs?, u32::try_from(ns?).ok()?);
        let real = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
        let ago = u64::try_from(real.checked_sub(came)?.as_nanos()).ok()?;
        (ago < 1_000_000_000).then_some(ago)
    };
    if rc == 0 {
        now.saturating_sub(ago().unwrap_or(0))
    } else {
        now
    }
}

/// The maps of this process: made by the first call (again after one that
/// failed), kept until it ends.
pub fn limit_maps() -> Result<Arc<LimitMaps>, String> {
    let mut maps = MAPS.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(m) = &*maps {
        return Ok(Arc::clone(m));
    }
    let m = Arc::new(LimitMaps::create()?);
    *maps = Some(Arc::clone(&m));
    Ok(m)
}

/// The maps of this process where they were made; `None` before.
pub fn made_limit_maps() -> Option<Arc<LimitMaps>> {
    MAPS.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
        .map(Arc::clone)
}

// --- The slots -------------------------------------------------------------------

/// Which tunnel has which slot (all networks of this process), by the
/// network's WireGuard device and the peer.
type Slots = BTreeMap<(String, SiteId), u8>;

/// The slots of the limits, and those of the counts of what arrives.
fn slots(got: bool) -> std::sync::MutexGuard<'static, Slots> {
    static S: OnceLock<[Mutex<Slots>; 2]> = OnceLock::new();
    S.get_or_init(Default::default)[usize::from(got)]
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

/// The slot `device` and `peer` have in `slots`, or a free one of `most`.
fn slot_of(slots: &mut Slots, device: &str, peer: SiteId, most: u32) -> Option<u8> {
    let key = (device.to_string(), peer);
    if let Some(s) = slots.get(&key) {
        return Some(*s);
    }
    let slot = (0..u8::try_from(most).unwrap_or(u8::MAX))
        .find(|s| !slots.values().any(|taken| taken == s))?;
    slots.insert(key, slot);
    Some(slot)
}

/// The slot of the tunnel to `peer` of the network's device `device`: the
/// one it has, or a free one; `None` where all are taken.
pub fn assign(device: &str, peer: SiteId) -> Option<u8> {
    slot_of(&mut slots(false), device, peer, SLOTS)
}

/// The same for the count of what arrives from `peer` ([`emit_count`]).
pub fn assign_got(device: &str, peer: SiteId) -> Option<u8> {
    slot_of(&mut slots(true), device, peer, GOT_SLOTS)
}

/// Frees the slots of `device` whose peers `keep` does not keep; their
/// limits end.
pub fn release(device: &str, keep: impl Fn(SiteId) -> bool) {
    let maps = made_limit_maps();
    slots(false).retain(|(d, p), slot| {
        let stays = d != device || keep(*p);
        if !stays && let Some(maps) = &maps {
            let _ = maps.set(*slot, Ctl::default());
        }
        stays
    });
}

/// The same for the slots of [`assign_got`]. (What was counted in one stays:
/// only what comes on top of it counts.)
pub fn release_got(device: &str, keep: impl Fn(SiteId) -> bool) {
    slots(true).retain(|(d, p), _| d != device || keep(*p));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rate_is_said_in_time_per_kib() {
        assert_eq!(Ctl::new(0, 5), Ctl::default());
        let c = Ctl::new(100_000_000, 5);
        assert_eq!((c.npk, c.lease), (81_920, 5));
        assert_eq!((c.wait_rest, c.wait_tcp), (WAIT_REST_NS, WAIT_TCP_NS));
        // At 1 Mbit/s a full packet takes 12 ms: more than one may wait.
        assert_eq!(Ctl::new(1_000_000, 5).wait_rest, 16 * 8_192_000);
        assert_eq!(Ctl::new(1_000, 5).wait_tcp, 500_000_000);
        assert_eq!(Ctl::from_bytes(&c.to_bytes()), c);
    }

    #[test]
    fn a_limit_that_ends_leaves_its_clocks_for_the_longest_wait() {
        let c = Ctl::new(1_000_000, 1_000);
        let e = c.ended(500);
        assert_eq!((e.npk, e.lease), (NPK_ENDS, 500_000_500));
        assert_eq!((e.wait_rest, e.wait_tcp), (500_000_000, 500_000_000));
        // Said again it ends no later, and then there is none.
        assert_eq!(e.ended(400_000_000), e);
        assert_eq!(e.ended(500_000_501), Ctl::default());
        // One whose lease is over has no clocks any more.
        assert_eq!(c.ended(1_001), Ctl::default());
        assert_eq!(Ctl::default().ended(0), Ctl::default());
    }

    #[test]
    fn a_tunnel_keeps_its_slot_and_a_free_one_is_given_again() {
        let peer = |n: u8| SiteId::from_bytes([n; 32]);
        let a = assign("wlgtest0", peer(1)).unwrap();
        let b = assign("wlgtest0", peer(2)).unwrap();
        assert_ne!(a, b);
        assert_eq!(assign("wlgtest0", peer(1)), Some(a));
        let other = assign("wlgtest1", peer(1)).unwrap();
        assert!(other != a && other != b);
        release("wlgtest0", |p| p == peer(2));
        assert_eq!(assign("wlgtest0", peer(2)), Some(b));
        assert_eq!(assign("wlgtest0", peer(3)), Some(a), "the freed one");
        release("wlgtest0", |_| false);
        release("wlgtest1", |_| false);
    }

    mod in_kernel {
        use std::time::Instant;

        use super::*;
        use crate::sys::hook::HookSpec;
        use crate::sys::hookgen::{self, Maps};
        use crate::sys::tc::Direction;

        const DST: Ipv4Addr = Ipv4Addr::new(247, 128, 1, 2);
        const SLOT: u8 = 3;
        const RATE: u64 = 100_000_000;

        /// An IP packet of `len` bytes to `DST` with the protocol `proto`
        /// and the source port `port`, after an Ethernet header.
        fn frame(proto: u8, port: u16, len: usize) -> Vec<u8> {
            let mut f = TEST_RUN_HOST.to_vec();
            f.extend_from_slice(&[2, 0, 0, 0, 0, 1, 8, 0]);
            f.extend_from_slice(&[0x45, 0]);
            f.extend_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
            f.extend_from_slice(&[0, 0, 0, 0, 64, proto, 0, 0, 247, 128, 1, 1]);
            f.extend_from_slice(&DST.octets());
            f.extend_from_slice(&port.to_be_bytes());
            f.extend_from_slice(&[0xca, 0x70]);
            f.resize(14 + len, 0);
            if proto == 6 {
                f[14 + 32] = 0x50;
            }
            f
        }

        fn spec(access: Access) -> HookSpec {
            let mut spec = HookSpec::new(Direction::Egress);
            spec.access = access;
            spec.limit = Some(Limit {
                l3: false,
                peers: vec![LimitPeer {
                    inner: DST,
                    slot: SLOT,
                    over: OVER_V4,
                }],
            });
            spec
        }

        fn both(test: impl Fn(&OwnedFd, &LimitMaps) + Sync) {
            for access in Access::ALL {
                restricted(|| {
                    let maps = LimitMaps::create().unwrap();
                    let load = Maps {
                        limit: Some(maps.fds()),
                        ..Maps::default()
                    };
                    let prog = hookgen::load(&spec(access), load).unwrap();
                    test(&prog, &maps);
                });
            }
        }

        use std::os::fd::OwnedFd;

        const PASS: u32 = u32::from_ne_bytes(TC_ACT_UNSPEC.to_ne_bytes());
        const SHOT: u32 = TC_ACT_SHOT as u32;

        /// The packets to the peer are counted as they are on the path,
        /// those to others not; without a rate, or once the lease is over,
        /// all pass.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn what_leaves_is_counted_as_on_the_path() {
            both(|prog, maps| {
                let mut elsewhere = frame(17, 9, 500);
                elsewhere[14 + 19] = 77;
                assert_eq!(test_run(prog, &elsewhere).unwrap().0, PASS);
                assert_eq!(maps.counters(SLOT).unwrap(), Counters::default());
                let run = test_run_repeat(prog, &frame(17, 9, 1401), 0, 5000).unwrap();
                assert_eq!(run.ret, PASS);
                let c = maps.counters(SLOT).unwrap();
                assert_eq!((c.packets, c.bytes), (5000, 5000 * (1408 + 60)));
                assert_eq!((c.waited, c.dropped, c.held), (0, 0, 0));
                // A limit whose lease is over holds nothing back.
                maps.set(SLOT, Ctl::new(1_000_000, 1)).unwrap();
                let run = test_run_repeat(prog, &frame(17, 9, 1401), 0, 5000).unwrap();
                assert_eq!(run.ret, PASS);
                let c = maps.counters(SLOT).unwrap();
                assert_eq!((c.packets, c.waited, c.dropped), (10_000, 0, 0));
            });
        }

        /// The sum of the 16-bit words of an IP header, folded: 0xffff where
        /// its checksum is right.
        fn sum(f: &[u8]) -> u32 {
            let sum: u32 = f[14..34]
                .chunks(2)
                .map(|w| u32::from(w[0]) << 8 | u32::from(w[1]))
                .sum();
            (sum & 0xffff) + (sum >> 16)
        }

        /// `f` with the TOS byte `tos` and its checksum.
        fn summed(mut f: Vec<u8>, tos: u8) -> Vec<u8> {
            f[15] = tos;
            f[24..26].fill(0);
            let sum = !u16::try_from(sum(&f)).unwrap();
            f[24..26].copy_from_slice(&sum.to_be_bytes());
            f
        }

        /// A program on the way in that counts what comes from the peer, or
        /// from its range (its packets without their option).
        fn takes(access: Access, short: bool) -> HookSpec {
            let mut spec = HookSpec::new(Direction::Ingress);
            spec.access = access;
            spec.limit = Some(Limit {
                l3: false,
                peers: vec![LimitPeer {
                    inner: SRC,
                    slot: 100,
                    over: OVER_V4,
                }],
            });
            spec.headers = short.then(|| crate::sys::hook::Headers {
                l3: false,
                own: DST,
                peers: vec![(SRC, 5)],
            });
            spec
        }

        const SRC: Ipv4Addr = Ipv4Addr::new(247, 128, 1, 1);

        fn skb_of(segments: u32) -> [u8; SKB_SIZE] {
            let mut skb = [0u8; SKB_SIZE];
            if segments > 0 {
                skb[164..168].copy_from_slice(&segments.to_ne_bytes());
                skb[176..180].copy_from_slice(&1000u32.to_ne_bytes());
            }
            skb
        }

        /// Where a rate is learned a packet says the round it leaves in, and
        /// the round counts it; the other end counts it to the same one. But
        /// for the number in its ID (or beside the length of the rest of a
        /// bundle) it stays as it is, whatever its DSCP and its ECN are. A GSO
        /// packet is as many as its segments at both ends. A fragment has no
        /// number and counts at neither.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn both_ends_count_the_packets_of_a_round() {
            let total = |s: [Sent; ROUNDS]| {
                let of = |f: fn(&Sent) -> u64| s.iter().map(f).sum::<u64>();
                (of(|s| s.packets), of(|s| s.bytes))
            };
            for access in Access::ALL {
                restricted(|| {
                    let maps = LimitMaps::create().unwrap();
                    let load = |spec: &HookSpec| {
                        let maps = Maps {
                            limit: Some(maps.fds()),
                            ..Maps::default()
                        };
                        hookgen::load(spec, maps).unwrap()
                    };
                    let (out, back) = (load(&spec(access)), load(&takes(access, false)));
                    // Without the word of the daemon they stay as they are.
                    let plain = summed(frame(17, 9, 1401), 0xff);
                    assert_eq!(sum(&plain), 0xffff);
                    assert_eq!(test_run(&out, &plain).unwrap(), (PASS, plain.clone()));
                    assert_eq!(maps.sent(SLOT).unwrap(), [Sent::default(); ROUNDS]);
                    let (mut id, mut seen) = (0u16, [false; ROUNDS]);
                    for (rate, lease) in [(0, 0), (100 * RATE, u64::MAX)] {
                        let ctl = Ctl {
                            stamp: true,
                            ..Ctl::new(rate, lease)
                        };
                        maps.set(SLOT, ctl).unwrap();
                        for (proto, segments, tos) in [(17, 0), (6, 0), (17, 3), (253, 0), (1, 0)]
                            .into_iter()
                            .flat_map(|(p, s)| (0..=255).map(move |tos| (p, s, tos)))
                        {
                            let mut f = frame(proto, 9, 1401);
                            id = id.wrapping_mul(25_173).wrapping_add(13_849);
                            f[18..20].copy_from_slice(&id.to_be_bytes());
                            let f = summed(f, tos);
                            let sent = maps.sent(SLOT).unwrap();
                            let bytes = maps.counters(SLOT).unwrap().bytes;
                            let begun = round_at(crate::sys::pacer::monotonic_ns());
                            let (run, _) = test_run_skb(&out, &f, &skb_of(segments), 1).unwrap();
                            let over = round_at(crate::sys::pacer::monotonic_ns());
                            assert_eq!(run.ret, PASS);
                            let left = u16::from_be_bytes([run.out[18], run.out[19]]);
                            let n = u64::from(left >> 11);
                            let rounds: Vec<u64> =
                                (begun..=over).map(|r| r % ROUNDS as u64).collect();
                            assert!(rounds.contains(&n), "{n} of {rounds:?}");
                            // (Room for what GSO counts on: never into the number.)
                            assert_eq!(left & 0x7ff, id & 0x3ff);
                            let mut want = f.clone();
                            want[18..20].copy_from_slice(&left.to_be_bytes());
                            assert_eq!(run.out, summed(want, tos), "nothing else");
                            let now = maps.sent(SLOT).unwrap();
                            let packets = u64::from(segments.max(1));
                            assert_eq!(
                                (total(now).0 - total(sent).0, total(now).1 - total(sent).1),
                                (packets, maps.counters(SLOT).unwrap().bytes - bytes)
                            );
                            let n = usize::try_from(n).unwrap();
                            seen[n] = true;
                            assert_eq!(now[n].packets - sent[n].packets, packets);
                            let mut want = maps.got(100).unwrap();
                            want[n] += packets;
                            let (back, _) =
                                test_run_skb(&back, &run.out, &skb_of(segments), 1).unwrap();
                            assert_eq!((back.ret, &back.out), (PASS, &run.out), "{access:?}");
                            assert_eq!(maps.got(100).unwrap(), want);
                        }
                        for flags in [[0x20, 0], [0x20, 5], [0, 185]] {
                            let mut f = frame(17, 9, 600);
                            f[20..22].copy_from_slice(&flags);
                            let f = summed(f, 0);
                            let before = (maps.sent(SLOT).unwrap(), maps.got(100).unwrap());
                            assert_eq!(test_run(&out, &f).unwrap(), (PASS, f.clone()));
                            assert_eq!(test_run(&back, &f).unwrap(), (PASS, f));
                            let now = (maps.sent(SLOT).unwrap(), maps.got(100).unwrap());
                            assert_eq!(now, before, "{flags:?}");
                        }
                    }
                    assert!(seen.iter().filter(|s| **s).count() > 1, "one round only");
                });
            }
        }

        /// What comes from somebody else is not counted and stays as it is; the
        /// packets of a peer without their option come from its range.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn what_arrives_is_counted_by_whom_it_comes_from() {
            for access in Access::ALL {
                restricted(|| {
                    let maps = LimitMaps::create().unwrap();
                    let headers = crate::sys::headers::HeaderMaps::create().unwrap();
                    for short in [false, true] {
                        let spec = takes(access, short);
                        let load = Maps {
                            limit: Some(maps.fds()),
                            headers: short.then(|| headers.fds()),
                            ..Maps::default()
                        };
                        let prog = match hookgen::load(&spec, load) {
                            Ok(prog) => prog,
                            Err(e) if access == Access::Direct || short => {
                                eprintln!("{access:?}, short {short}: not here: {e}");
                                continue;
                            }
                            Err(e) => panic!("{e}"),
                        };
                        let counted = |from: Ipv4Addr| {
                            let before = maps.got(100).unwrap();
                            let mut f = frame(17, 9, 200);
                            f[26..30].copy_from_slice(&from.octets());
                            // (The number in either place; the DSCP says
                            // nothing.)
                            f[18] = 7 << 3;
                            f[14 + 21] = f[14 + 21] & 0xe0 | 7;
                            let f = summed(f, 0xb8);
                            let _ = test_run(&prog, &f).unwrap();
                            let now = maps.got(100).unwrap();
                            assert!((0..ROUNDS).all(|n| n == 7 || now[n] == before[n]));
                            now[7] - before[7]
                        };
                        assert_eq!(counted(SRC), 1);
                        assert_eq!(counted(Ipv4Addr::new(247, 128, 1, 3)), 0);
                        // (The range of the peer: 5; with data in the low bits.)
                        let of = |index: u8, low: u32| {
                            Ipv4Addr::from(u32::from(headers::range_of(index)) | low)
                        };
                        assert_eq!(counted(of(5, 0x1_2345)), u64::from(short));
                        assert_eq!(counted(of(6, 0x1_2345)), 0);
                    }
                });
            }
        }

        /// A GSO packet inside VXLAN counts with the headers of every
        /// segment: IPv4 and IPv6, with a tag and without, TCP and UDP.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn a_gso_packet_counts_as_its_segments() {
            both(|prog, maps| {
                for tagged in [false, true] {
                    for v6 in [false, true] {
                        for tcp in [false, true] {
                            let mut f = frame(17, 9, 3000);
                            let mut at = 14 + 48;
                            if tagged {
                                f[at..at + 2].copy_from_slice(&[0x81, 0]);
                                at += 4;
                            }
                            let ether: [u8; 2] = if v6 { [0x86, 0xdd] } else { [8, 0] };
                            f[at..at + 2].copy_from_slice(&ether);
                            at += 2;
                            let proto = if tcp { 6 } else { 17 };
                            if v6 {
                                f[at] = 0x60;
                                f[at + 6] = proto;
                                at += 40;
                            } else {
                                f[at] = 0x45;
                                f[at + 9] = proto;
                                at += 20;
                            }
                            at += if tcp {
                                f[at + 12] = 0x80;
                                32
                            } else {
                                8
                            };
                            let headers = u64::try_from(at - 14).unwrap();
                            let mut skb = [0u8; SKB_SIZE];
                            skb[164..168].copy_from_slice(&3u32.to_ne_bytes());
                            skb[176..180].copy_from_slice(&1000u32.to_ne_bytes());
                            let before = maps.counters(SLOT).unwrap().bytes;
                            let (run, _) = test_run_skb(prog, &f, &skb, 1).unwrap();
                            assert_eq!(run.ret, PASS);
                            assert_eq!(
                                maps.counters(SLOT).unwrap().bytes - before,
                                3000 + 2 * headers + 3 * 60,
                                "tag {tagged}, IPv6 {v6}, TCP {tcp}"
                            );
                        }
                    }
                }
            });
        }

        /// A flood leaves at the rate: what would wait longer than the
        /// longest wait is dropped (the relay's TCP keeps it), a small flow
        /// passes at once meanwhile.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn a_flood_leaves_at_the_rate_and_a_ping_at_once() {
            both(|prog, maps| {
                for (proto, wait) in [(17, WAIT_REST_NS), (6, WAIT_TCP_NS)] {
                    maps.set(SLOT, Ctl::new(RATE, u64::MAX)).unwrap();
                    let before = maps.counters(SLOT).unwrap();
                    let start = Instant::now();
                    let run = test_run_repeat(prog, &frame(proto, 9, 1400), 0, 20_000).unwrap();
                    let took = u64::try_from(start.elapsed().as_nanos()).unwrap();
                    assert_eq!(run.ret, SHOT, "{proto}");
                    let c = maps.counters(SLOT).unwrap();
                    let time = (c.bytes - before.bytes) * 8 * 1_000_000_000 / RATE;
                    let packet = 200_000;
                    assert!(
                        time <= took + wait + 1_000_000 + 2 * packet,
                        "{proto}: {time} ns of packets in {took}"
                    );
                    assert!(time >= wait - packet, "{proto}: {time} ns of packets");
                    let (lost, kept) = (c.dropped - before.dropped, c.held - before.held);
                    let refused = 20_000 - (c.packets - before.packets);
                    assert_eq!(
                        (lost, kept),
                        if proto == 6 {
                            (0, refused)
                        } else {
                            (refused, 0)
                        }
                    );
                    let max = if proto == 6 { c.max_tcp } else { c.max_rest };
                    assert!(max <= wait && max > wait / 2, "{proto}: waited {max}");
                    // Another flow, small: at once.
                    let (ret, _) = test_run(prog, &frame(1, 0x0800, 84)).unwrap();
                    assert_eq!(ret, PASS);
                    assert_eq!(maps.counters(SLOT).unwrap().first, c.first + 1);
                    // (The clocks and the flow run out before the next.)
                    std::thread::sleep(std::time::Duration::from_millis(400));
                }
            });
        }

        /// A connection whose packets wait does not go first after a pause:
        /// the next packet would overtake them, and TCP would take them
        /// for lost. Once they have left it is a small one again.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn a_flow_does_not_overtake_itself() {
            both(|prog, maps| {
                // At a low rate, which a slow machine outruns too, until they
                // wait for 300 ms (the flows are counted over an epoch).
                maps.set(SLOT, Ctl::new(RATE / 5, u64::MAX)).unwrap();
                let (begun, mut order) = (Instant::now(), Order::default());
                let flows = || (0..240).map(|port| (6, 1000 + port));
                let mut most = 0;
                while most < 300_000_000 {
                    for flow in flows() {
                        most = most.max(order.send(prog, flow, 1400).unwrap_or(0));
                    }
                    assert!(begun.elapsed().as_secs() < 10, "{most} ns");
                }
                std::thread::sleep(std::time::Duration::from_millis(70));
                // Ten that still have packets waiting (others went first in
                // the last round, or a slow machine took as long for it as
                // theirs waited: such a one may go first).
                let waits: Vec<_> = flows()
                    .filter(|flow| order.left(*flow) > 100_000_000)
                    .take(10)
                    .collect();
                assert_eq!(waits.len(), 10, "{:?}", maps.counters(SLOT));
                let sent = maps.counters(SLOT).unwrap();
                for flow in &waits {
                    order.send(prog, *flow, 1400);
                }
                let c = maps.counters(SLOT).unwrap();
                assert_eq!(c.first, sent.first, "{c:?}");
                assert!(order.wrong.is_empty(), "{:?}", order.wrong);
                std::thread::sleep(std::time::Duration::from_millis(900));
                order.send(prog, waits[0], 1400);
                assert_eq!(maps.counters(SLOT).unwrap().first, c.first + 1);
            });
        }

        /// The packets of some flows, looked at one by one.
        #[derive(Default)]
        struct Order {
            /// When the last packet of each flow leaves.
            last: BTreeMap<(u8, u16), u64>,
            /// The packets that leave before an earlier one of their flow.
            wrong: Vec<String>,
        }

        impl Order {
            /// Sends a packet of the flow: how long it waits, or `None` where
            /// it is refused.
            fn send(&mut self, prog: &OwnedFd, flow: (u8, u16), len: usize) -> Option<u64> {
                let skb = [0u8; SKB_SIZE];
                let (run, out) = test_run_skb(prog, &frame(flow.0, flow.1, len), &skb, 1).unwrap();
                let now = crate::sys::pacer::monotonic_ns();
                if run.ret != PASS {
                    return None;
                }
                let at = usize::try_from(SKB_TSTAMP).unwrap();
                let at = u64::from_ne_bytes(out[at..at + 8].try_into().unwrap()).max(now);
                let last = self.last.insert(flow, at).unwrap_or(0);
                if at < last {
                    let early = (last - at) / 1000;
                    self.wrong.push(format!("{flow:?}: {early} µs too early"));
                    self.last.insert(flow, last);
                }
                Some(at - now)
            }

            /// How long the last packet of the flow still waits (ns).
            fn left(&self, flow: (u8, u16)) -> u64 {
                let last = self.last.get(&flow).copied().unwrap_or(0);
                last.saturating_sub(crate::sys::pacer::monotonic_ns())
            }
        }

        fn until(at: u64) {
            let left = at.saturating_sub(crate::sys::pacer::monotonic_ns());
            std::thread::sleep(std::time::Duration::from_nanos(left));
        }

        /// Packets of a flow wait behind those of another one (`fill` of
        /// them) when `change` happens: what the flow sends then leaves after
        /// them, a ping at once, and the flow is a small one again once they
        /// have left. For the relay and for the rest. Again where a slow
        /// machine took so long that nothing waited any more. (Where the limit
        /// `ends` the ping may wait too.)
        fn keeps_its_order(
            what: &str,
            prog: &OwnedFd,
            maps: &LimitMaps,
            kinds: [(u8, u32); 2],
            ends: bool,
            begin: impl Fn(u8),
            change: impl Fn(),
        ) {
            let mut order = Order::default();
            for (proto, fill) in kinds {
                let flow = (proto, 2);
                let waited = (0..20).any(|_| {
                    begin(proto);
                    test_run_repeat(prog, &frame(proto, 1, 1400), 0, fill).unwrap();
                    // (Its first four go at once, and what is refused goes
                    // later.)
                    test_run_repeat(prog, &frame(proto, 2, 1400), 0, 4).unwrap();
                    let begun = Instant::now();
                    while order.send(prog, flow, 1400).is_none_or(|wait| wait == 0)
                        && begun.elapsed().as_millis() < 30
                    {}
                    change();
                    let waits = order.left(flow) > 1_000_000;
                    let first = || maps.counters(SLOT).unwrap().first;
                    let before = first();
                    let (ret, _) = test_run(prog, &frame(1, 0x0800, 84)).unwrap();
                    assert_eq!(ret, PASS, "{what}: a ping");
                    if !ends {
                        assert_eq!(first() - before, 1, "{what}: a ping");
                    }
                    for _ in 0..3 {
                        order.send(prog, flow, 1400);
                    }
                    // (What it took counts for 200 ms at most, its packets
                    // wait no longer.)
                    until(crate::sys::pacer::monotonic_ns() + 250_000_000);
                    let before = first();
                    assert_eq!(order.send(prog, flow, 100), Some(0), "{what}");
                    assert_eq!(first() - before, 1, "{what}: a small one again");
                    waits
                });
                assert!(waited, "{what}, {proto}: nothing waited");
            }
            assert!(order.wrong.is_empty(), "{what}: {:?}", order.wrong);
        }

        /// How much a small flow may take in an epoch goes by the number of
        /// flows of the one before. Where many come while packets of a flow
        /// wait, its next ones do not go first.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn a_flow_keeps_its_order_where_many_others_come() {
            both(|prog, maps| {
                let now = crate::sys::pacer::monotonic_ns;
                // (A packet takes 0.6 ms. The first of these epochs has few
                // flows, the second many, and what the flow sends at its end
                // still waits in the third.)
                maps.set(SLOT, Ctl::new(RATE / 5, u64::MAX)).unwrap();
                let end = || ((now() >> EPOCH_SHIFT) + 1) << EPOCH_SHIFT;
                let begin = |proto| {
                    until(end() + ROUND_NS);
                    for port in 0..40 {
                        test_run(prog, &frame(proto, 5000 + port, 100)).unwrap();
                    }
                    until(end() - 5_000_000);
                };
                let kinds = [(6, 40), (17, 10)];
                let change = || until(end());
                keeps_its_order("40 flows more", prog, maps, kinds, false, begin, change);
            });
        }

        /// The same where the rate changes while packets wait: at a lower one
        /// a small flow may take more of the time. And where the limit ends
        /// (the rate 0).
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn a_flow_keeps_its_order_where_the_rate_changes() {
            both(|prog, maps| {
                for (from, to) in [(20, 5), (20, 10), (5, 10), (20, 0), (5, 0)] {
                    let set = |mbit: u64| {
                        if mbit == 0 {
                            return maps.end(SLOT, false).unwrap();
                        }
                        let ctl = Ctl::new(mbit * 1_000_000, u64::MAX);
                        maps.set(SLOT, ctl).unwrap();
                    };
                    let what = format!("{from} to {to} Mbit/s");
                    let kinds = [(6, 40), (17, 10)];
                    let (begin, change) = (|_| set(from), || set(to));
                    keeps_its_order(&what, prog, maps, kinds, to == 0, begin, change);
                }
            });
        }

        /// Nobody else sends: a UDP stream in bursts (iperf3 on Windows sends
        /// what is due every 15.6 ms at once) has the whole rate and loses
        /// nothing below it, and what goes beyond it is all it loses.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn a_stream_in_bursts_has_the_whole_rate() {
            both(|prog, maps| {
                maps.set(SLOT, Ctl::new(RATE, u64::MAX)).unwrap();
                let now = crate::sys::pacer::monotonic_ns;
                // (At the rate 134 packets leave in the time of a burst.)
                for (burst, late) in [(74, 0), (107, 0), (120, 0), (178, 25)] {
                    until(now() + 50_000_000);
                    let before = maps.counters(SLOT).unwrap();
                    let (begun, bursts) = (now(), 40);
                    for n in 0..bursts {
                        until(begun + n * 15_600_000);
                        test_run_repeat(prog, &frame(17, 9, 1400), 0, burst).unwrap();
                    }
                    let c = maps.counters(SLOT).unwrap();
                    let lost = (c.dropped - before.dropped) * 100 / (bursts * u64::from(burst));
                    // (A machine that is late now and then sends two at once.)
                    let most = late + 4;
                    assert!(lost <= most, "{burst} a burst: {lost} % lost, {c:?}");
                    assert!(lost + 4 >= late, "{burst} a burst: {lost} % lost, {c:?}");
                }
            });
        }

        /// A flood of the rest does not keep the relay waiting: what it sends
        /// now and then waits for some ms only, once the flood stands.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn a_flood_of_the_rest_leaves_the_relay_its_place() {
            both(|prog, maps| {
                maps.set(SLOT, Ctl::new(RATE, u64::MAX)).unwrap();
                let now = crate::sys::pacer::monotonic_ns;
                // (Again where a slow machine stood for so long that nothing
                // of the flood waited any more.)
                for tried in 1..=10 {
                    let before = maps.counters(SLOT).unwrap();
                    let (begun, mut order) = (now(), Order::default());
                    let (mut waits, mut next) = (Vec::new(), begun);
                    let (mut last, mut stood, mut idle) = (begun, 0, 0);
                    while last < begun + 600_000_000 {
                        test_run_repeat(prog, &frame(17, 9, 1400), 0, 20).unwrap();
                        if now() >= next {
                            // (24 packets every 20 ms: a seventh of the rate.)
                            next += 20_000_000;
                            for _ in 0..24 {
                                waits.extend(order.send(prog, (6, 9), 1400));
                            }
                        }
                        // (What waits is enough for so long.)
                        let gap = now() - last;
                        idle += gap.saturating_sub(WAIT_REST_NS / 2);
                        (last, stood) = (last + gap, stood.max(gap));
                    }
                    let c = maps.counters(SLOT).unwrap();
                    std::thread::sleep(std::time::Duration::from_millis(300));
                    if stood > WAIT_REST_NS / 2 && tried < 10 {
                        continue;
                    }
                    let mut late = waits.split_off(waits.len() / 2);
                    late.sort_unstable();
                    // (Its own 24 take 2.8 ms.)
                    let half = late[late.len() / 2];
                    assert!(half < 7_000_000, "{half} ns of {late:?}, {c:?}");
                    // Both together have the rate.
                    let time = (c.bytes - before.bytes) * 8 * 1_000_000_000 / RATE;
                    assert!(
                        time + idle > 550_000_000,
                        "{time} ns of packets, stood {stood} ns, {idle} ns idle, {c:?}"
                    );
                    break;
                }
            });
        }

        /// What the relay has waiting keeps nothing else out: a flood of
        /// the rest gets its part without a longer wait, and a ping leaves
        /// at once though many connections took all that goes first.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn many_connections_leave_the_rest_its_place() {
            both(|prog, maps| {
                maps.set(SLOT, Ctl::new(RATE, u64::MAX)).unwrap();
                // (60 connections over 4 lanes.)
                for _ in 0..4 {
                    for port in 0..240 {
                        test_run(prog, &frame(6, 1000 + port, 1400)).unwrap();
                    }
                }
                test_run_repeat(prog, &frame(6, 9, 1400), 0, 5000).unwrap();
                let before = maps.counters(SLOT).unwrap();
                assert!(before.max_tcp > WAIT_REST_NS * 2, "{before:?}");
                test_run_repeat(prog, &frame(17, 9, 1400), 0, 5000).unwrap();
                let c = maps.counters(SLOT).unwrap();
                // (15 ms at half the rate: 64 packets.)
                assert!(c.packets - before.packets > 50, "{c:?}");
                assert!(c.max_rest <= WAIT_REST_NS, "{c:?}");
                // (A few of them meet large flows in both rows.)
                for port in 0..20 {
                    test_run(prog, &frame(17, 100 + port, 100)).unwrap();
                }
                let first = maps.counters(SLOT).unwrap().first - c.first;
                assert!(first >= 14, "{first} of 20 at once");
                std::thread::sleep(std::time::Duration::from_millis(700));
            });
        }
    }
}
