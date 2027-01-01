//! The bundling of split tunnel packets between the boxes (eBPF, on the
//! WireGuard devices): the rest of a frame that does not fit the path
//! travels in the packet of the next one.
//!
//! A full frame of a device (1500 bytes) is 1554 bytes as a VXLAN packet,
//! 1522 compressed by the table ([`super::compress`]); WireGuard carries
//! 1440 over a path of 1500 bytes. Split on its own, the frame goes as a
//! full packet and one with the rest, which costs 60 bytes of headers and
//! padding for some 90 of the frame. Here a packet carries the first piece
//! of its frame and, at its end, the rest of the frame before: 16 full
//! frames in a row leave in 17 packets (the principle of the AGGFRAG
//! payload of RFC 9347, with at most two pieces in a packet).
//!
//! **Where.** Outgoing last on a network's WireGuard device and its lane
//! devices ([`emit_out`]), after the compression: the decision is made on
//! the packet as it leaves, so a frame that fits compressed goes whole (an
//! inner packet of up to 1418 bytes by the table), and one larger is cut
//! whatever form it has; what the pieces carry is opaque here, the rules of
//! the table (an index not confirmed yet, its runs) hold for the packet put
//! together again as for any other. Incoming first on those devices
//! ([`emit_in`]), before the decoder.
//!
//! **The format** inside WireGuard: the IP header of the packet cut (its
//! addresses, its DSCP and ECN), protocol [`PROTO`] (that of the table,
//! whose decoders drop this version), its ID the sequence number of the
//! packet on this device to this peer; 4 bytes: version and what the frame
//! was ([`BARE`]: no piece of a frame), the epoch of the sender, the length
//! of the rest (11 bits; in the 5 above them the send limit has the number of
//! a round, [`super::inner`]); the first piece; the rest, which belongs to the
//! frame whose first piece came with the sequence number before.
//!
//! **Smaller packets.** The packets with pieces may be smaller than what
//! goes whole ([`BundlePeer::room`] and [`BundlePeer::whole`]): some paths
//! take full packets and hand them on out of order, and smaller ones in
//! theirs (the prober of the daemon finds the size). With 1392 bytes inside
//! instead of 1440 nine full frames in a row leave in ten packets, for 0.2 %
//! more of the line.
//!
//! **No waiting where little goes through.** A rest waits only where the
//! next frame is about to come: where [`RUN`] large frames of UDP (what the
//! compression took) more came than one per [`GAP_MAX_NS`], and where the
//! next packet still has room for it. A frame that soon after the one
//! before counts one up, to [`RUN_MOST`]; a longer pause counts down by one
//! for each [`GAP_MAX_NS`] of it. (So a sender whose timer wakes it every
//! 15.6 ms only, for all that its rate owes, is bundled from the first frame
//! of each turn on.) Any other rest
//! leaves at once in a packet of its own, as today's split sends it. One
//! that waits leaves with the next large frame on that device to that peer,
//! or by the timer: 4 times the mean gap of the frames, at least
//! [`HOLD_MIN_NS`], at most the hold ([`HOLD_NS`]).
//!
//! **The order.** A small packet goes on as it is; one of the flow whose
//! rest waits is cut itself, takes the rest with it and leaves at once, so
//! nothing of a flow overtakes its frame.
//!
//! **The timer** needs no daemon: a packet of a few bytes ([`MARK`]) waits
//! in the fq of [`SEND_DEVICE`] until the departure time it was given and
//! comes in on [`BACK_DEVICE`], whose program ([`back_program`]) sends the
//! rest where it is due, or sends the packet round again.
//!
//! **Loss, order, restarts.** The first pieces and the rests without one
//! wait in a ring of their device and peer ([`RX_MAP`]: [`HEADS`] and
//! [`RESTS`] sets of [`WAYS`] slots), under the epoch and the sequence
//! number, for at most [`WAIT_MS`]: a lost packet costs the frames that had
//! a piece in it, the next packet stands for itself. Nearly every piece
//! finds its other in the next packet and frees its slot; one whose other is
//! late keeps its own while the packets after it take the other of the set,
//! so how late a packet may come is a matter of the time, not of how many
//! came before it. A sender that starts again has another epoch; pieces of
//! different frames never meet.
//!
//! **A line over its rate.** A packet lost costs both the frames with a
//! piece in it. Where a line gets far more than it carries, sending the
//! rests on their own may do better: a queue counted in bytes drops the
//! small packets least. The receiver counts, per peer, the frames it put
//! together and the pieces whose other never came; where many are lost it
//! tries both ways and keeps the better one ([`Judge`]): its daemon says so
//! ([`LossNote`]), and the sender bundles nothing to it for a while
//! ([`EASE_MAP`], [`EASE_KEEP`]).
//!
//! WireGuard hands the packets of a peer on from one CPU at a time, so a
//! ring has one writer. The sender's side may run on several CPUs at once:
//! it holds a lock for the few copies ([`TRIES`]). A frame that does not get
//! it is cut by its CPU on its own ([`cut_apart`]): a packet with its first
//! piece and one with its rest, numbered apart from the others ([`APART`]).
//! So no full frame depends on fragments of WireGuard's packets.

use std::collections::BTreeSet;
use std::hash::{BuildHasher as _, Hasher as _};
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex, PoisonError};

use super::bpf::*;
use super::frag::{fold16, probe};
use super::hook::{Bundle, BundleHold, BundlePeer, Count};
use super::netlink::Netlink;
use super::shape::{Owner, ShapeOps as _};
use super::tc::Direction;
use super::{compress, ctable, detour, inner, limit};

/// The IP protocol of a bundle: that of the table of the compression, with
/// another version in its first byte (bits 7 and 6).
pub const PROTO: u8 = ctable::PROTO;
/// The version of a bundle in its first byte, and its bits.
pub(super) const VERSION: i32 = 0x40;
pub(super) const VERSION_BITS: i32 = 0xc0;
/// What the frame was before (bits 5 and 4 of the first byte): a plain
/// VXLAN packet, one compressed without the table, one by the table; 3
/// where the packet has no first piece, only a rest.
const PLAIN: i32 = 0;
const V1: i32 = 1;
const TABLE: i32 = 2;
/// See [`PLAIN`].
pub const BARE: i32 = 3;
/// The bytes of a bundle after the IP header, before its pieces.
pub const HEADER: i32 = 4;
const IP: i32 = 20;
/// The IP header and the bundle's.
const HDR: i32 = IP + HEADER;

/// The largest packet cut: a full frame with a tag as a VXLAN packet
/// ([`crate::mtu::WIREGUARD_MTU`]).
const LEN_MAX: i32 = crate::mtu::WIREGUARD_MTU as i32;
/// The smallest and the largest inner packet a path may carry for the
/// bundling: below, a frame would need three packets; above, it fits.
pub const ROOM_MIN: u16 = 1100;
pub const ROOM_MAX: u16 = 1552;
/// The room for one piece.
const BUF: i32 = 1536;
const _: () = assert!(BUF <= inner::BUNDLE_REST);

/// Large frames more than one per [`GAP_MAX_NS`] before a rest waits.
pub const RUN: i32 = 8;
/// The most of them that count: a pause takes one away for each
/// [`GAP_MAX_NS`] (so 8 are left after one of 18 ms: the timer of a sender
/// may wake it every 15.6 ms only).
pub const RUN_MOST: i32 = 32;
/// The longest gap between two that follow each other (ns): 16 Mbit/s of
/// full frames.
pub const GAP_MAX_NS: i32 = 750_000;
/// How long a rest waits at most (ns), and at least before the timer sends
/// it.
pub const HOLD_NS: u32 = 1_000_000;
pub const HOLD_MIN_NS: i32 = 250_000;
/// How late (ns) the timer may be before it counts as lost and another is
/// sent.
const LATE_NS: i32 = 5_000_000;
/// The timer takes a rest due within this (ns) as due.
const SLACK_NS: i32 = 10_000;
/// How often the lock is tried, and the calls of some 25 ns between two
/// tries: together for longer than the few that may be before it take. (One
/// after the other, the programs have no loops.)
const TRIES: usize = 200;
const PAUSE: usize = 4;

/// How long a piece waits for the other at the receiver (in units of
/// 2^20 ns, about a millisecond).
pub const WAIT_MS: i32 = 200;
/// The bit of the epoch that says the packet is one of a frame cut on its own
/// ([`cut_apart`]): the two packets of each have numbers of their own, which
/// say nothing of what was lost on the way ([`follow`]).
pub const APART: i32 = 0x80;
/// The sets of slots of a ring for first pieces, and for rests that came
/// before theirs (powers of 2), by the low bits of the sequence number; the
/// slots of a set.
pub const HEADS: i32 = 64;
pub const RESTS: i32 = 32;
pub const WAYS: i32 = 2;

/// The devices of the timer: the end the packet waits at (its fq holds it),
/// and the end it comes in on.
pub const SEND_DEVICE: &str = "wlrest";
pub const BACK_DEVICE: &str = "wlrestb";
/// The alias of both ends (see [`super::detour::ALIAS`]).
pub const ALIAS: &str = "wanderlan-rest";
/// The mark of the packet of the timer, after its IP header and the key.
const MARK: i32 = 0x574c_5253;

/// The environment variable that turns the bundling off (`0`: this box
/// neither sends bundles nor says it takes them).
pub const ENV: &str = "WANDERLAN_BUNDLE";
/// How long a rest waits at most (µs, 0 to 1000; for tests: 0 sends every
/// rest at once).
pub const HOLD_ENV: &str = "WANDERLAN_BUNDLE_HOLD";

/// The map of the rests waiting (a hash of arrays of one value,
/// [`TX_VALUE`]), by the device's index and the peer's inner address.
pub const TX_MAP: &str = "wl_bu_tx";
/// The map of the rings of the receiver (a hash of arrays of
/// [`RX_SLOTS`] values, [`RX_VALUE`]), by the same key.
pub const RX_MAP: &str = "wl_bu_rx";
/// The flows whose large frames went through the detour last
/// ([`super::frag`]): by the low bits of their hash, the hash and the time.
pub const FLOW_MAP: &str = "wl_bu_flow";
/// The peers that get more with every rest on its own ([`LossNote`]): by
/// inner address,
/// until when every rest goes on its own (ns of `CLOCK_MONOTONIC`).
pub const EASE_MAP: &str = "wl_bu_ease";
/// The room of each CPU for the rest of a frame it cuts on its own
/// ([`cut_apart`]).
pub const CUT_MAP: &str = "wl_bu_cut";
/// The slots of [`FLOW_MAP`] (a power of 2), and one more for the latest of
/// all flows.
pub(super) const FLOWS: i32 = 256;
const KEY_LEN: u32 = 8;
/// Devices times peers.
const MAPS_MAX: u32 = 4096;

/// What a value of [`TX_MAP`] holds, by offset.
mod tx {
    /// Held by the program that works on it.
    pub const LOCK: i16 = 0;
    /// Which of the two buffers holds the rest waiting (0 or 1).
    pub const HALF: i16 = 4;
    /// The length of the rest waiting (0: none).
    pub const REST: i16 = 8;
    /// Large frames of late (at most [`super::RUN_MOST`]).
    pub const RUN: i16 = 12;
    /// The mean gap between them (ns).
    pub const GAP: i16 = 16;
    /// The next sequence number (its low 16 bits).
    pub const SEQ: i16 = 20;
    /// The epoch (1 byte, without [`super::APART`]; random for each value
    /// made).
    pub const EPOCH: i16 = 24;
    /// The hash of the flow of the rest waiting.
    pub const FLOW: i16 = 28;
    /// When the last large frame came.
    pub const LAST: i16 = 32;
    /// Since when the rest waits, when it must go.
    pub const SINCE: i16 = 40;
    pub const DEADLINE: i16 = 48;
    /// When the packet of the timer comes back (0: none is out).
    pub const PENDING: i16 = 56;
    /// The TOS for a packet the timer sends.
    pub const TOS: i16 = 64;
    /// The next number of the packets of frames cut on their own (its low
    /// 16 bits; counted without the lock).
    pub const APART: i16 = 72;
    /// The counters, in the order of [`super::TxStats`].
    pub const FRAMES: i16 = 80;
    pub const JOINED: i16 = 88;
    pub const ALONE: i16 = 96;
    pub const LATE: i16 = 104;
    pub const HELD_NS: i16 = 112;
    pub const HELD_MAX: i16 = 120;
    pub const BUSY: i16 = 128;
    pub const TURNS: i16 = 136;
    /// The two buffers.
    pub const A: i16 = 192;
    pub const B: i16 = A + super::BUF as i16;
}
/// The size of a value of [`TX_MAP`].
pub const TX_VALUE: u32 = 192 + 2 * BUF as u32;

/// What a slot of a ring holds, by offset: its tag (epoch, sequence number,
/// 1; 0: nothing), the time, the length, the TOS and what the frame was,
/// the piece.
mod rx {
    pub const TAG: i16 = 0;
    pub const TIME: i16 = 4;
    pub const LEN: i16 = 8;
    pub const META: i16 = 12;
    pub const DATA: i16 = 16;
}
/// The value after the slots holds no piece but what the receiver counted
/// (u64 each).
const TALLY: i32 = (HEADS + RESTS) * WAYS;
/// Frames put together.
const TALLY_WHOLE: i16 = 0;
/// Pieces whose other never came.
const TALLY_LOST: i16 = 8;
/// Bundles that came.
const TALLY_CAME: i16 = 16;
/// How far their sequence numbers went on: those that came and those lost
/// on the way.
const TALLY_SENT: i16 = 24;
/// Bundles that came after a later one, and the most packets one was behind.
const TALLY_BEHIND: i16 = 32;
const TALLY_FARTHEST: i16 = 40;
/// The latest sequence number, and its epoch with bit 8 set (0: none yet).
const TALLY_LATEST: i16 = 48;
const TALLY_EPOCH: i16 = 52;
/// The last value: the rest of a packet that ends two frames, while the
/// later of them leaves, or one that came alone, until its first piece is in
/// front of it. (A slot of its own: in one of the ring it would take the
/// place of a rest that waits.)
const PARK: i32 = TALLY + 1;
/// The values of a ring.
pub const RX_SLOTS: u32 = PARK as u32 + 1;
/// The size of a value of a ring.
pub const RX_VALUE: u32 = 16 + BUF as u32;

// The stack of the blocks, where no other block of a WireGuard device's
// program writes (the counters are at -136 and -144, the compression below
// -192). The slots hold values stored as 8 bytes, but the header and the
// probe, which helpers write.
const S_HDR: i16 = -40;
const S_KEY: i16 = -48;
const S_IDX: i16 = -56;
const S_LEN: i16 = -64;
const S_ROOM: i16 = -72;
/// (In the slot of the time, which is not read yet.)
const S_WHOLE: i16 = -80;
const S_NOW: i16 = -80;
const S_R: i16 = -88;
const S_H: i16 = -96;
const S_REST: i16 = -104;
const S_CUR: i16 = -112;
const S_NEW: i16 = -120;
const S_HASH: i16 = -128;
const S_FLUSH: i16 = -152;
const S_TS: i16 = -160;
/// (In the same slot: a frame cut on its own sets no timer.)
const S_SEQ: i16 = S_TS;
const S_MARK: i16 = -168;
const S_PROBE: i16 = -176;
// Those of the receiver, the same slots.
const S_PREV: i16 = -64;
const S_PLEN: i16 = -72;
const S_PMETA: i16 = -88;
const S_NEXT: i16 = -96;
const S_NLEN: i16 = -104;
const S_NMETA: i16 = -112;
pub(super) const S_OWN: i16 = -120;
const S_LOST: i16 = -128;
pub(super) const S_TALLY: i16 = -152;

const BPF_ADJ_ROOM_NET: i32 = 0;
const BPF_F_ADJ_ROOM_NO_CSUM_RESET: i32 = 1 << 5;

/// The bit of r8 of the sender for a small packet of the flow whose rest
/// waits.
const SMALL: i32 = 4;

/// On to `bad` where `r` is not `lo` to `hi` (the upper bound first: below
/// it the verifier knows a difference is not negative).
fn within(a: &mut Asm, r: u8, lo: i32, hi: i32, bad: Label) {
    a.jmpi(JGT, r, hi, bad);
    a.jmpi(JLT, r, lo, bad);
}

/// r0 = the first value of the inner map of `map` at the key on the stack
/// at [`S_KEY`]; on to `none` where there is none.
fn find(a: &mut Asm, map: i32, none: Label) {
    a.ld_map_fd(R1, map);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(S_KEY));
    a.call(MAP_LOOKUP_ELEM);
    a.jmpi(JEQ, R0, 0, none);
    a.mov(R1, R0);
    a.sti(Size::DW, R10, S_IDX, 0);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(S_IDX));
    a.call(MAP_LOOKUP_ELEM);
    a.jmpi(JEQ, R0, 0, none);
}

/// Takes the lock of the value in r9, on to `got`; on after it where it did
/// not get it.
fn lock(a: &mut Asm, got: Label) {
    for _ in 0..TRIES {
        let held = a.label();
        a.ldx(Size::W, R1, R9, tx::LOCK);
        a.jmpi(JNE, R1, 0, held);
        a.movi(R1, 1);
        a.atomic_xchg(Size::W, R9, tx::LOCK, R1);
        a.jmpi(JEQ, R1, 0, got);
        a.bind(held);
        // (The time it takes.)
        for _ in 0..PAUSE {
            a.call(KTIME_GET_NS);
        }
    }
}

/// Gives the lock back (r1 used).
fn unlock(a: &mut Asm) {
    a.movi(R1, 0);
    a.atomic_xchg(Size::W, R9, tx::LOCK, R1);
}

/// One more in the counter at `at` of the value in r9 (under its lock; r1
/// used).
fn more(a: &mut Asm, at: i16) {
    a.ldx(Size::DW, R1, R9, at);
    a.alui(ADD, R1, 1);
    a.stx(Size::DW, R9, at, R1);
}

/// The time the rest waited (now at [`S_NOW`]) into the counters (under the
/// lock; r1, r2 and r3 used).
fn waited(a: &mut Asm) {
    let less = a.label();
    a.ldx(Size::DW, R1, R10, S_NOW);
    a.ldx(Size::DW, R2, R9, tx::SINCE);
    a.alu(SUB, R1, R2);
    a.ldx(Size::DW, R2, R9, tx::HELD_NS);
    a.alu(ADD, R2, R1);
    a.stx(Size::DW, R9, tx::HELD_NS, R2);
    a.ldx(Size::DW, R2, R9, tx::HELD_MAX);
    a.jmp(JLE, R1, R2, less);
    a.stx(Size::DW, R9, tx::HELD_MAX, R1);
    a.bind(less);
}

/// The IP header at [`S_HDR`] gets the length in r2 (host order, of the IP
/// packet) and its checksum; `len` bytes from there into the frame at
/// `off`. On to `bad` where that fails.
fn put_header(a: &mut Asm, off: i32, len: i32, bad: Label) {
    a.swap16(R2);
    a.stx(Size::H, R10, S_HDR + 2, R2);
    a.sti(Size::H, R10, S_HDR + 10, 0);
    a.movi(R1, 0);
    a.movi(R2, 0);
    a.mov(R3, R10);
    a.alui(ADD, R3, i32::from(S_HDR));
    a.movi(R4, IP);
    a.movi(R5, 0);
    a.call(CSUM_DIFF);
    a.zext32(R0);
    fold16(a, R0, R1);
    a.alui(XOR, R0, 0xffff);
    a.stx(Size::H, R10, S_HDR + 10, R0);
    a.mov(R1, R6);
    a.movi(R2, off);
    a.mov(R3, R10);
    a.alui(ADD, R3, i32::from(S_HDR));
    a.movi(R4, len);
    a.movi(R5, 0);
    a.call(SKB_STORE_BYTES);
    a.jmpi(JNE, R0, 0, bad);
}

/// Where a packet takes its sequence number from.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Row {
    /// The value in r9, under its lock.
    Shared,
    /// The stack at [`S_SEQ`]: of a frame cut on its own ([`APART`]).
    Apart,
}

/// The header of a bundle at [`S_HDR`]: its sequence number (the next of
/// `row`, counted on), the protocol, the first byte from r3, the epoch, the
/// length of its rest from r4 (host order). r1 and r2 used.
fn bundle_header(a: &mut Asm, row: Row) {
    let (size, at, off) = match row {
        Row::Shared => (Size::W, R9, tx::SEQ),
        Row::Apart => (Size::DW, R10, S_SEQ),
    };
    a.ldx(size, R1, at, off);
    a.mov(R2, R1);
    a.alui(ADD, R2, 1);
    a.stx(size, at, off, R2);
    a.swap16(R1);
    a.stx(Size::H, R10, S_HDR + 4, R1);
    a.sti(Size::B, R10, S_HDR + 9, i32::from(PROTO));
    a.ldx(Size::W, R1, R9, tx::EPOCH);
    if row == Row::Apart {
        a.alui(OR, R1, APART);
    }
    a.stx(Size::B, R10, S_HDR + 21, R1);
    a.swap16(R4);
    a.stx(Size::H, R10, S_HDR + 22, R4);
    a.stx(Size::B, R10, S_HDR + 20, R3);
}

/// The packet, cut and with its header, leaves as a copy; this one becomes
/// the packet of its rest ([`S_NEW`], [`S_REST`]), of the same `row`.
fn rest_behind(a: &mut Asm, off: i32, row: Row, bad: Label) {
    a.mov(R1, R6);
    a.ldx(Size::W, R2, R6, SKB_IFINDEX);
    a.movi(R3, 0);
    a.call(CLONE_REDIRECT);
    a.ldx(Size::DW, R2, R10, S_REST);
    a.alui(ADD, R2, off + HDR);
    tail(a, bad);
    a.movi(R2, off + HDR);
    store_piece(a, S_NEW, 0, S_REST, bad);
    a.movi(R3, VERSION | BARE << 4);
    a.ldx(Size::DW, R4, R10, S_REST);
    bundle_header(a, row);
    a.ldx(Size::DW, R2, R10, S_REST);
    a.alui(ADD, R2, HDR);
    put_header(a, off, HDR, bad);
}

/// Cuts a large frame (r7 its length, r8 what it is, r9 the value of its
/// peer, whose lock another CPU has) on its own: on to `next` with the packet
/// of its rest, the one of its first piece left before. Nothing of the value
/// is written but two counters, atomically; the rest waits nowhere but in the
/// room of this CPU ([`CUT_MAP`]: these programs run with the softirqs off,
/// and the copy that leaves meets this block as a bundle, which it passes).
/// To `bad` where it was half rewritten, to `next` untouched where it cannot
/// be cut.
fn cut_apart(a: &mut Asm, off: i32, next: Label, bad: Label) {
    a.ld_map_fd(R1, MAP_BU_CUT);
    a.sti(Size::DW, R10, S_IDX, 0);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(S_IDX));
    a.call(MAP_LOOKUP_ELEM);
    a.jmpi(JEQ, R0, 0, next);
    a.stx(Size::DW, R10, S_NEW, R0);
    // Its first piece: all the room; r5 its rest.
    a.ldx(Size::DW, R3, R10, S_ROOM);
    within(a, R3, i32::from(ROOM_MIN), i32::from(ROOM_MAX), next);
    a.alui(ADD, R3, -HDR);
    a.mov(R5, R7);
    a.alui(ADD, R5, -IP);
    a.jmp(JLE, R5, R3, next);
    a.alu(SUB, R5, R3);
    a.jmp(JGT, R5, R3, next);
    within(a, R5, 1, BUF, next);
    a.stx(Size::DW, R10, S_H, R3);
    a.stx(Size::DW, R10, S_REST, R5);
    a.mov(R1, R6);
    a.mov(R2, R3);
    a.alui(ADD, R2, off + IP);
    a.mov(R3, R0);
    a.mov(R4, R5);
    a.call(SKB_LOAD_BYTES);
    a.jmpi(JNE, R0, 0, next);
    // Its two numbers, one after the other.
    a.movi(R1, 2);
    a.atomic_fetch_add(Size::W, R9, tx::APART, R1);
    a.stx(Size::DW, R10, S_SEQ, R1);
    a.movi(R1, 1);
    a.atomic_add(Size::DW, R9, tx::BUSY, R1);
    a.ldx(Size::DW, R2, R10, S_H);
    a.alui(ADD, R2, off + IP);
    tail(a, bad);
    a.movi(R2, HEADER);
    room(a, bad);
    a.mov(R3, R8);
    a.alui(AND, R3, 3);
    a.alui(LSH, R3, 4);
    a.alui(OR, R3, VERSION);
    a.movi(R4, 0);
    bundle_header(a, Row::Apart);
    a.ldx(Size::DW, R2, R10, S_H);
    a.alui(ADD, R2, HDR);
    put_header(a, off, HDR, bad);
    rest_behind(a, off, Row::Apart, bad);
    a.ja(next);
}

/// `bpf_skb_store_bytes` of the bytes at the pointer on the stack at `from`
/// (plus `skip`), as many as the stack says at `len`, to the offset in r2.
fn store_piece(a: &mut Asm, from: i16, skip: i32, len: i16, bad: Label) {
    a.ldx(Size::DW, R4, R10, len);
    within(a, R4, 1, BUF, bad);
    store(a, from, skip, bad);
}

/// The same with the length in r4.
fn store(a: &mut Asm, from: i16, skip: i32, bad: Label) {
    a.mov(R1, R6);
    a.ldx(Size::DW, R3, R10, from);
    if skip != 0 {
        a.alui(ADD, R3, skip);
    }
    a.movi(R5, 0);
    a.call(SKB_STORE_BYTES);
    a.jmpi(JNE, R0, 0, bad);
}

/// `bpf_skb_change_tail` to the length in r2.
fn tail(a: &mut Asm, bad: Label) {
    a.mov(R1, R6);
    a.movi(R3, 0);
    a.call(SKB_CHANGE_TAIL);
    a.jmpi(JNE, R0, 0, bad);
}

/// `bpf_skb_adjust_room` by r2 bytes after the IP header.
fn room(a: &mut Asm, bad: Label) {
    a.mov(R1, R6);
    a.movi(R3, BPF_ADJ_ROOM_NET);
    a.movi(R4, BPF_F_ADJ_ROOM_NO_CSUM_RESET);
    a.call(SKB_ADJUST_ROOM);
    a.jmpi(JNE, R0, 0, bad);
}

/// The room for pieces in a packet to `p`, and the largest packet that is not
/// cut.
fn room_to(p: &BundlePeer) -> i32 {
    i32::from(p.room.clamp(ROOM_MIN, ROOM_MAX))
}

/// See [`room_to`].
pub(super) fn whole(p: &BundlePeer) -> i32 {
    i32::from(p.whole.clamp(ROOM_MIN, ROOM_MAX)).max(room_to(p))
}

/// Where the IP header is: at the start on a WireGuard device, after the
/// Ethernet header in the tests.
fn offset(b: &Bundle) -> i32 {
    if b.l3 { 0 } else { ETH }
}

/// The block that cuts the packets too large for the path to the peers of
/// `b` and bundles their rests (r6 the skb; see the module doc): on to
/// `next` with the packet as it leaves (or untouched), to `drop` where it
/// was half rewritten (counted with `count`). Nothing is left in the
/// registers. No code without peers.
pub(super) fn emit_out(
    a: &mut Asm,
    access: Access,
    b: &Bundle,
    count: bool,
    next: Label,
    drop: Label,
) {
    if b.peers.is_empty() {
        return;
    }
    let off = offset(b);
    let peer = a.label();
    // IPv4, no GSO packet (its segments fit), no options, no fragment.
    a.ldx(Size::W, R2, R6, SKB_PROTOCOL);
    a.jmpi(JNE, R2, be16(0x0800), next);
    a.ldx(Size::W, R2, R6, SKB_GSO_SIZE);
    a.jmpi(JNE, R2, 0, next);
    let h = read(a, access, (off, HDR), S_HDR, R5, next);
    h.ldx(a, Size::B, R2, 0);
    a.jmpi(JNE, R2, 0x45, next);
    h.ldx(a, Size::H, R2, 6);
    a.alui(AND, R2, 0xff3f);
    a.jmpi(JNE, R2, 0, next);
    // r8: what it is; a bundle (one this block sent) goes on.
    let have = a.label();
    let table = a.label();
    h.ldx(a, Size::B, R2, 9);
    a.movi(R8, V1);
    a.jmpi(JEQ, R2, i32::from(compress::PROTO), have);
    a.movi(R8, TABLE);
    a.jmpi(JEQ, R2, i32::from(PROTO), table);
    a.movi(R8, PLAIN);
    a.jmpi(JEQ, R2, PROTO_UDP, have);
    a.ja(next);
    a.bind(table);
    h.ldx(a, Size::B, R2, 20);
    a.alui(AND, R2, VERSION_BITS);
    a.jmpi(JEQ, R2, VERSION, next);
    a.bind(have);
    // To a peer that takes bundles (UDP at the port of its tunnels): r7
    // the room for pieces in a packet to it, r9 what goes whole where that
    // is more (without such a peer the program is the one without r9).
    let apart = b.peers.iter().any(|p| whole(p) > room_to(p));
    h.ldx(a, Size::H, R3, 22);
    h.ldx(a, Size::W, R2, 16);
    for p in &b.peers {
        let other = a.label();
        let ok = a.label();
        a.jmp32i(JNE, R2, u32::from_ne_bytes(p.inner.octets()), other);
        a.jmpi(JNE, R8, PLAIN, ok);
        a.jmpi(JNE, R3, be16(p.port), next);
        a.bind(ok);
        a.movi(R7, room_to(p));
        if apart {
            a.movi(R9, whole(p));
        }
        a.ja(peer);
        a.bind(other);
    }
    a.ja(next);
    a.bind(peer);
    // What the path carries, as a number the verifier does not know (twice
    // the same over it changes nothing): else it follows all from here on
    // once for every size of a path, and from some 16 sizes on it gives up.
    // Any size is right below, which asks for its bounds.
    a.ldx(Size::W, R4, R6, SKB_LEN);
    a.alu(XOR, R7, R4);
    a.alu(XOR, R7, R4);
    if apart {
        a.alu(XOR, R9, R4);
        a.alu(XOR, R9, R4);
        a.stx(Size::DW, R10, S_WHOLE, R9);
    }
    // Its length, that of the skb.
    h.ldx(a, Size::H, R3, 2);
    a.swap16(R3);
    if off != 0 {
        a.alui(SUB, R4, off);
    }
    a.jmp(JNE, R4, R3, next);
    within(a, R3, IP + 16, LEN_MAX, next);
    a.stx(Size::DW, R10, S_LEN, R3);
    a.stx(Size::DW, R10, S_ROOM, R7);
    a.ldx(Size::W, R4, R6, SKB_IFINDEX);
    a.alui(LSH, R2, 32);
    a.alu(OR, R2, R4);
    a.stx(Size::DW, R10, S_KEY, R2);
    find(a, MAP_BU_TX, next);
    a.mov(R9, R0);
    a.ldx(Size::DW, R7, R10, S_LEN);
    within(a, R7, IP + 16, LEN_MAX, next);
    a.ldx(Size::DW, R2, R10, if apart { S_WHOLE } else { S_ROOM });
    let large = a.label();
    let take = a.label();
    a.jmp(JGT, R7, R2, large);
    // It fits: as it is, but behind a rest of its flow.
    a.ldx(Size::W, R2, R9, tx::REST);
    a.jmpi(JEQ, R2, 0, next);
    a.mov(R1, R6);
    a.call(GET_HASH_RECALC);
    a.stx(Size::DW, R10, S_HASH, R0);
    a.ldx(Size::W, R2, R9, tx::FLOW);
    a.jmp(JNE, R0, R2, next);
    a.alui(OR, R8, SMALL);
    a.ja(take);
    a.bind(large);
    a.mov(R1, R6);
    a.call(GET_HASH_RECALC);
    a.stx(Size::DW, R10, S_HASH, R0);
    a.bind(take);
    if access == Access::Direct {
        load_bytes(a, off, HDR, S_HDR, next);
    }
    let locked = a.label();
    lock(a, locked);
    // (A small one as it is.)
    let half = a.label();
    a.jmpi(JGE, R8, SMALL, next);
    cut_apart(a, off, next, half);
    a.bind(locked);
    let skip = a.label();
    let bad = a.label();
    a.call(KTIME_GET_NS);
    a.stx(Size::DW, R10, S_NOW, R0);
    // Large frames of late, and the mean gap between those that follow each
    // other.
    let counted = a.label();
    let pause = a.label();
    let broken = a.label();
    a.jmpi(JGE, R8, SMALL, counted);
    a.ldx(Size::DW, R1, R9, tx::LAST);
    a.stx(Size::DW, R9, tx::LAST, R0);
    a.alu(SUB, R0, R1);
    a.jmpi(JGT, R0, GAP_MAX_NS, pause);
    a.ldx(Size::W, R2, R9, tx::GAP);
    a.mov(R3, R2);
    a.alui(RSH, R3, 3);
    a.alu(SUB, R2, R3);
    a.alui(RSH, R0, 3);
    a.alu(ADD, R2, R0);
    a.stx(Size::W, R9, tx::GAP, R2);
    a.ldx(Size::W, R2, R9, tx::RUN);
    a.jmpi(JGE, R2, RUN_MOST, counted);
    a.alui(ADD, R2, 1);
    a.stx(Size::W, R9, tx::RUN, R2);
    a.ja(counted);
    a.bind(pause);
    a.ldx(Size::W, R2, R9, tx::RUN);
    a.alui(DIV, R0, GAP_MAX_NS);
    a.jmp(JGE, R0, R2, broken);
    a.alu(SUB, R2, R0);
    a.stx(Size::W, R9, tx::RUN, R2);
    a.ja(counted);
    a.bind(broken);
    a.sti(Size::W, R9, tx::RUN, 0);
    a.sti(Size::W, R9, tx::GAP, HOLD_MIN_NS);
    a.bind(counted);
    // r3: the room for pieces; r2: the rest waiting (one that no longer
    // fits beside a piece, the path got smaller: gone).
    a.ldx(Size::DW, R3, R10, S_ROOM);
    within(a, R3, i32::from(ROOM_MIN), i32::from(ROOM_MAX), skip);
    a.alui(ADD, R3, -HDR);
    let fits = a.label();
    let go = a.label();
    a.ldx(Size::W, R2, R9, tx::REST);
    a.jmp(JLT, R2, R3, fits);
    a.sti(Size::W, R9, tx::REST, 0);
    a.movi(R2, 0);
    a.bind(fits);
    a.jmpi(JNE, R2, 0, go);
    // (A small one behind a rest that left meanwhile.)
    a.jmpi(JGE, R8, SMALL, skip);
    a.bind(go);
    a.stx(Size::DW, R10, S_R, R2);
    // r4: its first piece: what the room leaves beside the rest, all but a
    // byte at most; r5 its own rest.
    let head = a.label();
    a.mov(R4, R3);
    a.alu(SUB, R4, R2);
    a.mov(R5, R7);
    a.alui(ADD, R5, -(IP + 1));
    a.jmp(JLE, R4, R5, head);
    a.mov(R4, R5);
    a.bind(head);
    a.stx(Size::DW, R10, S_H, R4);
    a.mov(R5, R7);
    a.alui(ADD, R5, -IP);
    a.alu(SUB, R5, R4);
    a.jmp(JGT, R5, R3, skip);
    within(a, R5, 1, BUF, skip);
    a.stx(Size::DW, R10, S_REST, R5);
    // r4: whether its rest leaves at once.
    a.movi(R4, 1);
    if b.hold.is_some() {
        let decided = a.label();
        a.jmpi(JGE, R8, SMALL, decided);
        a.jmpi(JEQ, R8, PLAIN, decided);
        // (Beside it the next frame must still go in two.)
        a.alui(LSH, R3, 1);
        a.alui(ADD, R3, -(LEN_MAX - IP));
        a.jmp(JGT, R5, R3, decided);
        a.ldx(Size::W, R1, R9, tx::RUN);
        a.jmpi(JLT, R1, RUN, decided);
        // (Nor to a peer that gets more without it.)
        let bundles = a.label();
        a.ld_map_fd(R1, MAP_BU_EASE);
        a.mov(R2, R10);
        a.alui(ADD, R2, i32::from(S_KEY) + 4);
        a.call(MAP_LOOKUP_ELEM);
        a.movi(R4, 0);
        a.jmpi(JEQ, R0, 0, bundles);
        a.ldx(Size::DW, R1, R0, 0);
        a.ldx(Size::DW, R2, R10, S_NOW);
        a.jmp(JLE, R1, R2, bundles);
        a.movi(R4, 1);
        a.bind(bundles);
        a.bind(decided);
    }
    a.stx(Size::DW, R10, S_FLUSH, R4);
    // The buffers: the one of the rest waiting, the other for the new.
    let second = a.label();
    let halves = a.label();
    a.mov(R1, R9);
    a.mov(R2, R9);
    a.ldx(Size::W, R3, R9, tx::HALF);
    a.jmpi(JNE, R3, 0, second);
    a.alui(ADD, R1, i32::from(tx::A));
    a.alui(ADD, R2, i32::from(tx::B));
    a.ja(halves);
    a.bind(second);
    a.alui(ADD, R1, i32::from(tx::B));
    a.alui(ADD, R2, i32::from(tx::A));
    a.bind(halves);
    a.stx(Size::DW, R10, S_CUR, R1);
    a.stx(Size::DW, R10, S_NEW, R2);
    // Its rest out of the packet.
    a.mov(R3, R2);
    a.mov(R1, R6);
    a.ldx(Size::DW, R2, R10, S_H);
    a.alui(ADD, R2, off + IP);
    a.ldx(Size::DW, R4, R10, S_REST);
    within(a, R4, 1, BUF, skip);
    a.call(SKB_LOAD_BYTES);
    a.jmpi(JNE, R0, 0, skip);
    // (One of the box's own whose checksum is still to be computed cannot
    // be cut: the large ones went through the detour, see
    // [`super::frag`].)
    let cut = a.label();
    a.jmpi(JLT, R8, SMALL, cut);
    probe(a, off + 10, S_HDR + 10, S_PROBE, skip, skip, bad);
    a.bind(cut);
    // Cut; the rest that waited at its end.
    let none = a.label();
    a.ldx(Size::DW, R2, R10, S_H);
    a.ldx(Size::DW, R3, R10, S_R);
    a.alu(ADD, R2, R3);
    a.alui(ADD, R2, off + IP);
    tail(a, bad);
    // (r4 is not read from the stack again after the branch: where no rest
    // waited that is a 0 the verifier knows. Without CAP_PERFMON it follows
    // the branch not taken too, as a CPU may ahead of time, with any value
    // in r4 but the 0 still on the stack, and before 6.17 it takes no call
    // there with a length it knows is out of bounds.)
    a.ldx(Size::DW, R4, R10, S_R);
    a.jmpi(JEQ, R4, 0, none);
    within(a, R4, 1, BUF, bad);
    a.ldx(Size::DW, R2, R10, S_H);
    a.alui(ADD, R2, off + IP);
    store(a, S_CUR, 0, bad);
    waited(a);
    more(a, tx::JOINED);
    a.bind(none);
    a.movi(R2, HEADER);
    room(a, bad);
    a.mov(R3, R8);
    a.alui(AND, R3, 3);
    a.alui(LSH, R3, 4);
    a.alui(OR, R3, VERSION);
    a.ldx(Size::DW, R4, R10, S_R);
    bundle_header(a, Row::Shared);
    a.ldx(Size::DW, R2, R10, S_H);
    a.ldx(Size::DW, R3, R10, S_R);
    a.alu(ADD, R2, R3);
    a.alui(ADD, R2, HDR);
    put_header(a, off, HDR, bad);
    more(a, tx::FRAMES);
    if let Some(hold) = &b.hold {
        let at_once = a.label();
        a.ldx(Size::DW, R1, R10, S_FLUSH);
        a.jmpi(JNE, R1, 0, at_once);
        emit_hold(a, off, b.l3, hold.to, hold.ns, next, drop);
        a.bind(at_once);
    }
    // The rest at once.
    a.sti(Size::W, R9, tx::REST, 0);
    rest_behind(a, off, Row::Shared, bad);
    more(a, tx::ALONE);
    a.bind(skip);
    unlock(a);
    a.ja(next);
    a.bind(bad);
    unlock(a);
    a.bind(half);
    if count {
        super::hookgen::count(a, Count::BundleFailed);
    }
    a.ja(drop);
}

/// The rest stays for the next frame (under the lock, which it gives back):
/// the packet goes on to `next` where the timer is out already; else it
/// leaves as a copy and this one becomes the packet of the timer.
fn emit_hold(a: &mut Asm, off: i32, l3: bool, to: u32, ns: u32, next: Label, drop: Label) {
    let ns = i32::try_from(ns).unwrap_or(0);
    a.ldx(Size::DW, R1, R10, S_REST);
    a.stx(Size::W, R9, tx::REST, R1);
    a.ldx(Size::W, R1, R9, tx::HALF);
    a.alui(XOR, R1, 1);
    a.stx(Size::W, R9, tx::HALF, R1);
    a.ldx(Size::DW, R1, R10, S_HASH);
    a.stx(Size::W, R9, tx::FLOW, R1);
    a.ldx(Size::B, R1, R10, S_HDR + 1);
    a.stx(Size::W, R9, tx::TOS, R1);
    // Due after 4 gaps, within the bounds.
    let least = a.label();
    let most = a.label();
    a.ldx(Size::W, R2, R9, tx::GAP);
    a.alui(LSH, R2, 2);
    a.jmpi(JGE, R2, HOLD_MIN_NS, least);
    a.movi(R2, HOLD_MIN_NS);
    a.bind(least);
    a.jmpi(JLE, R2, ns, most);
    a.movi(R2, ns);
    a.bind(most);
    a.ldx(Size::DW, R1, R10, S_NOW);
    a.stx(Size::DW, R9, tx::SINCE, R1);
    a.alu(ADD, R2, R1);
    a.stx(Size::DW, R9, tx::DEADLINE, R2);
    a.stx(Size::DW, R10, S_TS, R2);
    // Whether the packet of the timer is out (and not lost).
    let send = a.label();
    a.ldx(Size::DW, R3, R9, tx::PENDING);
    a.jmpi(JEQ, R3, 0, send);
    a.alui(ADD, R3, LATE_NS);
    a.jmp(JGT, R1, R3, send);
    unlock(a);
    a.ja(next);
    a.bind(send);
    a.stx(Size::DW, R9, tx::PENDING, R2);
    unlock(a);
    a.mov(R1, R6);
    a.ldx(Size::W, R2, R6, SKB_IFINDEX);
    a.movi(R3, 0);
    a.call(CLONE_REDIRECT);
    // An IP header (as it is), the key, the mark.
    a.movi(R2, off + IP + 12);
    tail(a, drop);
    a.sti(Size::DW, R10, S_MARK, MARK);
    for (at, from, len) in [(IP, S_KEY, 8), (IP + 8, S_MARK, 4)] {
        a.mov(R1, R6);
        a.movi(R2, off + at);
        a.mov(R3, R10);
        a.alui(ADD, R3, i32::from(from));
        a.movi(R4, len);
        a.movi(R5, 0);
        a.call(SKB_STORE_BYTES);
        a.jmpi(JNE, R0, 0, drop);
    }
    if l3 {
        a.mov(R1, R6);
        a.movi(R2, ETH);
        a.movi(R3, 0);
        a.call(SKB_CHANGE_HEAD);
        a.jmpi(JNE, R0, 0, drop);
        // (The type behind its MACs of 0: the slot of the key is free.)
        a.sti(Size::DW, R10, S_IDX, be16(0x0800));
        a.mov(R1, R6);
        a.movi(R2, 12);
        a.mov(R3, R10);
        a.alui(ADD, R3, i32::from(S_IDX));
        a.movi(R4, 2);
        a.movi(R5, 0);
        a.call(SKB_STORE_BYTES);
        a.jmpi(JNE, R0, 0, drop);
    }
    send_mark(a, to, drop);
}

/// The packet of the timer out of device `to`, at the time on the stack at
/// [`S_TS`] (the program ends).
fn send_mark(a: &mut Asm, to: u32, drop: Label) {
    a.mov(R1, R6);
    a.ldx(Size::DW, R2, R10, S_TS);
    a.movi(R3, BPF_SKB_CLOCK_MONOTONIC);
    a.call(SKB_SET_TSTAMP);
    a.jmpi(JNE, R0, 0, drop);
    a.movi(R1, i32::try_from(to).unwrap_or(-1));
    a.movi(R2, 0);
    a.call(REDIRECT);
    a.exit();
}

/// The program on the ingress of [`BACK_DEVICE`]: the packet of the timer
/// came back. The rest of its device and peer leaves where it is due (while
/// the lock is held, so that no small packet of its flow passes it); one
/// not due sends the packet round again, out of device `to`; none ends it.
/// Anything else is dropped.
pub fn back_program(to: u32) -> Result<Vec<Insn>, String> {
    let mut a = Asm::default();
    let a = &mut a;
    let drop = a.label();
    a.mov(R6, R1);
    a.ldx(Size::W, R2, R6, SKB_PROTOCOL);
    a.jmpi(JNE, R2, be16(0x0800), drop);
    load_bytes(a, ETH + IP + 8, 4, S_PROBE, drop);
    a.ldx(Size::W, R2, R10, S_PROBE);
    a.jmpi(JNE, R2, MARK, drop);
    load_bytes(a, ETH + IP, 8, S_KEY, drop);
    find(a, MAP_BU_TX, drop);
    a.mov(R9, R0);
    let locked = a.label();
    let again = a.label();
    lock(a, locked);
    // (Not now: a moment later.)
    a.alui(ADD, R0, 100_000);
    a.stx(Size::DW, R10, S_TS, R0);
    a.ja(again);
    a.bind(locked);
    more(a, tx::TURNS);
    a.call(KTIME_GET_NS);
    a.stx(Size::DW, R10, S_NOW, R0);
    let have = a.label();
    let due = a.label();
    let end = a.label();
    a.ldx(Size::W, R7, R9, tx::REST);
    a.jmpi(JNE, R7, 0, have);
    a.ja(end);
    a.bind(have);
    within(a, R7, 1, BUF, end);
    a.stx(Size::DW, R10, S_REST, R7);
    a.ldx(Size::DW, R2, R9, tx::DEADLINE);
    a.stx(Size::DW, R10, S_TS, R2);
    a.ldx(Size::DW, R1, R10, S_NOW);
    a.alui(ADD, R1, SLACK_NS);
    a.jmp(JGE, R1, R2, due);
    a.stx(Size::DW, R9, tx::PENDING, R2);
    unlock(a);
    a.bind(again);
    send_mark(a, to, drop);
    a.bind(due);
    let second = a.label();
    let half = a.label();
    a.mov(R1, R9);
    a.ldx(Size::W, R3, R9, tx::HALF);
    a.jmpi(JNE, R3, 0, second);
    a.alui(ADD, R1, i32::from(tx::A));
    a.ja(half);
    a.bind(second);
    a.alui(ADD, R1, i32::from(tx::B));
    a.bind(half);
    a.stx(Size::DW, R10, S_CUR, R1);
    // The packet of the rest, with the IP header it still has (that of the
    // packet it was made from).
    load_bytes(a, ETH, IP, S_HDR, end);
    a.mov(R2, R7);
    a.alui(ADD, R2, ETH + HDR);
    tail(a, end);
    a.movi(R2, ETH + HDR);
    store_piece(a, S_CUR, 0, S_REST, end);
    a.ldx(Size::W, R1, R9, tx::TOS);
    a.stx(Size::B, R10, S_HDR + 1, R1);
    a.movi(R3, VERSION | BARE << 4);
    a.mov(R4, R7);
    bundle_header(a, Row::Shared);
    a.mov(R2, R7);
    a.alui(ADD, R2, HDR);
    put_header(a, ETH, HDR, end);
    a.mov(R1, R6);
    a.ldx(Size::W, R2, R10, S_KEY);
    a.movi(R3, 0);
    a.call(CLONE_REDIRECT);
    waited(a);
    more(a, tx::LATE);
    a.bind(end);
    a.sti(Size::W, R9, tx::REST, 0);
    a.sti(Size::DW, R9, tx::PENDING, 0);
    unlock(a);
    a.bind(drop);
    a.movi(R0, TC_ACT_SHOT);
    a.exit();
    std::mem::take(a).finish()
}

/// `dst` = the tag of the slot of the packet `d` after this one (its
/// header at [`S_HDR`]; `tmp` used).
fn tag(a: &mut Asm, dst: u8, tmp: u8, d: i32) {
    a.ldx(Size::H, dst, R10, S_HDR + 4);
    a.swap16(dst);
    if d != 0 {
        a.alui(ADD, dst, d);
        a.alui(AND, dst, 0xffff);
    }
    a.alui(LSH, dst, 8);
    a.ldx(Size::B, tmp, R10, S_HDR + 21);
    a.alui(LSH, tmp, 24);
    a.alu(OR, dst, tmp);
    a.alui(OR, dst, 1);
}

/// r0 = slot `way` of the set of the packet `d` after this one, for its
/// first piece or (`rests`) its rest, of the ring in r9.
fn slot(a: &mut Asm, d: i32, rests: bool, way: i32, none: Label) {
    a.ldx(Size::H, R1, R10, S_HDR + 4);
    a.swap16(R1);
    if d != 0 {
        a.alui(ADD, R1, d);
    }
    let (sets, first) = if rests { (RESTS, HEADS) } else { (HEADS, 0) };
    a.alui(AND, R1, sets - 1);
    a.alui(MUL, R1, WAYS);
    a.alui(ADD, R1, first * WAYS + way);
    a.stx(Size::DW, R10, S_IDX, R1);
    value(a, none);
}

/// r0 = the value of the ring in r9 at the index on the stack at [`S_IDX`].
fn value(a: &mut Asm, none: Label) {
    a.mov(R1, R9);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(S_IDX));
    a.call(MAP_LOOKUP_ELEM);
    a.jmpi(JEQ, R0, 0, none);
}

/// Takes the piece of the packet `d` after this one out of the ring: its
/// slot, length and meta onto the stack (`to`); on to `none` where it is
/// not there (or too old).
fn claim(a: &mut Asm, d: i32, rests: bool, to: (i16, i16, i16), none: Label) {
    let found = a.label();
    for way in 0..WAYS {
        let other = a.label();
        slot(a, d, rests, way, none);
        tag(a, R1, R2, d);
        a.ldx(Size::W, R2, R0, rx::TAG);
        a.jmp(JNE, R1, R2, other);
        // (One too old is of the time before the sequence numbers came
        // round: the one looked for may be beside it.)
        a.ldx(Size::DW, R1, R10, S_NOW);
        a.ldx(Size::W, R2, R0, rx::TIME);
        a.alu32(SUB, R1, R2);
        a.jmpi(JLE, R1, WAIT_MS, found);
        a.bind(other);
    }
    a.ja(none);
    a.bind(found);
    a.sti(Size::W, R0, rx::TAG, 0);
    a.ldx(Size::W, R1, R0, rx::LEN);
    a.stx(Size::DW, R10, to.1, R1);
    a.ldx(Size::W, R1, R0, rx::META);
    a.stx(Size::DW, R10, to.2, R1);
    a.stx(Size::DW, R10, to.0, R0);
}

/// Keeps a piece of this packet, the first (r7 its length) or (`rests`) its
/// rest (r8), to be found by the packet of the other: in the first slot of
/// its set that is free or holds one too old, else in that of the older
/// piece. The one that was there never found its other: it is counted as
/// lost.
fn keep(a: &mut Asm, off: i32, rests: bool, count: bool, bad: Label) {
    let free = a.label();
    let take = a.label();
    // S_OWN and S_LOST: the older one so far, how long it waited and 1 more.
    for way in 0..WAYS {
        let younger = a.label();
        slot(a, 0, rests, way, bad);
        a.ldx(Size::W, R1, R0, rx::TAG);
        a.jmpi(JEQ, R1, 0, free);
        a.ldx(Size::DW, R1, R10, S_NOW);
        a.ldx(Size::W, R2, R0, rx::TIME);
        a.alu32(SUB, R1, R2);
        a.alui(ADD, R1, 1);
        // (The first without a look at S_LOST: before 6.18 the verifier does
        // not know that it is 0 there, and S_OWN would not be written yet.)
        if way > 0 {
            a.ldx(Size::DW, R2, R10, S_LOST);
            a.jmp(JLE, R1, R2, younger);
        }
        a.stx(Size::DW, R10, S_LOST, R1);
        a.stx(Size::DW, R10, S_OWN, R0);
        a.jmpi(JGT, R1, WAIT_MS + 1, take);
        a.bind(younger);
    }
    a.ldx(Size::DW, R0, R10, S_OWN);
    a.ja(take);
    a.bind(free);
    a.sti(Size::DW, R10, S_LOST, 0);
    a.bind(take);
    tag(a, R1, R2, 0);
    a.stx(Size::W, R0, rx::TAG, R1);
    a.ldx(Size::DW, R1, R10, S_NOW);
    a.stx(Size::W, R0, rx::TIME, R1);
    // The TOS, and what the frame was.
    a.ldx(Size::B, R1, R10, S_HDR + 20);
    a.alui(AND, R1, 0x30);
    a.alui(LSH, R1, 4);
    a.ldx(Size::B, R2, R10, S_HDR + 1);
    a.alu(OR, R1, R2);
    a.stx(Size::W, R0, rx::META, R1);
    copy_out(a, off, rests, bad);
    let none = a.label();
    a.ldx(Size::DW, R1, R10, S_LOST);
    a.jmpi(JEQ, R1, 0, none);
    tally(a, TALLY_LOST);
    if count {
        super::hookgen::count(a, Count::BundleLost);
    }
    a.bind(none);
}

/// The first piece of this packet (r7 its length) or (`rests`) its rest
/// (r8) into the slot in r0, with its length.
fn copy_out(a: &mut Asm, off: i32, rests: bool, bad: Label) {
    let len = if rests { R8 } else { R7 };
    a.mov(R4, len);
    within(a, R4, 1, BUF, bad);
    a.stx(Size::W, R0, rx::LEN, R4);
    a.mov(R1, R6);
    a.movi(R2, off + HDR);
    if rests {
        a.alu(ADD, R2, R7);
    }
    a.mov(R3, R0);
    a.alui(ADD, R3, i32::from(rx::DATA));
    a.call(SKB_LOAD_BYTES);
    a.jmpi(JNE, R0, 0, bad);
}

/// The rest of this packet (r8) into the slot [`PARK`], its value at
/// [`S_OWN`]: until the first piece is in front of it.
fn park(a: &mut Asm, off: i32, bad: Label) {
    a.sti(Size::DW, R10, S_IDX, PARK);
    value(a, bad);
    a.stx(Size::DW, R10, S_OWN, R0);
    copy_out(a, off, true, bad);
}

/// One more in the counter at `at` of the ring ([`TALLY`], its value at
/// [`S_TALLY`]; r0 and r1 used).
fn tally(a: &mut Asm, at: i16) {
    a.ldx(Size::DW, R0, R10, S_TALLY);
    a.movi(R1, 1);
    a.atomic_add(Size::DW, R0, at, R1);
}

/// Counts the bundle whose header is at [`S_HDR`]: that it came, how far the
/// sequence numbers went on with it, or how far behind the latest it is. Its
/// ring in r9, the counters of that onto the stack at [`S_TALLY`]. (One CPU
/// at a time: nothing here is atomic but what [`tally`] counts.) The packets
/// of frames cut on their own count nothing here: their numbers are not in
/// the row of the others ([`APART`]).
fn follow(a: &mut Asm, bad: Label) {
    let start = a.label();
    let latest = a.label();
    let done = a.label();
    a.sti(Size::DW, R10, S_IDX, TALLY);
    value(a, bad);
    a.stx(Size::DW, R10, S_TALLY, R0);
    a.ldx(Size::B, R1, R10, S_HDR + 21);
    a.alui(AND, R1, APART);
    a.jmpi(JNE, R1, 0, done);
    tally(a, TALLY_CAME);
    a.ldx(Size::H, R1, R10, S_HDR + 4);
    a.swap16(R1);
    a.ldx(Size::B, R2, R10, S_HDR + 21);
    a.alui(OR, R2, 0x100);
    a.ldx(Size::W, R3, R0, TALLY_EPOCH);
    a.jmp(JNE, R2, R3, start);
    a.mov(R2, R1);
    a.ldx(Size::W, R3, R0, TALLY_LATEST);
    a.alu(SUB, R2, R3);
    a.alui(AND, R2, 0xffff);
    a.jmpi(JLT, R2, 0x8000, latest);
    // After a later one.
    a.movi(R3, 0x1_0000);
    a.alu(SUB, R3, R2);
    a.ldx(Size::DW, R2, R0, TALLY_BEHIND);
    a.alui(ADD, R2, 1);
    a.stx(Size::DW, R0, TALLY_BEHIND, R2);
    a.ldx(Size::DW, R2, R0, TALLY_FARTHEST);
    a.jmp(JLE, R3, R2, done);
    a.stx(Size::DW, R0, TALLY_FARTHEST, R3);
    a.ja(done);
    a.bind(start);
    // (The first of this run of the sender.)
    a.stx(Size::W, R0, TALLY_EPOCH, R2);
    a.movi(R2, 1);
    a.bind(latest);
    a.stx(Size::W, R0, TALLY_LATEST, R1);
    a.ldx(Size::DW, R1, R0, TALLY_SENT);
    a.alu(ADD, R1, R2);
    a.stx(Size::DW, R0, TALLY_SENT, R1);
    a.bind(done);
}

/// The IP header of a frame put together: the length in r2 (host order),
/// its TOS and protocol from its meta in r3, marked CE where the packet of
/// its other piece was (its TOS in r4) and it can be.
fn frame_header(a: &mut Asm, off: i32, bad: Label) {
    let no_ce = a.label();
    let have = a.label();
    a.alui(AND, R4, 3);
    a.jmpi(JNE, R4, 3, no_ce);
    a.mov(R4, R3);
    a.alui(AND, R4, 3);
    a.jmpi(JEQ, R4, 0, no_ce);
    a.alui(OR, R3, 3);
    a.bind(no_ce);
    a.stx(Size::B, R10, S_HDR + 1, R3);
    a.alui(RSH, R3, 8);
    a.alui(AND, R3, 3);
    a.movi(R4, PROTO_UDP);
    a.jmpi(JEQ, R3, PLAIN, have);
    a.mov(R4, R3);
    a.alui(ADD, R4, i32::from(compress::PROTO) - V1);
    a.bind(have);
    a.stx(Size::B, R10, S_HDR + 9, R4);
    put_header(a, off, IP, bad);
}

/// The frame whose first piece came with this packet (r7 bytes), with the
/// rest that came before it: the packet cut after its piece, the rest
/// appended.
fn whole_with_next(a: &mut Asm, off: i32, bad: Label) {
    a.ldx(Size::DW, R2, R10, S_NLEN);
    a.alu(ADD, R2, R7);
    a.alui(ADD, R2, off + HDR);
    tail(a, bad);
    a.mov(R2, R7);
    a.alui(ADD, R2, off + HDR);
    store_piece(a, S_NEXT, i32::from(rx::DATA), S_NLEN, bad);
    a.movi(R2, -HEADER);
    room(a, bad);
    a.ldx(Size::DW, R2, R10, S_NLEN);
    a.alu(ADD, R2, R7);
    a.alui(ADD, R2, IP);
    a.ldx(Size::B, R3, R10, S_HDR + 20);
    a.alui(AND, R3, 0x30);
    a.alui(LSH, R3, 4);
    a.ldx(Size::B, R4, R10, S_HDR + 1);
    a.alu(OR, R3, R4);
    a.ldx(Size::DW, R4, R10, S_NMETA);
    frame_header(a, off, bad);
}

/// The block that puts the frames of the bundles from the peers of `b`
/// together again (r6 the skb; see the module doc): on to `next` with a
/// whole frame as it left (compressed as it was; or a packet that is no
/// bundle, untouched), to `drop` where its pieces wait for others or it is
/// none of this version (counted with `count`; `counted`: the send limit of
/// the peer counts what arrives before this block, [`limit::emit_count`]).
/// Nothing is left in the registers. No code without peers.
pub(super) fn emit_in(
    a: &mut Asm,
    access: Access,
    b: &Bundle,
    (count, counted): (bool, bool),
    next: Label,
    drop: Label,
) {
    if b.peers.is_empty() {
        return;
    }
    let off = offset(b);
    let bad = a.label();
    let peer = a.label();
    a.ldx(Size::W, R2, R6, SKB_PROTOCOL);
    a.jmpi(JNE, R2, be16(0x0800), next);
    let h = read(a, access, (off, HDR), S_HDR, R5, next);
    h.ldx(a, Size::B, R2, 9);
    a.jmpi(JNE, R2, i32::from(PROTO), next);
    h.ldx(a, Size::B, R2, 20);
    a.alui(AND, R2, VERSION_BITS);
    a.jmpi(JNE, R2, VERSION, next);
    // A bundle: r7 the length of its first piece, r8 that of its rest.
    h.ldx(a, Size::B, R2, 0);
    a.jmpi(JNE, R2, 0x45, bad);
    h.ldx(a, Size::H, R2, 6);
    a.alui(AND, R2, 0xff3f);
    a.jmpi(JNE, R2, 0, bad);
    h.ldx(a, Size::B, R3, 20);
    a.mov(R2, R3);
    a.alui(AND, R2, 0x0f);
    a.jmpi(JNE, R2, 0, bad);
    h.ldx(a, Size::H, R7, 2);
    a.swap16(R7);
    a.ldx(Size::W, R2, R6, SKB_LEN);
    if off != 0 {
        a.alui(SUB, R2, off);
    }
    a.jmp(JNE, R2, R7, bad);
    within(a, R7, HDR + 1, HDR + BUF, bad);
    a.alui(ADD, R7, -HDR);
    h.ldx(a, Size::H, R8, 22);
    a.swap16(R8);
    a.alui(AND, R8, inner::BUNDLE_REST);
    a.jmp(JGT, R8, R7, bad);
    a.alu(SUB, R7, R8);
    let with_piece = a.label();
    let shape = a.label();
    // (Nothing empty: checked while the verifier does not know the lengths,
    // see [`emit_out`] where the rest that waited is stored.)
    a.jmpi(JNE, R3, VERSION | BARE << 4, with_piece);
    a.jmpi(JNE, R7, 0, bad);
    a.jmpi(JLT, R8, 1, bad);
    a.ja(shape);
    a.bind(with_piece);
    a.jmpi(JLT, R7, 1, bad);
    a.bind(shape);
    h.ldx(a, Size::W, R2, 12);
    for p in &b.peers {
        a.jmp32i(JEQ, R2, u32::from_ne_bytes(p.inner.octets()), peer);
    }
    a.ja(bad);
    a.bind(peer);
    a.ldx(Size::W, R3, R6, SKB_IFINDEX);
    a.alui(LSH, R2, 32);
    a.alu(OR, R2, R3);
    a.stx(Size::DW, R10, S_KEY, R2);
    if access == Access::Direct {
        load_bytes(a, off, HDR, S_HDR, bad);
    }
    a.call(KTIME_GET_NS);
    a.alui(RSH, R0, 20);
    a.zext32(R0);
    a.stx(Size::DW, R10, S_NOW, R0);
    // r9: its ring.
    a.ld_map_fd(R1, MAP_BU_RX);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(S_KEY));
    a.call(MAP_LOOKUP_ELEM);
    a.jmpi(JEQ, R0, 0, bad);
    a.mov(R9, R0);
    follow(a, bad);
    const PREV: (i16, i16, i16) = (S_PREV, S_PLEN, S_PMETA);
    const NEXT: (i16, i16, i16) = (S_NEXT, S_NLEN, S_NMETA);
    let no_prev = a.label();
    let behind = a.label();
    let alone = a.label();
    a.jmpi(JEQ, R8, 0, no_prev);
    claim(a, -1, false, PREV, no_prev);
    let in_order = a.label();
    let own = a.label();
    a.jmpi(JNE, R7, 0, own);
    // A rest that came alone: the first piece is far larger than the room in
    // front of it. Made there, the kernel gives the packet a buffer of 4096
    // bytes, and the decoder behind one of 8192: so at the end, as below.
    park(a, off, bad);
    a.ja(behind);
    a.bind(own);
    claim(a, 1, true, NEXT, in_order);
    // Both its pieces find their other (this packet came late): the later
    // frame leaves as a copy, back into this device; then the earlier one,
    // from the ring.
    park(a, off, bad);
    // The last ring lookup is done. Keep this bundle's TOS in r9:
    // frame_header writes the later frame's TOS into S_HDR, including
    // any CE from its rest. The earlier frame never used that rest.
    a.ldx(Size::B, R9, R10, S_HDR + 1);
    whole_with_next(a, off, bad);
    a.stx(Size::B, R10, S_HDR + 1, R9);
    // (The packet was counted as it came: this frame shall not be.)
    if counted {
        limit::counted(a, true);
    }
    a.mov(R1, R6);
    a.ldx(Size::W, R2, R6, SKB_IFINDEX);
    a.movi(R3, BPF_F_INGRESS);
    a.call(CLONE_REDIRECT);
    if counted {
        limit::counted(a, false);
    }
    tally(a, TALLY_WHOLE);
    a.bind(behind);
    a.ldx(Size::DW, R2, R10, S_PLEN);
    a.alu(ADD, R2, R8);
    a.alui(ADD, R2, off + IP);
    tail(a, bad);
    a.movi(R2, off + IP);
    store_piece(a, S_PREV, i32::from(rx::DATA), S_PLEN, bad);
    a.ldx(Size::DW, R2, R10, S_PLEN);
    a.alui(ADD, R2, off + IP);
    a.mov(R4, R8);
    within(a, R4, 1, BUF, bad);
    a.mov(R1, R6);
    a.ldx(Size::DW, R3, R10, S_OWN);
    a.alui(ADD, R3, i32::from(rx::DATA));
    a.movi(R5, 0);
    a.call(SKB_STORE_BYTES);
    a.jmpi(JNE, R0, 0, bad);
    let earlier = a.label();
    a.ja(earlier);
    // The way of nearly every packet: its first piece waits, its rest ends
    // the frame before, whose first piece goes in front of it.
    a.bind(in_order);
    keep(a, off, false, count, bad);
    let same = a.label();
    a.ldx(Size::DW, R2, R10, S_PLEN);
    within(a, R2, 1, BUF, bad);
    a.alu(SUB, R2, R7);
    a.alui(ADD, R2, -HEADER);
    a.jmpi(JEQ, R2, 0, same);
    room(a, bad);
    a.bind(same);
    a.movi(R2, off + IP);
    store_piece(a, S_PREV, i32::from(rx::DATA), S_PLEN, bad);
    a.bind(earlier);
    a.ldx(Size::DW, R2, R10, S_PLEN);
    a.alu(ADD, R2, R8);
    a.alui(ADD, R2, IP);
    a.ldx(Size::DW, R3, R10, S_PMETA);
    a.ldx(Size::B, R4, R10, S_HDR + 1);
    frame_header(a, off, bad);
    tally(a, TALLY_WHOLE);
    a.ja(next);
    // No first piece for its rest (or it has none).
    a.bind(no_prev);
    a.jmpi(JEQ, R7, 0, alone);
    let wait = a.label();
    let late = a.label();
    claim(a, 1, true, NEXT, wait);
    a.jmpi(JEQ, R8, 0, late);
    keep(a, off, true, count, bad);
    a.bind(late);
    whole_with_next(a, off, bad);
    tally(a, TALLY_WHOLE);
    a.ja(next);
    a.bind(wait);
    keep(a, off, false, count, bad);
    a.jmpi(JEQ, R8, 0, drop);
    a.bind(alone);
    keep(a, off, true, count, bad);
    a.ja(drop);
    a.bind(bad);
    if count {
        super::hookgen::count(a, Count::Undecodable);
    }
    a.ja(drop);
}

// --- The devices of the timer ---------------------------------------------

/// The timer the daemon put in place ([`set`]).
static HOLD: std::sync::RwLock<Option<BundleHold>> = std::sync::RwLock::new(None);

/// Turns the timer on (or off: `None`) for the programs the reconciles make
/// from now on ([`crate::reconcile::Actual`] reads it).
pub fn set(hold: Option<BundleHold>) {
    *HOLD.write().unwrap_or_else(PoisonError::into_inner) = hold;
}

/// The timer, where the daemon put it in place.
pub fn current() -> Option<BundleHold> {
    *HOLD.read().unwrap_or_else(PoisonError::into_inner)
}

/// The fq of [`SEND_DEVICE`]: one packet per device and peer waits there.
fn timer_fq() -> super::shape::FqOptions {
    super::win::hold_fq()
}

/// The name of the filter of [`back_program`] on [`BACK_DEVICE`]: the hash
/// of its code and the start of this process, whose maps it uses (one a
/// daemon before left uses those of that one: it is replaced).
fn back_name(to: u32) -> String {
    static RUN: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    let run = RUN.get_or_init(|| {
        let random = std::collections::hash_map::RandomState::new();
        u32::try_from(random.build_hasher().finish() & 0xffff_ffff).unwrap_or(0)
    });
    let mut hash: u32 = 0x811c_9dc5;
    for insn in back_program(to).into_iter().flatten() {
        for byte in insn.bytes() {
            hash = (hash ^ u32::from(byte)).wrapping_mul(0x0100_0193);
        }
    }
    format!("wl-rest-{hash:08x}{run:08x}")
}

/// Puts the devices of the timer in place: the veth pair, its fq on
/// [`SEND_DEVICE`], [`back_program`] on the ingress of [`BACK_DEVICE`]; the
/// index of [`SEND_DEVICE`], and whether the pair was made. Why not where it
/// cannot be.
pub async fn ensure(net: &Netlink) -> Result<(u32, bool), String> {
    let mac = [0x02, 0x77, 0x6c, 0x72, 0x73, 0x74];
    let pair = detour::ensure_pair(net, (SEND_DEVICE, BACK_DEVICE), ALIAS, mac).await?;
    detour::up(net, [&pair.back, &pair.send]).await?;
    let to = pair.send.index;
    let state = net.shape_state().await;
    if let Some(e) = &state.error {
        return Err(format!("{SEND_DEVICE}: its qdisc could not be read: {e}"));
    }
    let ours = state
        .roots
        .get(&to)
        .is_some_and(|r| r.owner() == Owner::Fq && r.fq == Some(timer_fq()));
    if !ours {
        net.set_fq(to, timer_fq())
            .await
            .map_err(|e| format!("{SEND_DEVICE}: {e}"))?;
    }
    detour::put_program(net, &pair.back, back_name(to), || load_back(to)).await?;
    Ok((to, pair.made))
}

/// [`back_program`] loaded, with the maps of this process.
fn load_back(to: u32) -> Result<std::os::fd::OwnedFd, String> {
    use std::os::fd::AsRawFd as _;
    let maps = kernel_maps()?;
    let mut insns = back_program(to)?;
    set_maps(&mut insns, &[(MAP_BU_TX, maps.tx.fd().as_raw_fd())])?;
    load(&insns, "wl_rest")
}

/// Removes the devices of the timer (`wanderland --cleanup`, the stop of a
/// run): true where they went.
pub async fn remove(net: &Netlink) -> Result<bool, String> {
    detour::remove_pair(net, SEND_DEVICE).await
}

// --- The switch -----------------------------------------------------------

/// Whether [`ENV`] turns the bundling off (`0`); why not where it is
/// neither 1 nor 0.
pub fn off_of(value: Option<&str>) -> Result<bool, String> {
    match value.map(str::trim) {
        None | Some("" | "1") => Ok(false),
        Some("0") => Ok(true),
        Some(v) => Err(format!("{ENV}={v} is neither 1 nor 0")),
    }
}

/// The longest wait of a rest as [`HOLD_ENV`] says it (µs; ns here), at
/// most [`HOLD_NS`]; why not where it is no such number.
pub fn hold_of(value: Option<&str>) -> Result<u32, String> {
    let Some(v) = value.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(HOLD_NS);
    };
    v.parse::<u32>()
        .ok()
        .and_then(|us| us.checked_mul(1000))
        .filter(|ns| *ns <= HOLD_NS)
        .ok_or_else(|| format!("{HOLD_ENV}={v} is no number of µs from 0 to 1000"))
}

/// The switches as the start read them ([`start`]): off, the longest wait
/// (ns).
static SWITCH: std::sync::OnceLock<(bool, u32)> = std::sync::OnceLock::new();

/// Reads the switches at the start of the daemon: what [`ENV`] and
/// [`HOLD_ENV`] say; one that says nothing it can read leaves the bundling
/// on, the wait as it is.
pub fn start(off: Option<&str>, hold: Option<&str>) -> (Result<bool, String>, Result<u32, String>) {
    let (off, hold) = (off_of(off), hold_of(hold));
    let _ = SWITCH.set((
        *off.as_ref().unwrap_or(&false),
        *hold.as_ref().unwrap_or(&HOLD_NS),
    ));
    (off, hold)
}

/// The bundling is off on this box ([`ENV`]).
pub fn off() -> bool {
    SWITCH.get().is_some_and(|s| s.0)
}

/// The longest wait of a rest on this box (ns, [`HOLD_ENV`]).
pub fn hold_ns() -> u32 {
    SWITCH.get().map_or(HOLD_NS, |s| s.1)
}

/// What a path of `pmtu` bytes carries inside WireGuard for the bundling
/// (the inner packet, [`crate::relay::leg_mtu`]'s `inner`): `None` where it
/// is too small for two pieces per frame, or large enough for every frame.
/// Whole steps of WireGuard's padding: it pads up to the MTU of the route to
/// the peer, which has none here (with one the kernel would fragment the
/// frames before they are cut), so a packet of 1432 bytes would leave as one
/// of 1440 (a path of 1492 carries 1432).
pub fn room_of(inner: u16) -> Option<u16> {
    (ROOM_MIN..=ROOM_MAX)
        .contains(&inner)
        .then_some(inner & !(crate::mtu::WIREGUARD_PADDING_MULTIPLE - 1))
        .filter(|room| *room >= ROOM_MIN)
}

// --- The maps -------------------------------------------------------------

/// What the sender counted for one device and peer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TxStats {
    /// Frames cut.
    pub frames: u64,
    /// Rests that left with the next frame.
    pub joined: u64,
    /// Rests that left at once in a packet of their own.
    pub alone: u64,
    /// Rests the timer sent.
    pub late: u64,
    /// How long the rests waited (those of `joined` and `late`), summed and
    /// the longest (ns).
    pub held_ns: u64,
    pub held_max_ns: u64,
    /// Frames cut on their own because another CPU had the lock (in
    /// `frames`, their rests in `alone`).
    pub apart: u64,
    /// How often the packet of the timer came round.
    pub turns: u64,
}

impl TxStats {
    /// From the bytes of a value of [`TX_MAP`].
    fn from_value(v: &[u8]) -> Self {
        let at = |off: i16| {
            usize::try_from(off)
                .ok()
                .and_then(|o| v.get(o..o + 8))
                .and_then(|b| b.try_into().ok())
                .map_or(0, u64::from_ne_bytes)
        };
        let apart = at(tx::BUSY);
        Self {
            frames: at(tx::FRAMES).saturating_add(apart),
            joined: at(tx::JOINED),
            alone: at(tx::ALONE).saturating_add(apart),
            late: at(tx::LATE),
            held_ns: at(tx::HELD_NS),
            held_max_ns: at(tx::HELD_MAX),
            apart,
            turns: at(tx::TURNS),
        }
    }

    /// Both together (the devices of one tunnel).
    pub fn plus(self, o: Self) -> Self {
        Self {
            frames: self.frames.saturating_add(o.frames),
            joined: self.joined.saturating_add(o.joined),
            alone: self.alone.saturating_add(o.alone),
            late: self.late.saturating_add(o.late),
            held_ns: self.held_ns.saturating_add(o.held_ns),
            held_max_ns: self.held_max_ns.max(o.held_max_ns),
            apart: self.apart.saturating_add(o.apart),
            turns: self.turns.saturating_add(o.turns),
        }
    }
}

/// The descriptors of the maps, for [`super::hookgen::load`].
#[derive(Debug, Clone, Copy)]
pub struct BundleFds<'a> {
    pub tx: std::os::fd::BorrowedFd<'a>,
    pub rx: std::os::fd::BorrowedFd<'a>,
    pub flow: std::os::fd::BorrowedFd<'a>,
    pub ease: std::os::fd::BorrowedFd<'a>,
    pub cut: std::os::fd::BorrowedFd<'a>,
}

/// A device's index and a peer's inner address.
type Place = (u32, Ipv4Addr);

/// The maps of the bundling of this process (never pinned): the two outer
/// ones, and the inner map of each device and peer the programs use.
#[derive(Debug)]
pub struct BundleMaps {
    tx: Map,
    rx: Map,
    flow: Map,
    ease: Map,
    cut: Map,
    inner: Mutex<std::collections::BTreeMap<(Direction, Place), Map>>,
}

fn key_of((index, peer): Place) -> [u8; KEY_LEN as usize] {
    let mut key = [0; KEY_LEN as usize];
    key[..4].copy_from_slice(&index.to_ne_bytes());
    key[4..].copy_from_slice(&peer.octets());
    key
}

fn tx_inner() -> Result<Map, String> {
    Map::array(TX_MAP, TX_VALUE, 1)
}

fn rx_inner() -> Result<Map, String> {
    Map::array(RX_MAP, RX_VALUE, RX_SLOTS)
}

impl BundleMaps {
    pub fn create() -> Result<Self, String> {
        Ok(Self {
            tx: Map::hash_of_maps(TX_MAP, KEY_LEN, &tx_inner()?, MAPS_MAX)?,
            rx: Map::hash_of_maps(RX_MAP, KEY_LEN, &rx_inner()?, MAPS_MAX)?,
            flow: Map::array(FLOW_MAP, 8, u32::try_from(FLOWS + 1).unwrap_or_default())?,
            ease: Map::hash(EASE_MAP, 4, 8, MAPS_MAX)?,
            cut: Map::percpu_array(CUT_MAP, BUF as u32, 1)?,
            inner: Mutex::new(std::collections::BTreeMap::new()),
        })
    }

    pub fn fds(&self) -> BundleFds<'_> {
        BundleFds {
            tx: self.tx.fd(),
            rx: self.rx.fd(),
            flow: self.flow.fd(),
            ease: self.ease.fd(),
            cut: self.cut.fd(),
        }
    }

    fn outer(&self, direction: Direction) -> &Map {
        match direction {
            Direction::Egress => &self.tx,
            Direction::Ingress => &self.rx,
        }
    }

    /// Room for the packets of device `index` in `direction` to or from
    /// `peers`, before the program that uses it is in place: what is there
    /// stays, what is of other peers goes.
    pub fn prepare(
        &self,
        index: u32,
        direction: Direction,
        peers: &BTreeSet<Ipv4Addr>,
    ) -> Result<(), String> {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let outer = self.outer(direction);
        inner.retain(|(d, (i, peer)), _| {
            let keep = *d != direction || *i != index || peers.contains(peer);
            if !keep {
                let _ = outer.delete(&key_of((index, *peer)));
            }
            keep
        });
        for peer in peers {
            let place = (index, *peer);
            if inner.contains_key(&(direction, place)) {
                continue;
            }
            let map = match direction {
                Direction::Egress => {
                    // The epoch and the first sequence number: random.
                    let map = tx_inner()?;
                    let random = std::collections::hash_map::RandomState::new()
                        .build_hasher()
                        .finish()
                        .to_ne_bytes();
                    let mut v = vec![0u8; TX_VALUE as usize];
                    let at = usize::try_from(tx::EPOCH).unwrap_or(0);
                    v[at] = random[0] & !(APART as u8);
                    let at = usize::try_from(tx::SEQ).unwrap_or(0);
                    v[at..at + 2].copy_from_slice(&random[1..3]);
                    map.update(&0u32.to_ne_bytes(), &v)?;
                    map
                }
                Direction::Ingress => rx_inner()?,
            };
            let key = key_of(place);
            if !outer.insert_map(&key, &map)? {
                // (None of this process: it would be in `inner`.)
                let _ = outer.delete(&key);
                outer.insert_map(&key, &map)?;
            }
            inner.insert((direction, place), map);
        }
        Ok(())
    }

    /// The room of the devices not in `keep` goes.
    pub fn prune(&self, keep: &BTreeSet<u32>) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.retain(|(d, place), _| {
            let stays = keep.contains(&place.0);
            if !stays {
                let _ = self.outer(*d).delete(&key_of(*place));
            }
            stays
        });
    }

    /// What came from `peer`, on all its devices.
    pub fn arrived(&self, peer: Ipv4Addr) -> Arrived {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let key = u32::try_from(TALLY).unwrap_or_default().to_ne_bytes();
        let mut out = Arrived::default();
        for ((direction, place), map) in inner.iter() {
            if *direction != Direction::Ingress || place.1 != peer {
                continue;
            }
            let Ok(Some(v)) = map.lookup(&key) else {
                continue;
            };
            let at = |off: i16| {
                usize::try_from(off)
                    .ok()
                    .and_then(|o| v.get(o..o + 8))
                    .and_then(|b| b.try_into().ok())
                    .map_or(0, u64::from_ne_bytes)
            };
            out.whole = out.whole.wrapping_add(at(TALLY_WHOLE));
            out.lost = out.lost.wrapping_add(at(TALLY_LOST));
            out.came = out.came.wrapping_add(at(TALLY_CAME));
            out.sent = out.sent.wrapping_add(at(TALLY_SENT));
            out.behind = out.behind.wrapping_add(at(TALLY_BEHIND));
            out.farthest = out.farthest.max(at(TALLY_FARTHEST));
        }
        out
    }

    /// Every rest to `peer` goes on its own for `keep` from now on; with
    /// `None` they are bundled again.
    pub fn ease(&self, peer: Ipv4Addr, keep: Option<std::time::Duration>) -> Result<(), String> {
        match keep {
            Some(keep) => {
                let keep = u64::try_from(keep.as_nanos()).unwrap_or(u64::MAX);
                let until = super::netlink_tc::monotonic_ns().saturating_add(keep);
                self.ease.update(&peer.octets(), &until.to_ne_bytes())
            }
            None => {
                // (None there: nothing to do.)
                let _ = self.ease.delete(&peer.octets());
                Ok(())
            }
        }
    }

    /// Whether every rest to `peer` goes on its own for now.
    pub fn eased(&self, peer: Ipv4Addr) -> bool {
        self.ease
            .lookup(&peer.octets())
            .ok()
            .flatten()
            .and_then(|v| v.try_into().ok())
            .is_some_and(|v| u64::from_ne_bytes(v) > super::netlink_tc::monotonic_ns())
    }

    /// What was counted towards `peer` on device `index`.
    pub fn stats(&self, index: u32, peer: Ipv4Addr) -> Option<TxStats> {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let map = inner.get(&(Direction::Egress, (index, peer)))?;
        let v = map.lookup(&0u32.to_ne_bytes()).ok()??;
        Some(TxStats::from_value(&v))
    }
}

/// The maps of this process, where a program that uses them was loaded.
static MAPS: Mutex<Option<Arc<BundleMaps>>> = Mutex::new(None);

/// The maps of this process: made by the first call (again after one that
/// failed), kept until it ends.
pub fn kernel_maps() -> Result<Arc<BundleMaps>, String> {
    let mut maps = MAPS.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(m) = &*maps {
        return Ok(Arc::clone(m));
    }
    let m = Arc::new(BundleMaps::create()?);
    *maps = Some(Arc::clone(&m));
    Ok(m)
}

/// The maps of this process where there are any.
pub fn made_maps() -> Option<Arc<BundleMaps>> {
    MAPS.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
        .map(Arc::clone)
}

// --- A line far over its rate -------------------------------------------------

/// What a receiver counted of one peer ([`BundleMaps::arrived`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Arrived {
    /// Frames put together.
    pub whole: u64,
    /// Pieces whose other never came.
    pub lost: u64,
    /// Bundles that came.
    pub came: u64,
    /// Those and the ones lost on the way, by their sequence numbers.
    pub sent: u64,
    /// Bundles that came after a later one, and the most packets one was
    /// behind.
    pub behind: u64,
    pub farthest: u64,
}

impl Arrived {
    /// Bundles lost on the way (one still to come counts until it is here).
    pub fn missing(&self) -> u64 {
        self.sent.saturating_sub(self.came)
    }
}

/// How long a [`LossNote`] holds at the sender; the receiver says it again
/// every [`EASE_AGAIN`] while it holds.
pub const EASE_KEEP: std::time::Duration = std::time::Duration::from_secs(3);
pub const EASE_AGAIN: std::time::Duration = std::time::Duration::from_secs(1);
/// How often the receiver looks at its counters.
pub const JUDGE_EVERY: std::time::Duration = std::time::Duration::from_millis(250);
/// The looks of a window, whose counts are judged together.
const WINDOW: u32 = 4;
/// The looks left out after the other way began: what is still under way.
const SETTLE: u32 = 2;
/// The frames and pieces of a window that tell something.
const WINDOW_LEAST: u64 = 100;
/// Pieces lost per 100 frames put together: above the first the other way
/// is worth a try (a line that gets some 5 % more than it carries), below
/// the second the rests are bundled without one.
const LOSSY: u64 = 25;
const CALM: u64 = 12;
/// How much better (percent) the other way has to be to stay.
const BETTER: u64 = 4;
/// The windows (about a second each) before the other way is tried again:
/// few at first, where the first try may have been wrong, twice as many each
/// time it was no better, at most the second.
const TRY_FIRST: u32 = 5;
const TRY_MOST: u32 = 40;

/// Finds out, where many pieces of a peer's bundles are lost, which way
/// brings more of its frames: bundled, or every rest on its own. That
/// depends on the queue that overflows (counted in bytes it drops the small
/// packets least, counted in packets as often as the large ones) and on how
/// far, so both are tried for a second, and the better one stays for a
/// while.
#[derive(Debug, Clone, Copy, Default)]
pub struct Judge {
    /// The counters at the last look.
    last: Option<Arrived>,
    /// What came in this window so far, and its looks.
    whole: u64,
    lost: u64,
    looks: u32,
    /// Looks still left out.
    skip: u32,
    /// Every rest goes on its own.
    alone: bool,
    /// The window before lost much already: only then this one tells what
    /// the way brings. (In the first one the queue of the line was still
    /// filling, and nearly everything arrived.)
    lossy: bool,
    /// The frames of a window the way before, while the other is tried.
    trial: Option<u64>,
    /// The windows until the next try, and those between the last two.
    wait: u32,
    gap: u32,
}

impl Judge {
    /// Looks at the counters `now` (every [`JUDGE_EVERY`]): whether every
    /// rest shall go on its own.
    pub fn look(&mut self, now: Arrived) -> bool {
        // (Counters that went back: made anew.)
        let last = self
            .last
            .replace(now)
            .filter(|l| l.whole <= now.whole && l.lost <= now.lost)
            .unwrap_or(now);
        if self.skip > 0 {
            self.skip -= 1;
            return self.alone;
        }
        self.whole += now.whole - last.whole;
        self.lost += now.lost - last.lost;
        self.looks += 1;
        if self.looks < WINDOW {
            return self.alone;
        }
        let (whole, lost) = (self.whole, self.lost);
        (self.whole, self.lost, self.looks) = (0, 0, 0);
        self.wait = self.wait.saturating_sub(1);
        let per_100 = |n: u64| lost.saturating_mul(100) > whole.saturating_mul(n);
        if whole.saturating_add(lost) < WINDOW_LEAST || !per_100(CALM) {
            // Little comes, or nearly all of it: bundled.
            *self = Self {
                last: self.last,
                skip: if self.alone { SETTLE } else { 0 },
                ..Self::default()
            };
        } else if let Some(before) = self.trial.take() {
            // The other way ran for a window: it stays where it is better.
            self.gap = if whole.saturating_mul(100) <= before.saturating_mul(100 + BETTER) {
                self.turn();
                (self.gap * 2).clamp(TRY_FIRST, TRY_MOST)
            } else {
                TRY_FIRST
            };
            self.wait = self.gap;
        } else if per_100(LOSSY) {
            if self.lossy && self.wait == 0 {
                self.trial = Some(whole);
                self.turn();
            }
            self.lossy = true;
        } else {
            self.lossy = false;
        }
        self.alone
    }

    /// The other way from now on.
    fn turn(&mut self) {
        self.alone = !self.alone;
        self.skip = SETTLE;
    }
}

/// What a receiver tells the sender of its bundles, sealed like the
/// messages of the table of the compression ([`ctable::Message`], whose
/// first byte is another: a version that does not know this one drops it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LossNote {
    /// More frames arrive with every rest on its own: so for
    /// [`EASE_KEEP`].
    pub alone: bool,
}

/// The first byte of a [`LossNote`].
const NOTE: u8 = 0x42;

impl LossNote {
    pub fn encode(self) -> Vec<u8> {
        vec![NOTE, u8::from(self.alone)]
    }

    /// The note in `b`; `None` for anything else.
    pub fn decode(b: &[u8]) -> Option<Self> {
        match b {
            [NOTE, alone @ 0..=1] => Some(Self { alone: *alone == 1 }),
            _ => None,
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// The receiver tries the other way where much is lost and keeps the
    /// better one: on a line whose queue drops the small packets least
    /// every rest on its own, on one that drops all alike bundled; where
    /// little is lost, or little comes, it tries nothing.
    #[test]
    fn the_receiver_keeps_the_way_that_brings_more() {
        // What comes per look, bundled and on their own.
        type Line = [(u64, u64); 2];
        const BYTES: Line = [(1500, 900), (1750, 1100)];
        const PACKETS: Line = [(1500, 900), (900, 1300)];
        const GOOD: Line = [(2000, 100), (2000, 100)];
        const FULL: Line = [(2000, 500), (2000, 300)];
        let run = |judge: &mut Judge, at: &mut Arrived, line: Line, looks: u32| -> u32 {
            let mut alone = 0;
            for _ in 0..looks {
                let now = judge.look(*at);
                let (whole, lost) = line[usize::from(now)];
                at.whole += whole;
                at.lost += lost;
                alone += u32::from(now);
            }
            alone
        };
        let fresh = || {
            (
                Judge::default(),
                Arrived {
                    whole: 5000,
                    lost: 70,
                    ..Arrived::default()
                },
            )
        };
        let (mut j, mut at) = fresh();
        assert_eq!(run(&mut j, &mut at, GOOD, 400), 0, "nothing to try");
        // (A try of the other way: a window and what settles before it.)
        let once = WINDOW + SETTLE;
        let alone = run(&mut j, &mut at, BYTES, 400);
        assert!(j.alone, "kept");
        // (After 5, 10, 20 and 40 windows: not more than 5 in 100.)
        let tries = 5;
        assert!(
            alone >= 400 - 2 * WINDOW - tries * 2 * once,
            "{alone} of 400"
        );
        // The line recovers: bundled again at once.
        assert!(run(&mut j, &mut at, GOOD, 400) <= once);
        assert!(!j.alone);
        let (mut j, mut at) = fresh();
        let alone = run(&mut j, &mut at, PACKETS, 400);
        assert!(!j.alone || j.trial.is_some());
        assert!((1..=tries * 2 * once).contains(&alone), "{alone} of 400");
        // Below what is worth a try.
        let (mut j, mut at) = fresh();
        assert_eq!(run(&mut j, &mut at, [(2000, 400); 2], 400), 0);
        // No better: back.
        let (mut j, mut at) = fresh();
        run(&mut j, &mut at, FULL, 3);
        assert!(run(&mut j, &mut at, [(1500, 900), (1520, 900)], 400) <= tries * 2 * once);
        // The load begins: while the queue of the line fills nearly all
        // arrives, so that window brought more than the way does.
        let (mut j, mut at) = fresh();
        run(&mut j, &mut at, GOOD, 100 * WINDOW - 1);
        run(&mut j, &mut at, [(2900, 100); 2], 1);
        run(&mut j, &mut at, BYTES, 3 * WINDOW + SETTLE);
        assert!(j.alone && j.trial.is_none(), "the first try counts: {j:?}");
        // Hardly anything comes any more; counters made anew.
        let (mut j, mut at) = fresh();
        run(&mut j, &mut at, BYTES, 60);
        assert!(j.alone);
        assert!(run(&mut j, &mut at, [(2, 3); 2], 400) <= once);
        assert!(!j.alone);
        assert!(!j.look(Arrived::default()));
    }

    #[test]
    fn the_note_of_the_loss_comes_back_and_nothing_else_does() {
        for alone in [false, true] {
            let note = LossNote { alone };
            assert_eq!(LossNote::decode(&note.encode()), Some(note));
            assert_eq!(ctable::Message::decode(&note.encode()), None);
        }
        for other in [&[][..], &[NOTE], &[NOTE, 2], &[NOTE, 1, 0], &[1, 1]] {
            assert_eq!(LossNote::decode(other), None);
        }
    }

    /// What a full frame costs on a path of 1500 bytes over IPv4: 16 of
    /// them in 17 packets.
    #[test]
    fn sixteen_full_frames_go_in_seventeen_packets() {
        // A frame of 1500 bytes by the table, without its IP header; the
        // room for pieces in an inner packet of 1440.
        let (body, pieces) = (2 + 1500, 1440 - HDR);
        assert_eq!(pieces, 1416);
        let most = 2 * pieces - (LEN_MAX - IP);
        let (mut rest, mut joined) = (0, 0);
        loop {
            rest = body - (pieces - rest);
            if rest > most {
                break;
            }
            joined += 1;
        }
        // The last rest leaves alone.
        assert_eq!((joined + 1, rest), (16, 1376));
        let data = 16 * 1472;
        let wire = 16 * 1500 + (rest + HDR + 15) / 16 * 16 + 60;
        assert_eq!(data * 1000 / wire, 924);
        // Split on its own, each frame costs 1500 + 204 bytes.
        assert_eq!(1472 * 1000 / (1500 + 204), 863);
    }

    #[test]
    fn the_layouts_fit() {
        assert_eq!(i32::from(tx::B) + BUF, TX_VALUE as i32);
        assert_eq!(i32::from(rx::DATA) + BUF, RX_VALUE as i32);
        const { assert!(HEADS & (HEADS - 1) == 0 && RESTS & (RESTS - 1) == 0) };
        // 194 slots of 1552 bytes: 301 KB per device and peer.
        assert_eq!((RX_SLOTS, RX_SLOTS * RX_VALUE), (194, 301_088));
        // Enough frames count for a sender that its timer wakes every
        // 15.6 ms.
        const { assert!(RUN_MOST - 15_600_000 / GAP_MAX_NS >= RUN) };
        const { assert!(FLOWS & (FLOWS - 1) == 0) };
        const { assert!(ROOM_MAX as i32 - HDR <= BUF) };
        // Two pieces carry a full frame on the smallest path taken.
        const { assert!(2 * (ROOM_MIN as i32 - HDR) > LEN_MAX - IP) };
        assert_eq!(room_of(1440), Some(1440));
        // (Paths of 1492 over IPv4, of 1500 over IPv6.)
        assert_eq!((room_of(1432), room_of(1420)), (Some(1424), Some(1408)));
        assert_eq!((room_of(1552), room_of(ROOM_MIN)), (Some(1552), None));
        assert_eq!((room_of(1000), room_of(1554)), (None, None));
    }

    #[test]
    fn the_switches() {
        assert_eq!(off_of(None), Ok(false));
        assert_eq!(off_of(Some("1")), Ok(false));
        assert_eq!(off_of(Some(" 0 ")), Ok(true));
        assert!(off_of(Some("no")).is_err());
        assert_eq!(hold_of(None), Ok(HOLD_NS));
        assert_eq!(hold_of(Some("0")), Ok(0));
        assert_eq!(hold_of(Some("500")), Ok(500_000));
        assert!(hold_of(Some("1001")).is_err() && hold_of(Some("x")).is_err());
    }

    /// The tests that need a real kernel (see those of
    /// [`crate::sys::frag`]): packets through the blocks on veth pairs.
    #[allow(unsafe_code)]
    pub(in crate::sys) mod in_kernel {
        use std::collections::BTreeMap;
        use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};

        use super::super::*;
        use crate::sys::bpf::restricted_async;
        use crate::sys::hook::{BundlePeer, HookSpec};
        use crate::sys::tc::TcOps as _;
        use crate::sys::{LinkUpdate, NetOps as _};

        const SRC: [u8; 4] = [10, 99, 0, 1];
        const DST: [u8; 4] = [10, 99, 0, 2];
        const PORT: u16 = 51823;
        /// The slot of the count of what arrives.
        const CAME: u8 = 90;

        /// A line past the capture of the test's output.
        macro_rules! say {
            ($($arg:tt)*) => {{
                use std::io::Write as _;
                let _ = writeln!(std::io::stderr(), "bundle: {}", format!($($arg)*));
            }};
        }

        fn sum(h: &[u8]) -> u16 {
            let mut s: u32 = h
                .chunks(2)
                .map(|c| u32::from(u16::from_be_bytes([c[0], c[1]])))
                .sum();
            while s > 0xffff {
                s = (s & 0xffff) + (s >> 16);
            }
            !(s as u16)
        }

        /// A tunnel packet of `len` bytes (the IP packet, behind an
        /// Ethernet header to everybody), as the compression leaves it
        /// (`proto`), its content by `n`.
        fn packet(len: usize, proto: u8, n: u32) -> Vec<u8> {
            let mut f = vec![0xff; 6];
            f.extend_from_slice(&[2, 0, 0, 0, 0, 1, 8, 0]);
            let mut ip = vec![0x45, (n % 4) as u8 * 8 + 2];
            ip.extend_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
            ip.extend_from_slice(&[0, 0, 0, 0, 64, proto, 0, 0]);
            ip.extend_from_slice(&SRC);
            ip.extend_from_slice(&DST);
            let c = sum(&ip);
            ip[10..12].copy_from_slice(&c.to_be_bytes());
            let mut x = n.wrapping_mul(0x9e37_79b9) | 1;
            let mut body: Vec<u8> = (20..len)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 17;
                    x ^= x << 5;
                    (x >> 11) as u8
                })
                .collect();
            if proto == 17 {
                body[0..4].copy_from_slice(&[0xc0, 1, 0, 0]);
                body[2..4].copy_from_slice(&PORT.to_be_bytes());
                let udp = u16::try_from(len - 20).unwrap();
                body[4..6].copy_from_slice(&udp.to_be_bytes());
            } else {
                body[0] &= 0x3f;
            }
            f.extend_from_slice(&ip);
            f.extend_from_slice(&body);
            f
        }

        /// The packet without what the bundling does not keep: its ID (and
        /// the header checksum, right before).
        fn plain(f: &[u8]) -> Vec<u8> {
            assert_eq!(sum(&f[14..34]), 0, "header checksum");
            let mut f = f.to_vec();
            f[18..20].fill(0);
            f[24..26].fill(0);
            f
        }

        pub(in crate::sys) fn socket(index: u32) -> OwnedFd {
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
                    tv_usec: 60_000,
                };
                for (opt, value, len) in [
                    (
                        libc::SO_RCVTIMEO,
                        (&raw const tv).cast::<libc::c_void>(),
                        std::mem::size_of::<libc::timeval>(),
                    ),
                    (
                        libc::SO_RCVBUFFORCE,
                        (&raw const BUFFER).cast::<libc::c_void>(),
                        4,
                    ),
                ] {
                    libc::setsockopt(fd, libc::SOL_SOCKET, opt, value, len as u32);
                }
                OwnedFd::from_raw_fd(fd)
            }
        }
        static BUFFER: i32 = 32 << 20;

        pub(in crate::sys) fn send(fd: &OwnedFd, f: &[u8]) {
            // SAFETY: `f` lives for the call, with its length.
            let n = unsafe { libc::send(fd.as_raw_fd(), f.as_ptr().cast(), f.len(), 0) };
            assert_eq!(
                usize::try_from(n).ok(),
                Some(f.len()),
                "{}",
                std::io::Error::last_os_error()
            );
        }

        /// The packets of the tests that arrive on `fd` until none comes
        /// for its timeout.
        fn all(fd: &OwnedFd) -> Vec<Vec<u8>> {
            let mut out = Vec::new();
            loop {
                let mut buf = vec![0u8; 4096];
                // SAFETY: `buf` lives for the call, with its length.
                let n =
                    unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
                let Ok(n) = usize::try_from(n) else { break };
                buf.truncate(n);
                if buf.len() > 38 && buf[12..14] == [8, 0] && buf[26..34] == [SRC, DST].concat() {
                    out.push(buf);
                }
            }
            out
        }

        /// The same frames in the same order: else where they differ (which
        /// of `want` came, by their place).
        #[track_caller]
        fn same(got: &[Vec<u8>], want: &[Vec<u8>], what: &str) {
            if got != want {
                let places: Vec<String> = got
                    .iter()
                    .map(|g| {
                        want.iter()
                            .position(|w| w == g)
                            .map_or_else(|| format!("?{}", g.len()), |p| p.to_string())
                    })
                    .collect();
                panic!(
                    "{what}: {} of {}: {}",
                    got.len(),
                    want.len(),
                    places.join(" ")
                );
            }
        }

        fn is_bundle(f: &[u8]) -> bool {
            f[23] == PROTO && f[34] & 0xc0 == 0x40
        }

        /// One of the two packets of a frame cut on its own.
        fn is_apart(f: &[u8]) -> bool {
            is_bundle(f) && i32::from(f[35]) & APART != 0
        }

        /// The sequence number, the first piece and the rest of a bundle.
        fn pieces(f: &[u8]) -> (u16, Vec<u8>, Vec<u8>) {
            let r = usize::from(u16::from_be_bytes([f[36], f[37]]));
            let cut = f.len() - r;
            (
                u16::from_be_bytes([f[18], f[19]]),
                f[38..cut].to_vec(),
                f[cut..].to_vec(),
            )
        }

        /// The frames in `bundles` in plain Rust: each first piece with the
        /// rest of the next sequence number, in the order their second half
        /// came; what is no bundle as it is.
        fn reference(bundles: &[Vec<u8>]) -> Vec<Vec<u8>> {
            let mut heads: BTreeMap<(u8, u16), Vec<u8>> = BTreeMap::new();
            let mut rests: BTreeMap<(u8, u16), Vec<u8>> = BTreeMap::new();
            let mut out = Vec::new();
            for f in bundles {
                if !is_bundle(f) {
                    out.push(plain(f));
                    continue;
                }
                let (seq, head, rest) = pieces(f);
                let epoch = f[35];
                let proto = [17, 253, 254, 0][usize::from(f[34] >> 4 & 3)];
                let mut first = f[..34].to_vec();
                first[23] = proto;
                first.extend_from_slice(&head);
                let join = |first: &[u8], rest: &[u8]| {
                    let mut w = [first, rest].concat();
                    let len = u16::try_from(w.len() - 14).unwrap();
                    w[16..18].copy_from_slice(&len.to_be_bytes());
                    w[18..20].fill(0);
                    w[24..26].fill(0);
                    w
                };
                if !rest.is_empty() {
                    match heads.remove(&(epoch, seq.wrapping_sub(1))) {
                        Some(h) => out.push(join(&h, &rest)),
                        None => {
                            rests.insert((epoch, seq), rest);
                        }
                    }
                }
                if !head.is_empty() {
                    match rests.remove(&(epoch, seq.wrapping_add(1))) {
                        Some(r) => out.push(join(&first, &r)),
                        None => {
                            heads.insert((epoch, seq), first);
                        }
                    }
                }
            }
            out
        }

        /// The devices of the tests: the sender's program on `wlbua`, what
        /// it sends captured on `wlbub`; the receiver's on `wlbud` (a port
        /// of a bridge), fed through `wlbuc`, what it lets pass captured
        /// on `wlbuf`.
        struct Lab {
            net: Netlink,
            a: u32,
            d: u32,
            to: OwnedFd,
            bundles: OwnedFd,
            feed: OwnedFd,
            out: OwnedFd,
            links: Vec<u32>,
            /// See [`Lab::spare`].
            stalls: std::cell::Cell<usize>,
            /// The room for pieces that the sender's program gets
            /// ([`Lab::limited`]).
            room: std::cell::Cell<u16>,
        }

        /// A pause between two frames of 60 µs after which the rest of the
        /// first no longer waits (due after 250).
        const STALL: std::time::Duration = std::time::Duration::from_micros(200);

        impl Lab {
            async fn new(access: Access, hold: Option<u32>) -> Self {
                let net = Netlink::connect().unwrap();
                let _ = remove(&net).await;
                // (What a test that failed left.)
                for l in net.links().await.unwrap() {
                    if ["wlbua", "wlbuc", "wlbue", "wlbubr"].contains(&l.name.as_str()) {
                        let _ = net.delete_link(l.index).await;
                    }
                }
                for (a, b) in [("wlbua", "wlbub"), ("wlbuc", "wlbud"), ("wlbue", "wlbuf")] {
                    net.create_veth(a, b, [2, 0, 0, 0, 1, a.as_bytes()[4]])
                        .await
                        .unwrap();
                }
                let plain = crate::sys::BridgeOptions {
                    vlan_filtering: false,
                    vlan_stats: false,
                    ..crate::desired::BRIDGE_OPTIONS
                };
                net.create_bridge("wlbubr", &plain).await.unwrap();
                let links = net.links().await.unwrap();
                let index = |n: &str| links.iter().find(|l| l.name == n).unwrap().index;
                let bridge = index("wlbubr");
                for n in [
                    "wlbua", "wlbub", "wlbuc", "wlbud", "wlbue", "wlbuf", "wlbubr",
                ] {
                    let quiet = format!("/proc/sys/net/ipv6/conf/{n}/disable_ipv6");
                    let _ = std::fs::write(quiet, "1");
                    let up = LinkUpdate {
                        up: Some(true),
                        mtu: Some(1700),
                        master: ["wlbud", "wlbue"].contains(&n).then_some(Some(bridge)),
                        ..LinkUpdate::default()
                    };
                    net.update_link(index(n), &up).await.unwrap();
                }
                let (a, d) = (index("wlbua"), index("wlbud"));
                for i in [a, d] {
                    net.add_clsact(i).await.unwrap();
                }
                let hold = match hold {
                    Some(ns) => Some(BundleHold {
                        to: ensure(&net).await.unwrap().0,
                        ns,
                    }),
                    None => None,
                };
                let lab = Self {
                    to: socket(a),
                    bundles: socket(index("wlbub")),
                    feed: socket(index("wlbuc")),
                    out: socket(index("wlbuf")),
                    a,
                    d,
                    links: vec![a, index("wlbuc"), index("wlbue"), bridge],
                    stalls: std::cell::Cell::default(),
                    room: std::cell::Cell::new(1440),
                    net,
                };
                lab.sender(access, hold).await;
                lab.receiver(access).await;
                // (The bridge forwards at once: no STP.)
                let t = std::time::Instant::now();
                loop {
                    let p = packet(200, 253, 1);
                    send(&lab.feed, &p);
                    if !all(&lab.out).is_empty() {
                        break;
                    }
                    assert!(t.elapsed().as_secs() < 5, "the bridge forwards nothing");
                }
                lab
            }

            async fn sender(&self, access: Access, hold: Option<BundleHold>) {
                self.limited(access, hold, None).await;
            }

            /// The sender's program, with a send limit behind the bundling.
            async fn limited(
                &self,
                access: Access,
                hold: Option<BundleHold>,
                limit: Option<crate::sys::limit::Limit>,
            ) {
                let spec = HookSpec {
                    access,
                    count: true,
                    limit,
                    bundle: Some(Bundle {
                        l3: false,
                        peers: vec![BundlePeer {
                            inner: DST.into(),
                            port: PORT,
                            whole: 1440,
                            room: self.room.get(),
                        }],
                        hold,
                    }),
                    ..HookSpec::new(Direction::Egress)
                };
                self.net.set_hook(self.a, &spec).await.unwrap();
            }

            /// (With the count of what arrives, [`Lab::join`].)
            async fn receiver(&self, access: Access) {
                let spec = HookSpec {
                    access,
                    count: true,
                    limit: Some(limit::Limit {
                        l3: false,
                        peers: vec![limit::LimitPeer {
                            inner: SRC.into(),
                            slot: CAME,
                            over: limit::OVER_V4,
                        }],
                    }),
                    bundle: Some(Bundle {
                        l3: false,
                        peers: vec![BundlePeer {
                            inner: SRC.into(),
                            port: 0,
                            whole: 0,
                            room: 0,
                        }],
                        hold: None,
                    }),
                    ..HookSpec::new(Direction::Ingress)
                };
                self.net.set_hook(self.d, &spec).await.unwrap();
            }

            fn stats(&self) -> TxStats {
                made_maps().unwrap().stats(self.a, DST.into()).unwrap()
            }

            async fn count(&self, what: Count) -> u64 {
                let counts = self.net.hook_counts().await.unwrap();
                [self.a, self.d]
                    .iter()
                    .filter_map(|i| counts.get(&(*i, what)))
                    .sum()
            }

            /// `frames` through the sender, `gap` between them: the packets
            /// that left.
            fn cut(&self, frames: &[Vec<u8>], gap: std::time::Duration) -> Vec<Vec<u8>> {
                all(&self.bundles);
                let mut stalls = 0;
                for f in frames {
                    let t = std::time::Instant::now();
                    send(&self.to, f);
                    while t.elapsed() < gap {}
                    stalls += usize::from(t.elapsed() > STALL);
                }
                self.stalls.set(stalls);
                all(&self.bundles)
            }

            /// How many more rests may have left on their own in the last
            /// [`Lab::cut`]: each time the test itself stood still (a
            /// loaded computer, an emulated one), the rest that waited and
            /// those of a new run.
            fn spare(&self) -> usize {
                self.stalls.get() * (RUN as usize + 1)
            }

            /// `bundles` through the receiver: the frames it let pass. Each
            /// packet was counted once as it arrived, however many frames came
            /// of it and whatever way they took.
            fn join(&self, bundles: &[Vec<u8>]) -> Vec<Vec<u8>> {
                let came = || {
                    let maps = limit::made_limit_maps().unwrap();
                    maps.got(CAME).unwrap().iter().sum::<u64>()
                };
                all(&self.out);
                let before = came();
                for b in bundles {
                    send(&self.feed, b);
                }
                let out = all(&self.out).iter().map(|f| plain(f)).collect();
                assert_eq!(came() - before, bundles.len() as u64, "counted");
                out
            }

            async fn end(self) {
                for i in &self.links {
                    let _ = self.net.delete_link(*i).await;
                }
                let _ = remove(&self.net).await;
            }
        }

        /// Full frames in a row leave bundled, 16 in 17 packets once they
        /// run, none larger than the path; the first ones and a lone one at
        /// once in two; the last rest by the timer. Put together again
        /// (by the program as by the reference) they are what they were, in
        /// their order, also with small ones of their flow between them.
        #[test]
        #[ignore = "needs CAP_NET_ADMIN, CAP_NET_RAW and CAP_BPF"]
        fn frames_come_back_as_they_were() {
            for access in [Access::Helper, Access::Direct] {
                restricted_async(move || async move {
                    let gap = std::time::Duration::from_micros(60);
                    let lab = Lab::new(access, Some(HOLD_NS)).await;
                    // One that fits: as it is. One too large alone: two
                    // packets at once.
                    let fits = [packet(1440, 254, 1), packet(60, 253, 2)];
                    assert_eq!(lab.cut(&fits, gap), fits);
                    let one = [packet(1522, 254, 3)];
                    let two = lab.cut(&one, gap);
                    assert_eq!(
                        two.iter().map(Vec::len).collect::<Vec<_>>(),
                        [14 + 1440, 14 + 24 + 86]
                    );
                    assert_eq!(lab.join(&two), [plain(&one[0])]);
                    let s = lab.stats();
                    assert_eq!((s.frames, s.alone, s.joined, s.late), (1, 1, 0, 0));
                    // Every length around the limits, each alone: its rest
                    // comes in a packet of its own.
                    let each: Vec<Vec<u8>> = [1437..1447, 1497..1505, 1517..1527, 1549..1555]
                        .into_iter()
                        .flatten()
                        .map(|n| packet(n as usize, 254, n))
                        .collect();
                    let out = lab.cut(&each, std::time::Duration::from_millis(2));
                    let want: Vec<Vec<u8>> = each.iter().map(|f| plain(f)).collect();
                    assert_eq!(out.len(), 2 * each.len() - 4, "each alone");
                    same(&lab.join(&out), &want, "each alone");
                    // A run of them.
                    let many: Vec<Vec<u8>> = (0..256).map(|n| packet(1522, 254, n)).collect();
                    let out = lab.cut(&many, gap);
                    let s = lab.stats();
                    assert!(out.iter().all(|f| is_bundle(f) && f.len() <= 14 + 1440));
                    let want: Vec<Vec<u8>> = many.iter().map(|f| plain(f)).collect();
                    same(&reference(&out), &want, "the reference");
                    same(&lab.join(&out), &want, "the program");
                    let spare = lab.spare();
                    say!(
                        "{access:?}: 256 full frames in {} packets ({} pauses), {s:?}",
                        out.len(),
                        lab.stalls.get()
                    );
                    assert!(out.len() < 256 + 48 + spare, "{} packets", out.len());
                    assert_eq!(s.joined + s.late + s.alone, s.frames);
                    assert!(s.joined + spare as u64 > 200, "{s:?}");
                    assert!(s.joined > 0 && s.late >= 1, "{s:?}");
                    // Sizes mixed, one flow (by its hash).
                    let sizes = [1522, 80, 1522, 1554, 1441, 300, 1500, 1440, 46, 1522];
                    let mixed: Vec<Vec<u8>> = (0..400u32)
                        .map(|n| packet(sizes[n as usize % sizes.len()], 254, n))
                        .collect();
                    let out = lab.cut(&mixed, std::time::Duration::from_micros(20));
                    let want: Vec<Vec<u8>> = mixed.iter().map(|f| plain(f)).collect();
                    same(&reference(&out), &want, "mixed, the reference");
                    same(&lab.join(&out), &want, "mixed, the program");
                    // Two flows: each in its order, nothing of either lost.
                    let two: Vec<Vec<u8>> = (0..400u32)
                        .map(|n| packet(sizes[n as usize % 10], 253 + u8::from(n % 7 == 3), n))
                        .collect();
                    let got = lab.join(&lab.cut(&two, std::time::Duration::from_micros(20)));
                    for proto in [253, 254] {
                        let of = |all: &[Vec<u8>]| -> Vec<Vec<u8>> {
                            all.iter().filter(|f| f[23] == proto).cloned().collect()
                        };
                        let want: Vec<Vec<u8>> = two.iter().map(|f| plain(f)).collect();
                        same(&of(&got), &of(&want), "two flows");
                    }
                    // A plain one too large (TCP): never waits.
                    let tcp = [packet(1554, 17, 9)];
                    let out = lab.cut(&tcp, gap);
                    assert_eq!(out.len(), 2);
                    assert_eq!(lab.join(&out), [plain(&tcp[0])]);
                    for what in [Count::BundleFailed, Count::BundleLost, Count::Undecodable] {
                        assert_eq!(lab.count(what).await, 0, "{access:?}: {what:?}");
                    }
                    lab.end().await;
                });
            }
        }

        /// The packets with pieces may be smaller than what goes whole
        /// ([`BundlePeer::room`]): what fits the path leaves as it is, larger
        /// frames in packets of the smaller size, and all come back as they
        /// were, in their order.
        #[test]
        #[ignore = "needs CAP_NET_ADMIN, CAP_NET_RAW and CAP_BPF"]
        fn the_pieces_may_go_in_smaller_packets() {
            for access in [Access::Helper, Access::Direct] {
                restricted_async(move || async move {
                    let gap = std::time::Duration::from_micros(60);
                    let lab = Lab::new(access, Some(HOLD_NS)).await;
                    lab.room.set(1392);
                    let hold = BundleHold {
                        to: ensure(&lab.net).await.unwrap().0,
                        ns: HOLD_NS,
                    };
                    lab.sender(access, Some(hold)).await;
                    let fits: Vec<Vec<u8>> =
                        (1390..=1440).map(|n| packet(n as usize, 254, n)).collect();
                    assert_eq!(lab.cut(&fits, gap), fits);
                    let one = [packet(1522, 254, 3)];
                    let two = lab.cut(&one, gap);
                    assert_eq!(
                        two.iter().map(Vec::len).collect::<Vec<_>>(),
                        [14 + 1392, 14 + 24 + 134]
                    );
                    assert_eq!(lab.join(&two), [plain(&one[0])]);
                    // In a run nine of them go in ten packets.
                    let s = lab.stats();
                    let many: Vec<Vec<u8>> = (0..256).map(|n| packet(1522, 254, n)).collect();
                    let out = lab.cut(&many, gap);
                    let joined = lab.stats().joined - s.joined;
                    assert!(out.iter().all(|f| is_bundle(f) && f.len() <= 14 + 1392));
                    let want: Vec<Vec<u8>> = many.iter().map(|f| plain(f)).collect();
                    same(&reference(&out), &want, "the reference");
                    same(&lab.join(&out), &want, "the program");
                    let spare = lab.spare();
                    say!(
                        "{access:?}: 256 full frames in {} smaller packets, {joined} joined",
                        out.len()
                    );
                    assert!(out.len() < 256 + 64 + spare, "{} packets", out.len());
                    assert!(joined + spare as u64 > 180, "{joined}");
                    // Sizes mixed, one flow: also those between the two sizes,
                    // whole or behind a rest of their flow.
                    let sizes = [1522, 80, 1400, 1554, 1441, 300, 1500, 1440, 46, 1393];
                    let mixed: Vec<Vec<u8>> = (0..400u32)
                        .map(|n| packet(sizes[n as usize % sizes.len()], 254, n))
                        .collect();
                    let out = lab.cut(&mixed, std::time::Duration::from_micros(20));
                    let most = |f: &Vec<u8>| if is_bundle(f) { 1392 } else { 1440 };
                    assert!(out.iter().all(|f| f.len() <= 14 + most(f)));
                    let want: Vec<Vec<u8>> = mixed.iter().map(|f| plain(f)).collect();
                    same(&reference(&out), &want, "mixed, the reference");
                    same(&lab.join(&out), &want, "mixed, the program");
                    // A plain one that fits (TCP) goes whole.
                    let tcp = [packet(1440, 17, 9)];
                    assert_eq!(lab.cut(&tcp, gap), tcp);
                    for what in [Count::BundleFailed, Count::BundleLost, Count::Undecodable] {
                        assert_eq!(lab.count(what).await, 0, "{access:?}: {what:?}");
                    }
                    lab.end().await;
                });
            }
        }

        /// With a send limit behind it ([`limit`]): every packet that leaves
        /// is counted once, with its size on the line, whoever sent it (the
        /// frame itself, a copy, the timer); and where frames come faster
        /// than the limit lets them go, whole ones are left out and never a
        /// part, so that every frame taken arrives. A frame of another flow
        /// still goes meanwhile.
        #[test]
        #[ignore = "needs CAP_NET_ADMIN, CAP_NET_RAW and CAP_BPF"]
        fn a_send_limit_counts_every_packet_once_and_leaves_out_whole_frames() {
            use crate::sys::limit::{self, Counters, Ctl, Limit, LimitPeer, OVER_V4};
            const SLOT: u8 = 41;
            const RATE: u64 = 20_000_000;
            /// `f` into the device: whether the program took it.
            fn offer(fd: &OwnedFd, f: &[u8]) -> bool {
                // SAFETY: `f` lives for the call, with its length.
                let n = unsafe { libc::send(fd.as_raw_fd(), f.as_ptr().cast(), f.len(), 0) };
                if n < 0 {
                    let e = std::io::Error::last_os_error();
                    assert_eq!(e.raw_os_error(), Some(libc::ENOBUFS), "{e}");
                }
                n >= 0
            }
            /// What `frames` take on the line inside WireGuard.
            fn line(frames: &[Vec<u8>]) -> u64 {
                let of = |f: &Vec<u8>| (f.len() - 14).next_multiple_of(16) + usize::from(OVER_V4);
                frames.iter().map(|f| of(f) as u64).sum()
            }
            let ways = [
                (Access::Helper, 1440),
                (Access::Direct, 1440),
                (Access::Direct, 1392),
            ];
            for (access, room) in ways {
                restricted_async(move || async move {
                    let gap = std::time::Duration::from_micros(60);
                    let lab = Lab::new(access, Some(HOLD_NS)).await;
                    lab.room.set(room);
                    lab.limited(
                        access,
                        Some(BundleHold {
                            to: ensure(&lab.net).await.unwrap().0,
                            ns: HOLD_NS,
                        }),
                        Some(Limit {
                            l3: false,
                            peers: vec![LimitPeer {
                                inner: DST.into(),
                                slot: SLOT,
                                over: OVER_V4,
                            }],
                        }),
                    )
                    .await;
                    let maps = limit::made_limit_maps().unwrap();
                    maps.set(SLOT, Ctl::default()).unwrap();
                    let counted = |before: Counters| {
                        let c = maps.counters(SLOT).unwrap();
                        (c.packets - before.packets, c.bytes - before.bytes)
                    };
                    // Without a rate: counted as it leaves, cut in all ways.
                    let sizes = [1522, 80, 1522, 1554, 1441, 300, 1500, 1440, 46, 1522];
                    let mixed: Vec<Vec<u8>> = (0..400u32)
                        .map(|n| packet(sizes[n as usize % sizes.len()], 254, n))
                        .collect();
                    let full: Vec<Vec<u8>> = (0..256).map(|n| packet(1522, 254, n)).collect();
                    let alone = vec![packet(1554, 17, 9)];
                    for frames in [&mixed, &full, &alone] {
                        let (before, s) = (maps.counters(SLOT).unwrap(), lab.stats());
                        let out = lab.cut(frames, gap);
                        assert!(out.iter().any(|f| is_bundle(f)));
                        assert_eq!(
                            counted(before),
                            (out.len() as u64, line(&out)),
                            "{access:?}"
                        );
                        let want: Vec<Vec<u8>> = frames.iter().map(|f| plain(f)).collect();
                        same(&lab.join(&out), &want, "counted");
                        if frames.len() > 1 {
                            assert!(lab.stats().late > s.late, "none by the timer");
                        }
                    }
                    // At a rate, with far more than it: what was taken is
                    // there, all of it, and it is no more than the rate.
                    // (A quarter of what this machine offers, if that is less: an
                    // emulated one is slow.)
                    // (And again where it offered less than the rate meanwhile:
                    // nothing was left out then.)
                    let other = packet(1522, 253, 7);
                    let mut tried = 0;
                    let (rate, before, took, n, taken) = loop {
                        let start = std::time::Instant::now();
                        for n in 0..60 {
                            assert!(offer(&lab.to, &packet(1522, 254, n)));
                        }
                        let offers = 60 * 1522 * 8 * 1_000_000_000
                            / u64::try_from(start.elapsed().as_nanos()).unwrap().max(1);
                        let rate = RATE.min(offers / 4);
                        maps.set(SLOT, Ctl::new(rate, u64::MAX)).unwrap();
                        all(&lab.bundles);
                        let before = maps.counters(SLOT).unwrap();
                        let start = std::time::Instant::now();
                        let (mut taken, mut n) = (Vec::new(), 0);
                        while start.elapsed().as_millis() < 120
                            || taken.len() <= 60 && start.elapsed().as_secs() < 5
                        {
                            n += 1;
                            let f = packet(1522, 254, n);
                            if offer(&lab.to, &f) {
                                taken.push(plain(&f));
                            }
                        }
                        assert!(offer(&lab.to, &other), "{access:?}: another flow");
                        let took = u64::try_from(start.elapsed().as_nanos()).unwrap();
                        tried += 1;
                        if (taken.len() as u32) < n / 4 * 3 || tried == 5 {
                            break (rate, before, took, n, taken);
                        }
                        say!("again: the machine took {took} ns for {n} frames");
                        all(&lab.bundles);
                        maps.set(SLOT, Ctl::default()).unwrap();
                    };
                    let out = all(&lab.bundles);
                    let c = maps.counters(SLOT).unwrap();
                    say!(
                        "{access:?}: at a limit {} of {n} frames in {} packets, {} bytes in {} ms",
                        taken.len(),
                        out.len(),
                        c.bytes - before.bytes,
                        took / 1_000_000
                    );
                    assert_eq!(
                        counted(before),
                        (out.len() as u64, line(&out)),
                        "{access:?}"
                    );
                    assert_eq!(
                        c.dropped - before.dropped,
                        u64::from(n) - taken.len() as u64
                    );
                    assert!(
                        taken.len() > 60 && (taken.len() as u32) < n / 4 * 3,
                        "{n} offered"
                    );
                    let time = (c.bytes - before.bytes) * 8 * 1_000_000_000 / rate;
                    // (What waits may be longer at a low rate; and two frames
                    // more: the last one that fits, and that of the other
                    // flow, a small one that goes first.)
                    let two = 2 * time / (taken.len() as u64 + 1);
                    let most = took + Ctl::new(rate, 0).wait_rest + two + 5_000_000;
                    assert!(time <= most, "{time} ns of packets in {took}");
                    let got = lab.join(&out);
                    let flow = |p: u8| -> Vec<Vec<u8>> {
                        got.iter().filter(|f| f[23] == p).cloned().collect()
                    };
                    same(&flow(254), &taken, "at a limit");
                    same(&flow(253), &[plain(&other)], "the other flow");
                    maps.set(SLOT, Ctl::default()).unwrap();
                    for what in [Count::BundleFailed, Count::BundleLost, Count::Undecodable] {
                        assert_eq!(lab.count(what).await, 0, "{access:?}: {what:?}");
                    }
                    lab.end().await;
                });
            }
        }

        /// Lost, reordered, repeated packets, two runs of the sender mixed:
        /// a frame arrives where its two packets did, as it was; no other
        /// ever does.
        #[test]
        #[ignore = "needs CAP_NET_ADMIN, CAP_NET_RAW and CAP_BPF"]
        fn loss_and_reordering_cost_only_their_frames() {
            restricted_async(|| async {
                let lab = Lab::new(Access::Helper, Some(HOLD_NS)).await;
                let gap = std::time::Duration::from_micros(60);
                let mut seed = 0x1234_5678u32;
                let mut random = move |n: u32| {
                    seed ^= seed << 13;
                    seed ^= seed >> 17;
                    seed ^= seed << 5;
                    seed % n
                };
                let sent = |from: u32| -> Vec<Vec<u8>> {
                    (from..from + 300)
                        .map(|n| packet([1522, 1522, 1480, 1554][n as usize % 4], 254, n))
                        .collect()
                };
                let maps = made_maps().unwrap();
                let frames = sent(0);
                let set: BTreeSet<Vec<u8>> = frames.iter().map(|f| plain(f)).collect();
                let out = lab.cut(&frames, gap);
                assert_eq!(reference(&out).len(), frames.len());
                let mut first = true;
                for (what, loss, reach) in [
                    ("1 % lost", 10, 0u32),
                    ("5 % lost", 50, 0),
                    ("swapped", 0, 1),
                    ("reordered by up to 12", 0, 12),
                    ("reordered by up to 60", 0, 60),
                    ("5 % lost and reordered", 50, 6),
                ] {
                    // (Each way its own rows of the ring: after a pause.)
                    std::thread::sleep(std::time::Duration::from_millis(260));
                    let mut way: Vec<(u32, Vec<u8>)> = Vec::new();
                    for (at, b) in out.iter().enumerate() {
                        if random(1000) >= loss {
                            let late = if reach > 0 && random(5) == 0 {
                                1 + random(reach)
                            } else {
                                0
                            };
                            way.push((2 * (at as u32 + late) + u32::from(late > 0), b.clone()));
                        }
                    }
                    way.sort_by_key(|(at, _)| *at);
                    let way: Vec<Vec<u8>> = way.into_iter().map(|(_, b)| b).collect();
                    let mut want = reference(&way);
                    let before = maps.arrived(SRC.into());
                    let mut got = lab.join(&way);
                    say!("{what}: {} of {} frames arrive", got.len(), frames.len());
                    let now = maps.arrived(SRC.into());
                    assert!(way.iter().all(|b| is_bundle(b)), "{what}: one uncut");
                    assert_eq!(
                        now.whole - before.whole,
                        got.len() as u64,
                        "{what}: counted as put together"
                    );
                    // (A piece is counted as lost when its slot is taken
                    // again: those of the last packets later.)
                    say!("{what}: {} pieces counted as lost", now.lost - before.lost);
                    // What the sequence numbers say of the way: what came,
                    // what is missing between the first and the latest,
                    // which came after a later one. (From one way to the
                    // next the numbers go back: those that start again
                    // below the latest count as behind it. One cut on its
                    // own, its lock held by the timer on another CPU, is in
                    // another row.)
                    let seqs: Vec<u16> = way
                        .iter()
                        .filter(|b| !is_apart(b))
                        .map(|b| pieces(b).0)
                        .collect();
                    assert_eq!(now.came - before.came, seqs.len() as u64, "{what}: came");
                    if first {
                        first = false;
                        let at = |s: &u16| s.wrapping_sub(seqs[0]);
                        let span = u64::from(seqs.iter().map(at).max().unwrap()) + 1;
                        assert_eq!(now.sent - before.sent, span, "{what}: sent");
                        assert_eq!(
                            now.missing() - before.missing(),
                            span - seqs.len() as u64,
                            "{what}: missing"
                        );
                        assert_eq!((now.behind, now.farthest), (0, 0), "{what}");
                    }
                    assert!(
                        got.iter().all(|f| set.contains(f)),
                        "{what}: a foreign frame"
                    );
                    if reach == 0 {
                        same(&got, &want, what);
                    }
                    want.sort();
                    got.sort();
                    same(&got, &want, what);
                }
                // The sequence numbers come round (here at once, the same
                // packets again): a piece left of the time before hides
                // none of now.
                for lost in [10usize, 11, 12] {
                    std::thread::sleep(std::time::Duration::from_millis(260));
                    let mut way = out[..100].to_vec();
                    way.remove(lost);
                    let want = reference(&way);
                    same(&lab.join(&way), &want, "come round");
                }
                // One that ends two frames at once takes no place from a rest
                // that waits for its first piece (of the packet 2, the place
                // of 18 and of 34).
                for late in [18usize, 34] {
                    std::thread::sleep(std::time::Duration::from_millis(260));
                    let before = maps.arrived(SRC.into());
                    let mut order: Vec<usize> =
                        (0..60).filter(|n| ![1, late].contains(n)).collect();
                    let at = order.iter().position(|n| *n == late + 1).unwrap() + 1;
                    order.insert(at, late);
                    order.push(1);
                    let way: Vec<Vec<u8>> = order.iter().map(|n| out[*n].clone()).collect();
                    let mut want = reference(&way);
                    let mut got = lab.join(&way);
                    want.sort();
                    got.sort();
                    same(&got, &want, "two at once");
                    let now = maps.arrived(SRC.into());
                    assert!(
                        now.behind >= before.behind + 2 && now.farthest >= 58,
                        "{now:?}"
                    );
                }
                // Its receiver gets more without: every rest on its own,
                // until it says otherwise.
                let peer = DST.into();
                assert!(!maps.eased(peer));
                maps.ease(peer, Some(EASE_KEEP)).unwrap();
                assert!(maps.eased(peer));
                let eased = lab.cut(&frames, gap);
                assert_eq!(eased.len(), 2 * frames.len(), "every rest on its own");
                same(
                    &reference(&eased),
                    &frames.iter().map(|f| plain(f)).collect::<Vec<_>>(),
                    "on their own",
                );
                maps.ease(peer, None).unwrap();
                assert!(!maps.eased(peer));
                let again = lab.cut(&frames, gap).len();
                assert!(again < 350 + lab.spare(), "bundled again: {again}");
                maps.ease(peer, Some(std::time::Duration::ZERO)).unwrap();
                let over = lab.cut(&frames, gap).len();
                assert!(over < 350 + lab.spare(), "the time is over: {over}");
                // The sender starts again (its epoch another): the packets
                // of both runs mixed.
                maps.prepare(lab.a, Direction::Egress, &BTreeSet::new())
                    .unwrap();
                maps.prepare(lab.a, Direction::Egress, &[DST.into()].into())
                    .unwrap();
                let later = sent(1000);
                let again = lab.cut(&later, gap);
                let both: BTreeSet<Vec<u8>> = later
                    .iter()
                    .map(|f| plain(f))
                    .chain(set.iter().cloned())
                    .collect();
                std::thread::sleep(std::time::Duration::from_millis(260));
                let mixed: Vec<Vec<u8>> = out
                    .iter()
                    .zip(&again)
                    .flat_map(|(x, y)| [x.clone(), y.clone()])
                    .collect();
                let got = lab.join(&mixed);
                say!("two runs mixed: {} frames arrive", got.len());
                assert!(got.iter().all(|f| both.contains(f)), "a foreign frame");
                // The receiver starts again in the middle: what waited is
                // lost, everything after it arrives.
                std::thread::sleep(std::time::Duration::from_millis(260));
                all(&lab.out);
                let (first, second) = again.split_at(again.len() / 2);
                for b in first {
                    send(&lab.feed, b);
                }
                let before = all(&lab.out).len();
                maps.prepare(lab.d, Direction::Ingress, &BTreeSet::new())
                    .unwrap();
                maps.prepare(lab.d, Direction::Ingress, &[SRC.into()].into())
                    .unwrap();
                let after = lab.join(second).len();
                assert!(
                    before + after >= later.len() - 1,
                    "{before} + {after} of {}",
                    later.len()
                );
                // Malformed ones are dropped, counted.
                let bad = lab.count(Count::Undecodable).await;
                let b = out
                    .iter()
                    .find(|b| is_bundle(b) && !pieces(b).1.is_empty() && !pieces(b).2.is_empty())
                    .unwrap()
                    .clone();
                let mut n = 0;
                for (at, v) in [(34, 0x5f), (34, 0x70), (36, 0xff), (14, 0x46), (20, 0x20)] {
                    let mut x = b.clone();
                    x[at] = v;
                    send(&lab.feed, &x);
                    n += 1;
                }
                send(&lab.feed, &b[..b.len() - 4]);
                assert!(all(&lab.out).is_empty());
                assert_eq!(lab.count(Count::Undecodable).await, bad + n + 1);
                assert_eq!(lab.count(Count::BundleFailed).await, 0);
                lab.end().await;
            });
        }

        /// Several CPUs send to the same peer at once: every frame arrives
        /// as it was, and none leaves uncut; where the lock was held for too
        /// long it was cut on its own.
        #[test]
        #[ignore = "needs CAP_NET_ADMIN, CAP_NET_RAW and CAP_BPF"]
        fn several_cpus_share_a_peer() {
            const EACH: u32 = 80;
            restricted_async(|| async {
                let lab = Lab::new(Access::Helper, Some(HOLD_NS)).await;
                for cpus in [2u32, 4] {
                    let before = lab.stats().apart;
                    all(&lab.bundles);
                    let start = std::sync::Barrier::new(cpus as usize);
                    std::thread::scope(|s| {
                        for cpu in 0..cpus {
                            let (start, a) = (&start, lab.a);
                            s.spawn(move || {
                                let fd = socket(a);
                                let frames: Vec<Vec<u8>> = (0..EACH)
                                    .map(|n| packet(1522, 254, cpu * 1000 + n))
                                    .collect();
                                start.wait();
                                for f in &frames {
                                    send(&fd, f);
                                }
                            });
                        }
                    });
                    let out = all(&lab.bundles);
                    let mut want: Vec<Vec<u8>> = (0..cpus)
                        .flat_map(|cpu| (0..EACH).map(move |n| cpu * 1000 + n))
                        .map(|n| plain(&packet(1522, 254, n)))
                        .collect();
                    let mut got = lab.join(&out);
                    let apart = lab.stats().apart - before;
                    say!(
                        "{cpus} CPUs: {} frames in {} packets, {apart} cut on their own",
                        want.len(),
                        out.len()
                    );
                    assert!(out.iter().all(|b| is_bundle(b)), "one uncut");
                    let packets = out.iter().filter(|b| is_apart(b)).count();
                    assert_eq!(packets as u64, 2 * apart);
                    want.sort();
                    got.sort();
                    same(&got, &want, "several CPUs");
                }
                lab.end().await;
            });
        }

        /// Another CPU has the lock and keeps it: every large frame is cut on
        /// its own, whatever the sizes and the rests that wait, none leaves
        /// larger than the path, and each arrives as it was, also where its
        /// two packets change places and where others of the normal row come
        /// between them; the counters of what the line lost see none of
        /// them.
        #[test]
        #[ignore = "needs CAP_NET_ADMIN, CAP_NET_RAW and CAP_BPF"]
        fn a_frame_that_finds_the_lock_held_is_cut_on_its_own() {
            for access in [Access::Helper, Access::Direct] {
                restricted_async(move || async move {
                    let lab = Lab::new(access, Some(HOLD_NS)).await;
                    let gap = std::time::Duration::from_micros(60);
                    let maps = made_maps().unwrap();
                    let held = |on: u32| {
                        let inner = maps.inner.lock().unwrap();
                        let map = &inner[&(Direction::Egress, (lab.a, DST.into()))];
                        let key = 0u32.to_ne_bytes();
                        let mut v = map.lookup(&key).unwrap().unwrap();
                        v[..4].copy_from_slice(&on.to_ne_bytes());
                        map.update(&key, &v).unwrap();
                    };
                    // (The table and the first version of the compression, a
                    // plain one.)
                    let of = |from: u32| -> Vec<Vec<u8>> {
                        (from..from + 200)
                            .map(|n| {
                                let len = [1522, 1441, 1554, 1500, 1523][n as usize % 5];
                                packet(len, [254, 253, 17][n as usize % 3], n)
                            })
                            .collect()
                    };
                    // A run before, so that a rest waits or just went.
                    let normal = lab.cut(&of(1000), gap);
                    held(1);
                    let before = (lab.stats(), maps.arrived(SRC.into()));
                    let frames = of(0);
                    let small = packet(300, 254, 7);
                    let mut sent = frames.clone();
                    sent.push(small.clone());
                    let out = lab.cut(&sent, gap);
                    held(0);
                    let s = lab.stats();
                    assert_eq!(s.apart - before.0.apart, 200);
                    assert_eq!(s.frames - before.0.frames, 200);
                    assert_eq!(s.alone - before.0.alone, 200);
                    assert_eq!(out.len(), 401, "two packets each");
                    assert_eq!(plain(&out[400]), plain(&small), "as it is");
                    let out = &out[..400];
                    assert!(out.iter().all(|f| is_apart(f) && f.len() <= 14 + 1440));
                    let want: Vec<Vec<u8>> = frames.iter().map(|f| plain(f)).collect();
                    same(&reference(out), &want, "the reference");
                    same(&lab.join(out), &want, "the program");
                    std::thread::sleep(std::time::Duration::from_millis(260));
                    let turned: Vec<Vec<u8>> = out
                        .chunks(2)
                        .flat_map(|two| [two[1].clone(), two[0].clone()])
                        .collect();
                    same(&lab.join(&turned), &want, "the rest first");
                    let now = maps.arrived(SRC.into());
                    assert_eq!(now.whole - before.1.whole, 400);
                    assert_eq!(
                        (now.came, now.sent, now.behind),
                        (before.1.came, before.1.sent, before.1.behind),
                        "another row"
                    );
                    // Those of the normal row between them.
                    std::thread::sleep(std::time::Duration::from_millis(260));
                    let mut mixed = Vec::new();
                    let mut others = normal.iter();
                    for p in out {
                        mixed.push(p.clone());
                        mixed.extend(others.next().cloned());
                    }
                    mixed.extend(others.cloned());
                    let mut all_of = reference(&mixed);
                    let mut got = lab.join(&mixed);
                    assert_eq!(got.len(), 400, "nothing lost");
                    all_of.sort();
                    got.sort();
                    same(&got, &all_of, "both rows");
                    for what in [Count::BundleFailed, Count::BundleLost, Count::Undecodable] {
                        assert_eq!(lab.count(what).await, 0, "{access:?}: {what:?}");
                    }
                    lab.end().await;
                });
            }
        }

        /// A sender whose timer wakes it now and then only, for all that its
        /// rate owes: from the second turn on the first frames of a turn are
        /// bundled too. A pause for longer than the frames before it count,
        /// and a few frames now and then: as before, nothing waits.
        #[test]
        #[ignore = "needs CAP_NET_ADMIN, CAP_NET_RAW and CAP_BPF"]
        fn a_pause_between_many_frames_costs_no_new_run() {
            restricted_async(|| async {
                let lab = Lab::new(Access::Helper, Some(HOLD_NS)).await;
                let ms = std::time::Duration::from_millis;
                // `turns` times `each` frames in a row, `every` so often:
                // what became of their rests, and how often the test itself
                // stood still or came too late.
                let run = |turns: u32, each: u32, every: std::time::Duration| {
                    all(&lab.bundles);
                    let before = lab.stats();
                    let frames: Vec<Vec<u8>> = (0..each).map(|n| packet(1522, 254, n)).collect();
                    let (start, mut slow) = (std::time::Instant::now(), 0u64);
                    for turn in 0..turns {
                        while start.elapsed() < every * turn {}
                        let mut last = std::time::Instant::now();
                        slow += u64::from(last.duration_since(start) > every * turn + ms(1));
                        for f in &frames {
                            send(&lab.to, f);
                            slow += u64::from(last.elapsed() > STALL);
                            last = std::time::Instant::now();
                        }
                    }
                    let out = all(&lab.bundles);
                    let s = lab.stats();
                    let n = u64::from(turns * each);
                    assert_eq!(s.frames - before.frames, n);
                    assert_eq!(reference(&out).len() as u64, n);
                    let got = (
                        s.joined - before.joined,
                        s.alone - before.alone,
                        s.late - before.late,
                    );
                    say!(
                        "{turns} times {each} frames, every {every:?}: {got:?} joined, alone, late; {slow} slow"
                    );
                    (got, slow * (u64::try_from(RUN).unwrap() + 1))
                };
                // 8 at first, then one of 16 and the last of each turn.
                let ((joined, alone, late), spare) = run(8, 80, ms(15));
                assert!(alone <= 8 + 8 * 6 + spare, "{alone} alone");
                assert!(late <= 8 + spare, "{late} late");
                assert!(joined + spare >= 8 * 73, "{joined} joined");
                // Each time from anew after 60 ms.
                std::thread::sleep(ms(60));
                let ((_, alone, _), _) = run(4, 40, ms(60));
                assert!(alone >= 4 * 8, "{alone} alone");
                // Nothing waits for what is not to come.
                std::thread::sleep(ms(60));
                let ((joined, _, late), _) = run(8, 6, ms(16));
                assert_eq!((joined, late), (0, 0));
                lab.end().await;
            });
        }

        /// Without the timer every rest leaves at once; with it a rest that
        /// no frame follows leaves after a millisecond at most (and what
        /// the timer takes), and a small packet of its flow never passes
        /// it.
        #[test]
        #[ignore = "needs CAP_NET_ADMIN, CAP_NET_RAW and CAP_BPF"]
        fn a_rest_waits_a_millisecond_at_most() {
            restricted_async(|| async {
                let lab = Lab::new(Access::Helper, None).await;
                let frames: Vec<Vec<u8>> = (0..64).map(|n| packet(1522, 254, n)).collect();
                let out = lab.cut(&frames, std::time::Duration::from_micros(60));
                assert_eq!(out.len(), 128, "every rest at once");
                assert_eq!(lab.join(&out).len(), 64);
                lab.end().await;
                let lab = Lab::new(Access::Helper, Some(HOLD_NS)).await;
                for (gap, what) in [(100, "100 µs"), (600, "600 µs"), (900, "900 µs")] {
                    let before = lab.stats();
                    for _ in 0..20 {
                        let out = lab.cut(&frames[..32], std::time::Duration::from_micros(gap));
                        assert_eq!(reference(&out).len(), 32);
                    }
                    let s = lab.stats();
                    say!(
                        "a frame every {what}: {} joined, {} alone, {} by the timer, longest wait so far {} µs, timer rounds {}",
                        s.joined - before.joined,
                        s.alone - before.alone,
                        s.late - before.late,
                        s.held_max_ns / 1000,
                        s.turns - before.turns
                    );
                    if gap == 900 {
                        assert_eq!(s.joined, before.joined, "too slow to wait");
                    }
                }
                lab.end().await;
            });
        }
    }
}
