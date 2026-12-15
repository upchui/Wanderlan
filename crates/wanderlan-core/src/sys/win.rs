//! The pacer of the tunnels, in eBPF: the block of the ACKs that come out
//! of a tunnel (incoming on it), for the data the block of [`super::pace`]
//! saw leave (see there).
//!
//! An ACK of a connection that counts moves what left the network up to
//! the higher of its cumulative ACK and its highest SACKed sequence (at
//! most what was sent): that leaves the tunnel's sum in flight and is
//! delivered. It counts the segments a D-SACK block reports, the ACK and
//! the tunnel's in flight then (its sum, its peak in the epoch the daemon
//! names), the round-trip time where it acks the timed segment, the rounds
//! of the connection (at the end of one, the pacing interval of the next,
//! [`pace_interval`]) and whether it was at its allowance. It ends the
//! connection where it acks the local FIN, a RST does anyway. A SYN from
//! the other side makes the entry of a connection, a SYN-ACK finishes it
//! (the window scale, the MSS and the window of the handshake).
//!
//! Where the box acts ([`CF_ON`], not [`CF_MEASURE`], the lease holds), the
//! window of the ACK of a connection whose handshake it saw gives the
//! sender its allowance ([`allowance`]: its share of the window of the
//! tunnel the daemon sets, or of what the cut of the probe left of it)
//! beyond what left the network ([`edge`]), never left of the edge the
//! sender had, never right of the receiver's, the TCP checksum kept right.
//! Else the window passes as it is, and the receiver's edge is the one a
//! later rewrite never goes below.
//!
//! A subflow of MPTCP (an option of MPTCP in both halves of its handshake,
//! whichever side opened it, [`ST_MPTCP`]) keeps the receiver's window: by
//! RFC 8684 (and in Linux, `ack_update_msk`) the window of a subflow is
//! that of the MPTCP connection, right of its DATA_ACK and shared by all
//! its subflows, not the subflow's own. Its own share as the window of
//! each subflow held the whole MPTCP connection to about one subflow's
//! share. Everything else counts as for any connection: its in flight in
//! the tunnel's sum (the others' allowances see it), what it delivered,
//! its round trips and rounds, the departure times of its data (each
//! subflow paced in its own sequence space, at the rate of its own
//! rounds). A SYN with the option answered without it is TCP (MPTCP fell
//! back) and steered as such.
//!
//! The SACK option is looked for only where the options are not the
//! timestamp alone (one load tells, most ACKs), up to 8 options as the
//! prototype walks them, its blocks (at most 4) behind the walk once.
//!
//! The hold of the ACKs, an experiment ([`HOLD_ENV`], off unless set): the
//! data of a connection teaches its entry the offset between the box's
//! clock and the sender's clock of timestamps ([`hold_learn`], in the block
//! of the data), and its pure ACKs leave through the device of the hold
//! ([`HOLD_DEVICE`], an ifb the daemon makes) at the time the data they ack
//! passed plus the target ([`hold`], [`emit_release`]), so the sender sees
//! an even round-trip time during its slow start.

use std::sync::{PoisonError, RwLock};

use super::bpf::*;
use super::hook::{AckHold, PacerLanes};
use super::pace::{
    ACK, FIN, HALF, OPT_SACK, RST, S_CTL, S_FLY, S_OPT, SYN, add, add1, before, conn, ctl,
    ctl_lane, fly, fly_add, fly_load, fly_sum, gate, lane_point, lookup_at, not_before, not_tcp,
    opened, option, parse, retire, scr, stat, syn_options, tracked, tstate,
};
use super::pacer::{
    CF_MEASURE, CF_ON, CN_PACEONLY, CUT_TAG, HE_DATA, HE_LATE, HE_ODD, HE_RETRANS, HE_WINDOW,
    HOLD_DEFAULT_NS, HS_FIN, HS_MP, HS_SYN, HS_SYNACK, HS_WS, HT_LATE, HT_LEARNED, ST_CTRL,
    ST_MPTCP, ST_OURS,
};
use super::shape::FqOptions;
use super::tc::Direction;

/// The steps of the walk over the options of an ACK for its SACK option.
const SACK_STEPS: usize = 8;
/// The SACK blocks looked at.
const SACK_BLOCKS: usize = 4;
/// The options of most ACKs: NOP NOP and a timestamp (01 01 08 0a), as a
/// load of 4 bytes has them.
const NOP_NOP_TS: i32 = 0x0a08_0101;
/// Where the window and the checksum are in the TCP header.
const TCP_WINDOW: i32 = 14;
const TCP_CHECK: i32 = 16;

// The scratch: what [`acked`] found acked, then (where the box rewrites)
// the edge of the receiver and that of the box, in slots of [`scr::X`]
// the walk over the SACK option no longer needs.
/// The bytes of new data the ACK acked (0: none).
const S_ACKED: i16 = scr::X[1];
/// The edge the box sets.
const S_EDGE: i16 = scr::X[2];
/// The edge the receiver advertised.
const S_RCV_EDGE: i16 = scr::X[3];

/// The time a frame leaves through the device of the hold ([`hold`]; 0:
/// it passes on as it is), for [`emit_release`] at the end of the program:
/// on the stack (offset from r10; the release reads it after other blocks
/// used r7), where the pacer's scratch was before, which no block after it
/// writes.
const S_HOLD: i16 = -416;

/// The block of the ACKs from a tunnel (incoming on it), r6 the skb: on to
/// `next`, the frame as it was but for its window ([`window`]); on to
/// `drop` where its checksum could not be kept right. Nothing is left in
/// the registers. With the hold of the ACKs, [`S_HOLD`] holds the time the
/// frame leaves through its device.
pub(super) fn emit(
    a: &mut Asm,
    access: Access,
    lanes: Option<PacerLanes>,
    hold_acks: Option<AckHold>,
    next: Label,
    drop: Label,
) {
    if hold_acks.is_some() {
        a.movi(R2, 0);
        a.stx(Size::DW, R10, S_HOLD, R2);
    }
    // (No TCP, no ACK: nothing to count, past the gate.)
    not_tcp(a, access, next);
    gate(a, next);
    parse(a, access, Direction::Ingress, next);
    lookup_at(a, MAP_CONN, R7, scr::KEY);
    a.mov(R8, R0);

    // A SYN: the other side opens a connection to one behind this box
    // (which may send on it), a new entry; a SYN-ACK answers one from here.
    // Their windows are never scaled.
    let not_syn = a.label();
    let synack = a.label();
    let fill = a.label();
    a.ldx(Size::DW, R2, R7, scr::HDRW);
    a.alui(AND, R2, SYN);
    a.jmpi(JEQ, R2, 0, not_syn);
    syn_options(a);
    a.ldx(Size::DW, R2, R7, scr::HDRW);
    a.alui(AND, R2, ACK);
    a.jmpi(JNE, R2, 0, synack);
    opened(a, lanes.is_some(), next);
    a.ldx(Size::DW, R2, R7, scr::NOW);
    a.stx(Size::DW, R8, conn::LAST_NS, R2);
    a.movi(R9, i32::from(HS_SYN));
    a.ja(fill);
    a.bind(synack);
    a.jmpi(JEQ, R8, 0, next);
    a.ldx(Size::B, R2, R8, conn::HS_OUT);
    a.alui(AND, R2, i32::from(HS_SYN));
    a.jmpi(JEQ, R2, 0, next);
    a.movi(R9, i32::from(HS_SYNACK));
    a.bind(fill);
    let unscaled = a.label();
    a.ldx(Size::DW, R2, R7, scr::X[0]);
    a.movi(R3, 0);
    a.jmpi(JEQ, R2, 0xff, unscaled);
    a.alui(OR, R9, i32::from(HS_WS));
    a.mov(R3, R2);
    a.bind(unscaled);
    a.ldx(Size::DW, R2, R7, scr::MP);
    a.alu(OR, R9, R2);
    a.stx(Size::B, R8, conn::HS_IN, R9);
    a.stx(Size::B, R8, conn::RSHIFT, R3);
    a.ldx(Size::DW, R2, R7, scr::X[1]);
    a.stx(Size::H, R8, conn::MSS_IN, R2);
    a.ldx(Size::DW, R2, R7, scr::HDRW);
    a.alui(RSH, R2, 16);
    a.stx(Size::W, R8, conn::SYN_WIN, R2);
    a.ja(next);

    // An ACK of a connection not in the map.
    let have = a.label();
    a.bind(not_syn);
    a.jmpi(JNE, R8, 0, have);
    a.ldx(Size::DW, R2, R7, scr::HDRW);
    a.alui(AND, R2, ACK);
    a.jmpi(JEQ, R2, 0, next);
    add1(a, stat::UNK_ACKS, R2);
    a.ja(next);
    a.bind(have);
    // (Its ACKs count on its data's lane, whatever lane they came on.)
    if let Some(lanes) = lanes {
        lane_point(a, lanes, Direction::Ingress);
    }
    if let Some(h) = hold_acks {
        hold(a, h);
    }

    reset(a, lanes.is_some(), next);
    a.ldx(Size::DW, R2, R7, scr::HDRW);
    a.alui(AND, R2, ACK);
    a.jmpi(JEQ, R2, 0, next);
    tracked(a, next);
    mss(a);
    control(a);
    sack_walk(a);
    acked(a, lanes.is_some(), next);
    per_ack(a, lanes);
    rounds(a, lanes, next);
    window(a, lanes, next, drop);
}

/// The switch of the hold of the ACKs, an experiment:
/// `WANDERLAN_ACK_HOLD=<target ms>,<window ms>` (say `45,3000`) in the
/// environment of the daemon. The pure ACKs of a TCP connection out of a
/// tunnel then leave through the device of the hold ([`HOLD_DEVICE`], an
/// ifb with fq that the daemon makes) at the time the data they ack passed
/// the box plus the target, for the first `window` ms of the connection,
/// so that the sender's slow start (CUBIC's HyStart) sees an even
/// round-trip time. Unset or not valid, nothing changes: the programs are
/// the same, byte for byte. (The form of before, `<device>,<target
/// ms>,<window ms>`, is taken too; the device is the daemon's all the
/// same.)
pub const HOLD_ENV: &str = "WANDERLAN_ACK_HOLD";

/// The device the held frames go through: an ifb the daemon makes (or
/// takes where there is an ifb of the name), sets up and gives wanderlan's
/// fq with [`hold_fq`]. Not wanderlan's alias: the reconcile leaves it
/// alone (the daemon removes it when it stops, where it made it, and
/// `wanderland --cleanup` removes an ifb of the name,
/// [`super::hold_dev::remove`]).
pub const HOLD_DEVICE: &str = "wlhold";

/// The fq of [`HOLD_DEVICE`]: room for every held frame (the kernel's
/// `flow_limit` of 100 would drop the ACKs of one connection that wait
/// there: at 1 Gbit/s up to 2600 in the cap of 30 ms, one per segment).
/// What waits there is bounded by the cap of a hold, not by these.
pub fn hold_fq() -> FqOptions {
    FqOptions {
        limit: 100_000,
        flow_limit: 10_000,
        ..FqOptions::default()
    }
}

/// The first kernel whose `bpf_redirect` from the incoming side marks the
/// frame redirected (`skb_set_redirected_noclear` in `__bpf_tx_skb`,
/// 6.5): an ifb drops every frame that is not (`rx_dropped`), so before it
/// each held ACK would be lost and its connection wait for its timeout.
pub const HOLD_KERNEL_MIN: (u32, u32) = (6, 5);

/// The most a target and a window of [`HOLD_ENV`] may be (ms).
const HOLD_TARGET_MAX_MS: u32 = 1_000;
const HOLD_WINDOW_MAX_MS: u64 = 600_000;

/// What [`HOLD_ENV`] asks for: the target and the window (ms, each at
/// least 1), and the device the form of before named (it has no say any
/// more); why not where it is not that.
pub fn parse_hold(value: &str) -> Result<(u32, u64, Option<String>), String> {
    let parts: Vec<&str> = value.split(',').map(str::trim).collect();
    let (device, target, window) = match parts[..] {
        [target, window] => (None, target, window),
        [device, target, window] if !device.is_empty() => {
            (Some(device.to_string()), target, window)
        }
        _ => return Err("not <target ms>,<window ms>".to_string()),
    };
    let target: u32 = target
        .parse()
        .ok()
        .filter(|t| (1..=HOLD_TARGET_MAX_MS).contains(t))
        .ok_or_else(|| format!("the target {target:?} is not 1 to {HOLD_TARGET_MAX_MS} ms"))?;
    let window: u64 = window
        .parse()
        .ok()
        .filter(|w| (1..=HOLD_WINDOW_MAX_MS).contains(w))
        .ok_or_else(|| format!("the window {window:?} is not 1 to {HOLD_WINDOW_MAX_MS} ms"))?;
    Ok((target, window, device))
}

/// Why the hold cannot run on kernel `release` (`major.minor`, `None`
/// where it could not be read): before [`HOLD_KERNEL_MIN`].
pub fn hold_kernel(release: Option<(u32, u32)>) -> Result<(), String> {
    let (major, minor) = HOLD_KERNEL_MIN;
    match release {
        Some(v) if v >= HOLD_KERNEL_MIN => Ok(()),
        Some((a, b)) => Err(format!(
            "the kernel {a}.{b} drops what a BPF program redirects to an ifb from the incoming side (from {major}.{minor} on it does not)"
        )),
        None => Err(format!(
            "the version of the kernel is not known (it needs {major}.{minor} or later)"
        )),
    }
}

/// The hold the daemon turned on ([`set_hold`]).
static HOLD: RwLock<Option<AckHold>> = RwLock::new(None);

/// Turns the hold of the ACKs on (or off: `None`) for the programs of the
/// tunnels the reconciles make from now on ([`crate::reconcile::Actual`]
/// reads it).
pub fn set_hold(hold: Option<AckHold>) {
    *HOLD.write().unwrap_or_else(PoisonError::into_inner) = hold;
}

/// The hold of the ACKs, where the daemon turned it on.
pub fn hold_acks() -> Option<AckHold> {
    *HOLD.read().unwrap_or_else(PoisonError::into_inner)
}

/// A held frame leaves at least this long after now (ns): fq on the device
/// of the hold (6.12) sends a frame whose time has come at once, past the
/// frames of its flow that wait for a time already come but not yet seen.
const HOLD_LEAD_NS: i32 = 100_000;
/// A frame is held at most this long (ns).
const HOLD_CAP_NS: i32 = 30_000_000;
/// After the hold of a connection ended, its frames go on through the
/// device for this long past the time of the last held one (ns): behind
/// those that may still wait there.
const HOLD_DRAIN_NS: i32 = 2_000_000;
/// The time the echo of a timestamp tells is one at most this far back
/// (ns).
const HOLD_BACK_NS: i32 = 1_000_000_000;
/// A millisecond (a tick of the timestamps of TCP, as Linux sends them) in
/// ns.
const NS_PER_MS: i32 = 1_000_000;

/// Outgoing, with the hold of the ACKs: the data of the connection (r8)
/// whose opening the box saw (not made mid-stream), its hold not ended,
/// with NOP NOP and its timestamp first among its options, teaches it the
/// offset of the sender's clock of timestamps ([`conn::TS_OFF`]: the least
/// of now less TSval × 10^6, that of the segment that waited least on its
/// way here; 64 bits, multiplied), the first such segment also the start
/// of its window ([`conn::HOLD_T0`]). r0 to r5 used.
pub(super) fn hold_learn(a: &mut Asm) {
    let done = a.label();
    let first = a.label();
    a.ldx(Size::B, R2, R8, conn::HOLD_END);
    a.jmpi(JNE, R2, 0, done);
    a.ldx(Size::B, R2, R8, conn::FLAGS);
    a.alui(AND, R2, i32::from(CN_PACEONLY));
    a.jmpi(JNE, R2, 0, done);
    a.ldx(Size::DW, R2, R7, scr::PAY);
    a.jmpi(JEQ, R2, 0, done);
    timestamp(a, 4, done);
    a.alui(MUL, R2, NS_PER_MS);
    a.ldx(Size::DW, R3, R7, scr::NOW);
    a.alu(SUB, R3, R2);
    a.ldx(Size::B, R2, R8, conn::HOLD_TS);
    a.alui(AND, R2, i32::from(HT_LEARNED));
    a.jmpi(JEQ, R2, 0, first);
    a.ldx(Size::DW, R2, R8, conn::TS_OFF);
    a.jmp(JSLE, R2, R3, done);
    a.stx(Size::DW, R8, conn::TS_OFF, R3);
    a.ja(done);
    a.bind(first);
    a.stx(Size::DW, R8, conn::TS_OFF, R3);
    a.ldx(Size::DW, R2, R7, scr::NOW);
    a.alui(RSH, R2, 20);
    a.stx(Size::W, R8, conn::HOLD_T0, R2);
    a.ldx(Size::B, R2, R8, conn::HOLD_TS);
    a.alui(OR, R2, i32::from(HT_LEARNED));
    a.stx(Size::B, R8, conn::HOLD_TS, R2);
    a.bind(done);
}

/// Outgoing, with the hold of the ACKs, where old data of the connection
/// (r8) passed that the box never saw before (a first sighting: lost or
/// reordered before the box, its sender repairs or soon will): its hold
/// ends ([`HT_LATE`] for the block of the ACKs, [`hold`]). r1 used.
pub(super) fn hold_late(a: &mut Asm) {
    a.ldx(Size::B, R1, R8, conn::HOLD_TS);
    a.alui(OR, R1, i32::from(HT_LATE));
    a.stx(Size::B, R8, conn::HOLD_TS, R1);
}

/// r2 = a value of the timestamp option of the segment (`at` 4: TSval, 8:
/// TSecr; host order), where its options start with NOP NOP and the
/// timestamp (as Linux sends them); else on to `none`. r0 to r5 used.
fn timestamp(a: &mut Asm, at: i32, none: Label) {
    a.ldx(Size::DW, R2, R7, scr::HDRW);
    a.alui(RSH, R2, 8);
    a.alui(AND, R2, 0xff);
    a.jmpi(JLT, R2, 32, none);
    a.ldx(Size::DW, R2, R7, scr::L4);
    a.zext32(R2);
    a.alui(ADD, R2, 20);
    load_at(a, S_OPT, 4, none);
    a.ldx(Size::W, R2, R10, S_OPT);
    a.jmpi(JNE, R2, NOP_NOP_TS, none);
    a.ldx(Size::DW, R2, R7, scr::L4);
    a.zext32(R2);
    a.alui(ADD, R2, 20 + at);
    load_at(a, S_OPT, 4, none);
    a.ldx(Size::W, R2, R10, S_OPT);
    a.swap32(R2);
}

/// Incoming, with the hold of the ACKs: [`S_HOLD`] = the time a frame of
/// the connection (r8, r7 its counters) leaves through the device of the
/// hold, or 0 where it passes on as it is.
///
/// While the hold is on: the offset learned ([`hold_learn`]), its window
/// not passed, no segment of it sent again ([`conn::RETRANS`]) or seen
/// late ([`HT_LATE`], [`hold_late`]: its sender repairs a loss before the
/// box), no data from the other side, and the time each ACK tells
/// plausible. Once off it stays off (and counted why). While it is on, the
/// frames of the connection go through the device: a pure ACK (no
/// payload, no SYN or RST) with its timestamp at the time the data it acks
/// passed (its TSecr × 10^6 plus the offset) plus the target, any other
/// frame without payload at once; each no earlier than the one before
/// ([`conn::HOLD_LAST`], the order kept), than now plus [`HOLD_LEAD_NS`],
/// at most [`HOLD_CAP_NS`] ahead. After it, its frames without payload go
/// on through the device behind the last held one until
/// [`HOLD_DRAIN_NS`] past its time, but for a hold that data of the other
/// side ended ([`HE_DATA`]).
///
/// Data from the other side never waits behind a held ACK: it ends the
/// hold and passes at once (it acks as much as the ACKs before it, which
/// then come as old ones), and so does every frame of the connection after
/// it: what follows the data (more of it, pure ACKs, a FIN) acks at least
/// as much, so it need not wait behind ACKs that come as old ones anyway.
/// So a request whose answer follows its ACK (an HTTP request, a TLS
/// ClientHello) gets the answer as without the hold: at most that ACK is
/// held, and nothing behind it. Which connections are held cannot be told
/// by what they sent first: CUBIC's delay_min is the least of all the
/// round trips its connection saw, so a hold that began after the first
/// ACKs would be the very rise of the delay that makes HyStart leave its
/// slow start (and iperf3 sends 37 bytes on a connection before its
/// bulk). r0 to r5 used.
fn hold(a: &mut Asm, h: AckHold) {
    let done = a.label();
    let drain = a.label();
    let other = a.label();
    let bounds = a.label();
    let send = a.label();
    let [by_window, by_retrans, by_late, by_data, by_odd] =
        [a.label(), a.label(), a.label(), a.label(), a.label()];
    let window = u32::try_from(h.window_ns >> 20).unwrap_or(u32::MAX >> 1);
    let target = i32::try_from(h.target_ns).unwrap_or(i32::MAX);
    a.ldx(Size::B, R2, R8, conn::HOLD_END);
    a.jmpi(JNE, R2, 0, drain);
    a.ldx(Size::B, R2, R8, conn::HOLD_TS);
    a.mov(R3, R2);
    a.alui(AND, R3, i32::from(HT_LEARNED));
    a.jmpi(JEQ, R3, 0, done);
    // Its window (in units of 2^20 ns, wrapping), from its first
    // timestamp; no segment sent again or seen late.
    a.ldx(Size::DW, R3, R7, scr::NOW);
    a.alui(RSH, R3, 20);
    a.ldx(Size::W, R4, R8, conn::HOLD_T0);
    a.alu32(SUB, R3, R4);
    a.jmp32i(JGE, R3, window, by_window);
    a.ldx(Size::W, R3, R8, conn::RETRANS);
    a.jmpi(JNE, R3, 0, by_retrans);
    a.alui(AND, R2, i32::from(HT_LATE));
    a.jmpi(JNE, R2, 0, by_late);
    // No data from the other side.
    a.ldx(Size::DW, R2, R7, scr::PAY);
    a.jmpi(JNE, R2, 0, by_data);
    // A pure ACK with its timestamp: r2 = when the data it acks passed.
    a.ldx(Size::DW, R2, R7, scr::HDRW);
    a.alui(AND, R2, SYN | RST);
    a.jmpi(JNE, R2, 0, other);
    timestamp(a, 8, other);
    a.alui(MUL, R2, NS_PER_MS);
    a.ldx(Size::DW, R3, R8, conn::TS_OFF);
    a.alu(ADD, R2, R3);
    // Not in the future, at most a second back.
    a.ldx(Size::DW, R3, R7, scr::NOW);
    a.jmp(JGT, R2, R3, by_odd);
    a.alu(SUB, R3, R2);
    a.jmpi(JGT, R3, HOLD_BACK_NS, by_odd);
    a.alui(ADD, R2, target);
    a.ja(bounds);
    a.bind(other);
    a.movi(R2, 0);
    // r2 no earlier than the last, than now and the lead; at most the cap
    // ahead (the last is never beyond: it was capped by an earlier now).
    a.bind(bounds);
    let later = a.label();
    a.ldx(Size::DW, R3, R8, conn::HOLD_LAST);
    a.jmp(JGE, R2, R3, later);
    a.mov(R2, R3);
    a.bind(later);
    let lead = a.label();
    a.ldx(Size::DW, R3, R7, scr::NOW);
    a.alui(ADD, R3, HOLD_LEAD_NS);
    a.jmp(JGE, R2, R3, lead);
    a.mov(R2, R3);
    a.bind(lead);
    let capped = a.label();
    a.alui(ADD, R3, HOLD_CAP_NS - HOLD_LEAD_NS);
    a.jmp(JLE, R2, R3, capped);
    a.mov(R2, R3);
    a.bind(capped);
    a.stx(Size::DW, R8, conn::HOLD_LAST, R2);
    a.ja(send);

    // The hold ends for good: why, counted once.
    for (label, why, field) in [
        (by_window, HE_WINDOW, stat::HOLD_WINDOW),
        (by_retrans, HE_RETRANS, stat::HOLD_RETRANS),
        (by_late, HE_LATE, stat::HOLD_LATE),
        (by_data, HE_DATA, stat::HOLD_DATA),
        (by_odd, HE_ODD, stat::HOLD_ODD),
    ] {
        a.bind(label);
        a.movi(R2, i32::from(why));
        a.stx(Size::B, R8, conn::HOLD_END, R2);
        add1(a, field, R2);
        a.ja(drain);
    }
    // After it: a frame without payload through the device behind the
    // last held frame while that may still wait there; data at once, and
    // every frame once data of the other side ended it (its FIN after the
    // answer too).
    a.bind(drain);
    a.ldx(Size::B, R2, R8, conn::HOLD_END);
    a.jmpi(JEQ, R2, i32::from(HE_DATA), done);
    a.ldx(Size::DW, R2, R7, scr::PAY);
    a.jmpi(JNE, R2, 0, done);
    a.ldx(Size::DW, R2, R8, conn::HOLD_LAST);
    a.jmpi(JEQ, R2, 0, done);
    a.ldx(Size::DW, R3, R7, scr::NOW);
    a.mov(R4, R2);
    a.alui(ADD, R4, HOLD_DRAIN_NS);
    a.jmp(JGT, R3, R4, done);
    let behind = a.label();
    a.alui(ADD, R3, HOLD_LEAD_NS);
    a.jmp(JGE, R2, R3, behind);
    a.mov(R2, R3);
    a.bind(behind);

    // r2 the time: counted (the hold in µs, its sum and the most of this
    // CPU's copy).
    a.bind(send);
    a.stx(Size::DW, R10, S_HOLD, R2);
    add1(a, stat::HOLD_ACKS, R3);
    a.ldx(Size::DW, R3, R7, scr::NOW);
    a.alu(SUB, R2, R3);
    a.alui(DIV, R2, 1000);
    add(a, stat::HOLD_US, R2);
    a.ldx(Size::DW, R3, R7, stat::HOLD_MAX);
    a.jmp(JGE, R3, R2, done);
    a.stx(Size::DW, R7, stat::HOLD_MAX, R2);
    a.bind(done);
}

/// The end of a program of the ACKs with the hold, where it passes the
/// frame on (r6 the skb): a frame [`hold`] gave a time gets it as its
/// departure time (`CLOCK_MONOTONIC`, which the redirect keeps) and leaves
/// through the device of the hold, whose fq keeps it until then; the device
/// hands it back to the receive path of the tunnel's interface, past its
/// filters. One whose time the kernel did not take passes on as it is.
pub(super) fn emit_release(a: &mut Asm, h: AckHold) {
    let pass = a.label();
    a.ldx(Size::DW, R2, R10, S_HOLD);
    a.jmpi(JEQ, R2, 0, pass);
    a.mov(R1, R6);
    a.movi(R3, BPF_SKB_CLOCK_MONOTONIC);
    a.call(SKB_SET_TSTAMP);
    a.jmpi(JNE, R0, 0, pass);
    a.movi(R1, i32::try_from(h.ifindex).unwrap_or(0));
    a.movi(R2, 0);
    a.call(REDIRECT);
    a.exit();
    a.bind(pass);
}

/// A RST (r8 the connection): it ends and its entry goes; on to `next`.
/// Else on after it. r0 to r5 used.
fn reset(a: &mut Asm, lanes: bool, next: Label) {
    let alive = a.label();
    a.ldx(Size::DW, R2, R7, scr::HDRW);
    a.alui(AND, R2, RST);
    a.jmpi(JEQ, R2, 0, alive);
    retire(a, lanes);
    a.ld_map_fd(R1, MAP_CONN);
    a.mov(R2, R7);
    a.alui(ADD, R2, i32::from(scr::KEY));
    a.call(MAP_DELETE_ELEM);
    a.ja(next);
    a.bind(alive);
}

/// [`scr::SEG`] = the MSS of the connection (r8): that of its SYN (1300
/// without one), less where the other side's is lower, at least 500.
fn mss(a: &mut Asm) {
    let set = a.label();
    let lower = a.label();
    let least = a.label();
    a.ldx(Size::H, R2, R8, conn::MSS);
    a.jmpi(JNE, R2, 0, set);
    a.movi(R2, 1300);
    a.bind(set);
    a.ldx(Size::H, R3, R8, conn::MSS_IN);
    a.jmpi(JEQ, R3, 0, lower);
    a.jmp(JGE, R3, R2, lower);
    a.mov(R2, R3);
    a.bind(lower);
    a.jmpi(JGE, R2, 500, least);
    a.movi(R2, 500);
    a.bind(least);
    a.stx(Size::DW, R7, scr::SEG, R2);
}

/// The first ACK of a connection whose handshake the box saw (not made
/// mid-stream): what a controller of its window starts from (the scale
/// only where both sides sent the option; a subflow of MPTCP, [`ST_MPTCP`],
/// only where both sent an option of MPTCP; its allowance; its rounds; the
/// edge of the handshake, not to go below). r2 the MSS; r2 to r4 used.
fn control(a: &mut Asm) {
    let done = a.label();
    let scaled = a.label();
    let unscaled = a.label();
    let cap = a.label();
    let plain = a.label();
    a.ldx(Size::B, R3, R8, conn::FLAGS);
    a.alui(AND, R3, i32::from(CN_PACEONLY));
    a.jmpi(JNE, R3, 0, done);
    a.ldx(Size::B, R3, R8, conn::STATE);
    a.mov(R4, R3);
    a.alui(AND, R4, i32::from(ST_CTRL));
    a.jmpi(JNE, R4, 0, done);
    a.alui(OR, R3, i32::from(ST_CTRL));
    a.ldx(Size::B, R4, R8, conn::HS_OUT);
    a.alui(AND, R4, i32::from(HS_MP));
    a.jmpi(JEQ, R4, 0, plain);
    a.ldx(Size::B, R4, R8, conn::HS_IN);
    a.alui(AND, R4, i32::from(HS_MP));
    a.jmpi(JEQ, R4, 0, plain);
    a.alui(OR, R3, i32::from(ST_MPTCP));
    a.bind(plain);
    a.stx(Size::B, R8, conn::STATE, R3);
    a.ldx(Size::B, R3, R8, conn::HS_OUT);
    a.alui(AND, R3, i32::from(HS_WS));
    a.jmpi(JEQ, R3, 0, unscaled);
    a.ldx(Size::B, R3, R8, conn::HS_IN);
    a.alui(AND, R3, i32::from(HS_WS));
    a.jmpi(JNE, R3, 0, scaled);
    a.bind(unscaled);
    a.sti(Size::B, R8, conn::RSHIFT, 0);
    a.bind(scaled);
    a.ldx(Size::DW, R3, R10, S_CTL);
    a.ldx(Size::W, R3, R3, ctl::INIT_CAP);
    a.jmpi(JNE, R3, 0, cap);
    a.mov(R3, R2);
    a.alui(LSH, R3, 4);
    a.bind(cap);
    a.stx(Size::W, R8, conn::CAP, R3);
    a.ldx(Size::W, R3, R8, conn::SND_NXT);
    a.stx(Size::W, R8, conn::ROUND_END, R3);
    // Not at its allowance yet.
    a.ldx(Size::W, R3, R8, conn::ROUND_NO);
    a.alui(ADD, R3, -2);
    a.stx(Size::W, R8, conn::LIM_ROUND, R3);
    // Its first allowance is held like one reached.
    a.ldx(Size::DW, R3, R7, scr::NOW);
    a.stx(Size::DW, R8, conn::LIM_NS, R3);
    a.ldx(Size::DW, R3, R7, scr::HDRW);
    a.alui(RSH, R3, 16);
    a.stx(Size::W, R8, conn::LAST_RAW, R3);
    a.ldx(Size::W, R3, R8, conn::SND_UNA);
    a.stx(Size::W, R8, conn::SACK_HI, R3);
    a.ldx(Size::W, R3, R8, conn::ISN);
    a.ldx(Size::W, R4, R8, conn::SYN_WIN);
    a.alu(ADD, R3, R4);
    a.alui(ADD, R3, 1);
    a.stx(Size::W, R8, conn::RE_ADV, R3);
    a.bind(done);
}

/// The SACK option of the ACK: r9 = the highest right edge of its blocks
/// within (ack, snd_nxt] (the ACK where none); `scr::X[0]` = the bytes of a
/// D-SACK block (RFC 2883: a first block below the cumulative ACK, or
/// inside the second block, as `tcp_check_dsack` tells them) | 1 << 32
/// where it has the option (it is no duplicate ACK then). Edges beyond what
/// was sent and D-SACK blocks are no right edges. A block the frame does
/// not hold ends them. r0 to r5 used.
fn sack_walk(a: &mut Asm) {
    let none = a.label();
    let walk = a.label();
    let found = a.label();
    let walked = a.label();
    // The options: none, or not even one block.
    a.ldx(Size::DW, R2, R7, scr::HDRW);
    a.alui(RSH, R2, 8);
    a.alui(AND, R2, 0xff);
    a.jmpi(JLT, R2, 30, none);
    a.jmpi(JNE, R2, 32, walk);
    a.ldx(Size::DW, R2, R7, scr::L4);
    a.zext32(R2);
    a.alui(ADD, R2, 20);
    load_at(a, S_OPT, 4, none);
    a.ldx(Size::W, R2, R10, S_OPT);
    a.jmpi(JEQ, R2, NOP_NOP_TS, none);
    a.bind(walk);
    a.ldx(Size::DW, R9, R7, scr::L4);
    a.zext32(R9);
    a.alui(ADD, R9, 20);
    for _ in 0..SACK_STEPS {
        let stepped = a.label();
        option(a, none, stepped);
        a.jmpi(JEQ, R2, OPT_SACK, found);
        a.alu(ADD, R9, R3);
        a.bind(stepped);
    }
    a.ja(none);

    // The option (r9 its offset, r3 its length): `scr::X[1]` = its offset |
    // its blocks << 32. r9 = the highest right edge from here on; the first
    // two blocks into `scr::X[2]` and `scr::X[3]` (left << 32 | right).
    a.bind(found);
    a.alui(ADD, R3, -2);
    a.alui(RSH, R3, 3);
    a.alui(LSH, R3, 32);
    a.alu(OR, R3, R9);
    a.stx(Size::DW, R7, scr::X[1], R3);
    a.ldx(Size::DW, R9, R7, scr::ACK);
    // After how many blocks the walk ended: none, the first, the first two
    // (or more).
    let ended = [a.label(), a.label(), a.label()];
    for (b, n) in (0..SACK_BLOCKS).zip(0_i32..) {
        let stop = ended[b.min(2)];
        let edge = a.label();
        a.ldx(Size::DW, R2, R7, scr::X[1]);
        a.mov(R3, R2);
        a.alui(RSH, R3, 32);
        a.jmpi(JLE, R3, n, stop);
        a.zext32(R2);
        a.alui(ADD, R2, 2 + 8 * n);
        load_at(a, S_OPT, 8, stop);
        a.ldx(Size::W, R4, R10, S_OPT);
        a.swap32(R4);
        a.ldx(Size::W, R5, R10, S_OPT + 4);
        a.swap32(R5);
        if b < 2 {
            a.mov(R0, R4);
            a.alui(LSH, R0, 32);
            a.alu(OR, R0, R5);
            a.stx(Size::DW, R7, scr::X[2 + b], R0);
        }
        not_before(a, R9, R5, R0, edge);
        a.ldx(Size::W, R1, R8, conn::SND_NXT);
        before(a, R1, R5, R0, edge);
        a.mov(R9, R5);
        a.bind(edge);
    }
    // The D-SACK: r1 = the left edge of the first block, r2 its right one,
    // r3 the bytes; from both blocks, or the first alone.
    let dsack = a.label();
    let no_dsack = a.label();
    let has = a.label();
    a.bind(ended[2]);
    first_block(a, no_dsack);
    a.ldx(Size::DW, R3, R7, scr::ACK);
    before(a, R1, R3, R0, dsack);
    // Inside the second block.
    a.ldx(Size::DW, R4, R7, scr::X[3]);
    a.mov(R3, R4);
    a.alui(RSH, R3, 32);
    a.zext32(R4);
    before(a, R4, R2, R0, no_dsack);
    before(a, R1, R3, R0, no_dsack);
    a.ja(dsack);
    a.bind(ended[1]);
    first_block(a, no_dsack);
    a.ldx(Size::DW, R3, R7, scr::ACK);
    not_before(a, R1, R3, R0, no_dsack);
    a.bind(dsack);
    a.mov(R3, R2);
    a.alu32(SUB, R3, R1);
    a.ja(has);
    a.bind(ended[0]);
    a.bind(no_dsack);
    a.movi(R3, 0);
    a.bind(has);
    a.movi(R2, 1);
    a.alui(LSH, R2, 32);
    a.alu(OR, R3, R2);
    a.stx(Size::DW, R7, scr::X[0], R3);
    a.ja(walked);

    a.bind(none);
    a.ldx(Size::DW, R9, R7, scr::ACK);
    a.movi(R3, 0);
    a.stx(Size::DW, R7, scr::X[0], R3);
    a.bind(walked);
}

/// r1 = the left edge of the first SACK block, r2 its right one; on to
/// `empty` where it holds nothing. r0 used.
fn first_block(a: &mut Asm, empty: Label) {
    a.ldx(Size::DW, R2, R7, scr::X[2]);
    a.mov(R1, R2);
    a.alui(RSH, R1, 32);
    a.zext32(R2);
    not_before(a, R1, R2, R0, empty);
}

/// The cumulative ACK and what left the network (r9 the highest right
/// edge of the SACK blocks): new data acked (into [`S_ACKED`]; the credit
/// of the duplicate ACKs shrinks by it), a duplicate ACK (without SACK
/// blocks a segment left: credit), an old ACK (on to `next`, as it is);
/// then what left up to max(ACK, highest SACK), at most what was sent,
/// leaves the sum once: delivered.
fn acked(a: &mut Asm, lanes: bool, next: Label) {
    let not_new = a.label();
    let counted = a.label();
    let old = a.label();
    a.movi(R3, 0);
    a.stx(Size::DW, R7, S_ACKED, R3);
    // r1 = ack, r2 = snd_una, r0 = snd_nxt.
    a.ldx(Size::DW, R1, R7, scr::ACK);
    a.ldx(Size::W, R2, R8, conn::SND_UNA);
    a.ldx(Size::W, R0, R8, conn::SND_NXT);
    not_before(a, R2, R1, R3, not_new);
    // r4 = acked: up to the ACK, at most what was sent.
    let upto = a.label();
    let positive = a.label();
    a.mov(R4, R1);
    not_before(a, R0, R1, R3, upto);
    a.mov(R4, R0);
    a.bind(upto);
    a.alu32(SUB, R4, R2);
    a.jmp32i(JLT, R4, HALF, positive);
    a.movi(R4, 0);
    a.bind(positive);
    a.stx(Size::DW, R7, S_ACKED, R4);
    a.stx(Size::W, R8, conn::SND_UNA, R1);
    let spent = a.label();
    let credited = a.label();
    a.ldx(Size::W, R3, R8, conn::CREDIT);
    a.jmp(JLE, R3, R4, spent);
    a.alu(SUB, R3, R4);
    a.ja(credited);
    a.bind(spent);
    a.movi(R3, 0);
    a.bind(credited);
    a.stx(Size::W, R8, conn::CREDIT, R3);
    a.ldx(Size::W, R3, R8, conn::SACK_HI);
    not_before(a, R3, R1, R4, counted);
    a.stx(Size::W, R8, conn::SACK_HI, R1);
    a.ja(counted);
    // A duplicate ACK: the same ACK, no data, the same window, no FIN,
    // something in flight.
    a.bind(not_new);
    a.jmp(JNE, R1, R2, old);
    a.ldx(Size::DW, R3, R7, scr::PAY);
    a.jmpi(JNE, R3, 0, counted);
    a.ldx(Size::DW, R3, R7, scr::HDRW);
    a.mov(R4, R3);
    a.alui(AND, R4, FIN);
    a.jmpi(JNE, R4, 0, counted);
    a.alui(RSH, R3, 16);
    a.ldx(Size::W, R4, R8, conn::LAST_RAW);
    a.jmp(JNE, R3, R4, counted);
    not_before(a, R1, R0, R3, counted);
    a.ldx(Size::DW, R3, R7, scr::X[0]);
    a.alui(RSH, R3, 32);
    a.jmpi(JNE, R3, 0, counted);
    a.ldx(Size::W, R3, R8, conn::CREDIT);
    a.ldx(Size::DW, R4, R7, scr::SEG);
    a.alu(ADD, R3, R4);
    a.mov(R5, R0);
    a.alu32(SUB, R5, R1);
    a.jmp(JGT, R3, R5, counted);
    a.stx(Size::W, R8, conn::CREDIT, R3);
    a.ja(counted);
    a.bind(old);
    before(a, R1, R2, R3, next);
    a.bind(counted);

    // The highest SACKed sequence.
    let sacked = a.label();
    a.ldx(Size::DW, R3, R7, scr::X[0]);
    a.alui(RSH, R3, 32);
    a.jmpi(JEQ, R3, 0, sacked);
    a.ldx(Size::W, R3, R8, conn::SACK_HI);
    not_before(a, R3, R9, R4, sacked);
    a.stx(Size::W, R8, conn::SACK_HI, R9);
    a.bind(sacked);
    // r2 = what left the network: max(snd_una, sack_hi), at most snd_nxt.
    let above = a.label();
    let below = a.label();
    let left = a.label();
    a.ldx(Size::W, R2, R8, conn::SND_UNA);
    a.ldx(Size::W, R3, R8, conn::SACK_HI);
    not_before(a, R2, R3, R4, above);
    a.mov(R2, R3);
    a.bind(above);
    a.ldx(Size::W, R0, R8, conn::SND_NXT);
    not_before(a, R0, R2, R4, below);
    a.mov(R2, R0);
    a.bind(below);
    a.ldx(Size::W, R3, R8, conn::M);
    not_before(a, R3, R2, R4, left);
    a.stx(Size::W, R8, conn::M, R2);
    a.alu32(SUB, R2, R3);
    a.ldx(Size::DW, R4, R8, conn::DELIVERED);
    a.alu(ADD, R4, R2);
    a.stx(Size::DW, R8, conn::DELIVERED, R4);
    add(a, stat::DELIVERED, R2);
    a.movi(R4, 0);
    a.alu(SUB, R4, R2);
    fly_add(a, lanes, fly::INFLIGHT, R4, R3);
    a.bind(left);
}

/// Per ACK: the segments of a D-SACK block (also as those the window of
/// the tunnel answers for, where the box rewrites the connection's,
/// [`ST_OURS`]), the window, the ACK; the
/// tunnel's in flight (its sum and count, the peak of the epoch; with
/// lanes its lane's, less the lane's bias: the daemon adds the lanes up)
/// and the
/// RTT of the timed segment where this ACK covers it (the lowest and the
/// highest of the epoch), in the slot of the epoch the daemon names (two
/// straight copies, one per slot).
fn per_ack(a: &mut Asm, lanes: Option<PacerLanes>) {
    let no_dsack = a.label();
    a.ldx(Size::DW, R2, R7, scr::X[0]);
    a.zext32(R2);
    a.jmpi(JEQ, R2, 0, no_dsack);
    a.ldx(Size::DW, R3, R7, scr::SEG);
    a.alu(ADD, R2, R3);
    a.alui(ADD, R2, -1);
    a.alu(DIV, R2, R3);
    add(a, stat::DSACK_SEGS, R2);
    a.ldx(Size::B, R3, R8, conn::STATE);
    a.alui(AND, R3, i32::from(ST_OURS));
    a.jmpi(JEQ, R3, 0, no_dsack);
    add(a, stat::DSACK_CTL, R2);
    a.bind(no_dsack);
    a.ldx(Size::DW, R2, R7, scr::HDRW);
    a.alui(RSH, R2, 16);
    a.stx(Size::W, R8, conn::LAST_RAW, R2);
    add1(a, stat::ACKS, R2);

    // r1 = the epoch, r9 = the tunnel's in flight (its sum less what the
    // daemon found too much in it; with lanes the lane's).
    a.ldx(Size::DW, R1, R10, S_CTL);
    if lanes.is_some() {
        a.ldx(Size::DW, R2, R7, scr::LCTL + ctl_lane::BIAS);
    } else {
        a.ldx(Size::DW, R2, R1, ctl::BIAS);
    }
    a.ldx(Size::W, R1, R1, ctl::EPOCH);
    fly_load(a, lanes.is_some(), fly::INFLIGHT, R9);
    a.alu(SUB, R9, R2);
    add(a, stat::FSUM, R9);
    add1(a, stat::FCNT, R2);

    // The RTT: r5 = 1 and r4 = it (units of 1024 ns) where this ACK covers
    // the timed segment, from when it left (one per round, Karn).
    let no_rtt = a.label();
    a.movi(R5, 0);
    a.movi(R4, 0);
    a.ldx(Size::DW, R2, R8, conn::RTT_MARK);
    a.jmpi(JEQ, R2, 0, no_rtt);
    a.mov(R3, R2);
    a.alui(RSH, R3, 32);
    a.ldx(Size::DW, R0, R7, scr::ACK);
    before(a, R0, R3, R0, no_rtt);
    a.sti(Size::DW, R8, conn::RTT_MARK, 0);
    a.ldx(Size::DW, R4, R7, scr::NOW);
    a.alui(RSH, R4, 10);
    a.alu32(SUB, R4, R2);
    a.jmp32i(JGE, R4, HALF, no_rtt);
    a.movi(R5, 1);
    add(a, stat::RTT_SUM, R4);
    add(a, stat::RTT_CNT, R5);
    a.bind(no_rtt);

    let odd = a.label();
    let slotted = a.label();
    a.mov(R2, R1);
    a.alui(AND, R2, 1);
    a.jmpi(JNE, R2, 0, odd);
    slot(a, 0);
    a.ja(slotted);
    a.bind(odd);
    slot(a, 1);
    a.bind(slotted);
}

/// The epoch fields of slot `s` of the counters (this CPU's copy): a new
/// epoch (r1) starts them empty; the
/// peak in flight (r9, signed); the RTT r4 where r5 is not 0. r2 used.
fn slot(a: &mut Asm, s: usize) {
    let same = a.label();
    let peak = a.label();
    let done = a.label();
    a.ldx(Size::DW, R2, R7, stat::EP[s]);
    a.jmp(JEQ, R2, R1, same);
    a.stx(Size::DW, R7, stat::EP[s], R1);
    a.movi(R2, -1);
    a.stx(Size::DW, R7, stat::RTT_MIN[s], R2);
    a.sti(Size::DW, R7, stat::RTT_MAX[s], 0);
    a.sti(Size::DW, R7, stat::FMAX[s], 0);
    a.bind(same);
    a.ldx(Size::DW, R2, R7, stat::FMAX[s]);
    a.jmp(JSLE, R9, R2, peak);
    a.stx(Size::DW, R7, stat::FMAX[s], R9);
    a.bind(peak);
    a.jmpi(JEQ, R5, 0, done);
    let lowest = a.label();
    a.ldx(Size::DW, R2, R7, stat::RTT_MIN[s]);
    a.jmp(JLE, R2, R4, lowest);
    a.stx(Size::DW, R7, stat::RTT_MIN[s], R4);
    a.bind(lowest);
    a.ldx(Size::DW, R2, R7, stat::RTT_MAX[s]);
    a.jmp(JGE, R2, R4, done);
    a.stx(Size::DW, R7, stat::RTT_MAX[s], R4);
    a.bind(done);
}

/// The local FIN acked: the connection ends (on to `next`). The rounds of
/// the connection: one ends where the data sent at its start is acked (the
/// pacing interval of the next, [`pace_interval`]); the most it had in
/// flight in a round. Made mid-stream, on to `next` (never rewritten: no
/// scale seen). Whether it is at its allowance: the sender used the window
/// up to the edge the box set.
fn rounds(a: &mut Asm, lanes: Option<PacerLanes>, next: Label) {
    let open = a.label();
    a.ldx(Size::B, R2, R8, conn::HS_OUT);
    a.alui(AND, R2, i32::from(HS_FIN));
    a.jmpi(JEQ, R2, 0, open);
    a.ldx(Size::DW, R2, R7, scr::ACK);
    a.ldx(Size::W, R3, R8, conn::SND_NXT);
    before(a, R2, R3, R4, open);
    retire(a, lanes.is_some());
    a.ja(next);
    a.bind(open);

    // r0 = snd_nxt, r9 = in flight (not below 0).
    let positive = a.label();
    a.ldx(Size::W, R0, R8, conn::SND_NXT);
    a.ldx(Size::W, R2, R8, conn::M);
    a.mov(R9, R0);
    a.alu32(SUB, R9, R2);
    a.jmp32i(JLT, R9, HALF, positive);
    a.movi(R9, 0);
    a.bind(positive);
    let in_round = a.label();
    let was = a.label();
    let streak = a.label();
    a.ldx(Size::DW, R2, R7, scr::ACK);
    a.ldx(Size::W, R3, R8, conn::ROUND_END);
    before(a, R2, R3, R4, in_round);
    a.ldx(Size::W, R2, R8, conn::LIM_ROUND);
    a.ldx(Size::W, R3, R8, conn::ROUND_NO);
    a.jmp(JEQ, R2, R3, was);
    a.sti(Size::B, R8, conn::LIM_STREAK, 0);
    a.ja(streak);
    a.bind(was);
    a.ldx(Size::B, R2, R8, conn::LIM_STREAK);
    a.jmpi(JGE, R2, 255, streak);
    a.alui(ADD, R2, 1);
    a.stx(Size::B, R8, conn::LIM_STREAK, R2);
    a.bind(streak);
    slow_start(a);
    a.alui(ADD, R3, 1);
    a.stx(Size::W, R8, conn::ROUND_NO, R3);
    a.stx(Size::W, R8, conn::ROUND_END, R0);
    a.ldx(Size::W, R2, R8, conn::MAX_IN);
    a.stx(Size::W, R8, conn::LAST_MAX_IN, R2);
    a.sti(Size::W, R8, conn::MAX_IN, 0);
    pace_interval(a, lanes);
    a.bind(in_round);
    let most = a.label();
    a.ldx(Size::W, R2, R8, conn::MAX_IN);
    a.jmp(JGE, R2, R9, most);
    a.stx(Size::W, R8, conn::MAX_IN, R9);
    a.bind(most);
    // Made mid-stream: never rewritten (no scale seen).
    a.ldx(Size::B, R2, R8, conn::FLAGS);
    a.alui(AND, R2, i32::from(CN_PACEONLY));
    a.jmpi(JNE, R2, 0, next);

    // At its allowance: the sender used the window up to the edge the box
    // set (a Linux sender defers up to 1 ms to send TSO bursts: sticky for
    // the round).
    let below = a.label();
    a.ldx(Size::B, R2, R8, conn::STATE);
    a.alui(AND, R2, i32::from(ST_OURS));
    a.jmpi(JEQ, R2, 0, below);
    a.ldx(Size::W, R2, R8, conn::SND_NXT);
    a.ldx(Size::DW, R3, R7, scr::SEG);
    a.alui(LSH, R3, 1);
    a.alu32(ADD, R2, R3);
    a.ldx(Size::W, R3, R8, conn::RE_ADV);
    before(a, R2, R3, R4, below);
    a.ldx(Size::W, R2, R8, conn::ROUND_NO);
    a.stx(Size::W, R8, conn::LIM_ROUND, R2);
    a.ldx(Size::DW, R2, R7, scr::NOW);
    a.stx(Size::DW, R8, conn::LIM_NS, R2);
    a.bind(below);
    let unlimited = a.label();
    a.ldx(Size::W, R2, R8, conn::ROUND_NO);
    a.ldx(Size::W, R3, R8, conn::LIM_ROUND);
    a.alu32(SUB, R2, R3);
    a.jmp32i(JSGT, R2, 1, unlimited);
    if lanes.is_some() {
        // Its lane's window bound it (lim_acks of the lane), or the
        // tunnel's (lim_acks_t).
        let counted = a.label();
        let tunnel = a.label();
        a.ldx(Size::B, R2, R8, conn::BOUND);
        a.jmpi(JEQ, R2, 0, tunnel);
        add1(a, stat::LIM_ACKS, R2);
        a.ja(counted);
        a.bind(tunnel);
        add1(a, stat::LIM_ACKS_T, R2);
        a.bind(counted);
    } else {
        add1(a, stat::LIM_ACKS, R2);
    }
    a.ldx(Size::DW, R2, R10, S_CTL);
    a.ldx(Size::W, R2, R2, ctl::EPOCH);
    a.ldx(Size::W, R3, R8, conn::BULK_EPOCH);
    a.jmp(JEQ, R3, R2, unlimited);
    a.stx(Size::W, R8, conn::BULK_EPOCH, R2);
    add1(a, stat::BULK, R2);
    a.bind(unlimited);
}

/// r5 = 1 where the round that ends (r8) was one of slow start (it grew
/// what it had in flight by 1.5 or more), the first, or one whose most in
/// flight fell under half that of the round before (bbr's ProbeRTT, an
/// RTO, an idle sender), else 0 (`ss` of the prototype): its next round is
/// paced at the ramp rate, not by what it had in flight. r1, r2, r4 used.
fn slow_start(a: &mut Asm) {
    let done = a.label();
    a.movi(R5, 1);
    a.ldx(Size::W, R1, R8, conn::LAST_MAX_IN);
    a.jmpi(JEQ, R1, 0, done);
    a.ldx(Size::W, R2, R8, conn::MAX_IN);
    a.alui(LSH, R2, 1);
    a.mov(R4, R1);
    a.alui(MUL, R4, 3);
    a.jmp(JGE, R2, R4, done);
    a.jmp(JLT, R2, R1, done);
    a.movi(R5, 0);
    a.bind(done);
}

/// With lanes: r4 (the tunnel's ns per KiB) the slower of it and its
/// lane's (where that is set). r0 used.
fn lane_rate(a: &mut Asm, lanes: Option<PacerLanes>) {
    if lanes.is_none() {
        return;
    }
    let kept = a.label();
    a.ldx(Size::W, R0, R7, scr::LCTL + ctl_lane::NPK);
    a.jmp(JLE, R0, R4, kept);
    a.mov(R4, R0);
    a.bind(kept);
}

/// `out` = the share per connection: the tunnel's (`fair`), with lanes the
/// lower of it and its lane's (where that is set); `t` used.
fn fair(a: &mut Asm, lanes: Option<PacerLanes>, out: u8, t: u8) {
    a.ldx(Size::DW, out, R10, S_CTL);
    a.ldx(Size::W, out, out, ctl::FAIR);
    if lanes.is_none() {
        return;
    }
    let kept = a.label();
    a.ldx(Size::W, t, R7, scr::LCTL + ctl_lane::FAIR);
    a.jmpi(JEQ, t, 0, kept);
    a.jmp(JGE, t, out, kept);
    a.mov(out, t);
    a.bind(kept);
}

/// The pacing interval of the connection (r8) for its next round (DESIGN
/// 1.3; r5 = [`slow_start`]), its `ns_per_kib` and `at_cap`: at its
/// allowance for 2 rounds, by its cap (`cap_k / cap`, the window binds and
/// pacing only removes bursts; at_cap 1); past its slow start, by what it
/// had in flight (`cap_k / last_max_in`; at_cap 2); both no slower than
/// the share of the line (`bhat_npk`). Else ramping (`ramp_k /
/// last_max_in`, no slower than the free line, `free_npk`; at_cap 0). A
/// zero is no bound (a division by 0 gives 0 in BPF). r1 to r5 used.
fn pace_interval(a: &mut Asm, lanes: Option<PacerLanes>) {
    let second = a.label();
    let ramp = a.label();
    let bound = a.label();
    let lower = a.label();
    let clamp = a.label();
    let done = a.label();
    a.ldx(Size::DW, R1, R10, S_CTL);
    a.ldx(Size::B, R2, R8, conn::LIM_STREAK);
    a.jmpi(JLT, R2, 2, second);
    a.ldx(Size::W, R2, R8, conn::CAP);
    a.jmpi(JEQ, R2, 0, second);
    a.ldx(Size::DW, R3, R1, ctl::CAP_K);
    a.alu(DIV, R3, R2);
    a.ldx(Size::W, R4, R1, ctl::BHAT_NPK);
    lane_rate(a, lanes);
    a.movi(R5, 1);
    a.ja(bound);
    a.bind(second);
    a.ldx(Size::W, R2, R8, conn::LAST_MAX_IN);
    a.jmpi(JNE, R5, 0, ramp);
    a.jmpi(JEQ, R2, 0, ramp);
    a.ldx(Size::DW, R3, R1, ctl::CAP_K);
    a.alu(DIV, R3, R2);
    a.ldx(Size::W, R4, R1, ctl::BHAT_NPK);
    lane_rate(a, lanes);
    a.movi(R5, 2);
    a.ja(bound);
    a.bind(ramp);
    a.ldx(Size::DW, R3, R1, ctl::RAMP_K);
    a.alu(DIV, R3, R2);
    a.ldx(Size::W, R4, R1, ctl::FREE_NPK);
    a.movi(R5, 0);
    // r3 = the lower of r3 and r4 where neither is 0, else the other; at
    // most 32 bits. r5 = at_cap.
    a.bind(bound);
    a.jmpi(JEQ, R4, 0, clamp);
    a.jmpi(JEQ, R3, 0, lower);
    a.jmp(JLE, R3, R4, clamp);
    a.bind(lower);
    a.mov(R3, R4);
    a.bind(clamp);
    a.mov(R2, R3);
    a.alui(RSH, R2, 32);
    a.jmpi(JEQ, R2, 0, done);
    a.movi(R3, -1);
    a.zext32(R3);
    a.bind(done);
    a.stx(Size::W, R8, conn::NS_PER_KIB, R3);
    a.stx(Size::B, R8, conn::AT_CAP, R5);
}

/// The window of the ACK of a connection (r8) whose handshake the box saw.
/// Where the box acts ([`CF_ON`], not [`CF_MEASURE`], the lease holds) and
/// it is no subflow of MPTCP ([`ST_MPTCP`]): the allowance of the
/// connection ([`allowance`]) and the edge it gives ([`edge`]: the window
/// rewritten where that is left of the receiver's, on to `next`; on to
/// `drop` where the checksum could not be kept right). Where it does not,
/// for a subflow of MPTCP (its window is that of the MPTCP connection,
/// right of the connection's DATA_ACK and shared by all its subflows: an
/// allowance of the subflow's own would hold the whole connection to it),
/// or where the receiver's edge is the nearer one, the window passes as it
/// is: the edge the sender sees is the receiver's, the one a later rewrite
/// never goes below (`re_adv`), and the connection is not the box's
/// ([`ST_OURS`]). r0 to r5 and r9 used.
fn window(a: &mut Asm, lanes: Option<PacerLanes>, next: Label, drop: Label) {
    let receivers = a.label();
    let release = a.label();
    a.ldx(Size::DW, R1, R10, S_CTL);
    a.ldx(Size::W, R2, R1, ctl::FLAGS);
    a.alui(AND, R2, (CF_ON | CF_MEASURE) as i32);
    a.jmpi(JNE, R2, CF_ON as i32, receivers);
    a.ldx(Size::DW, R2, R1, ctl::LEASE_NS);
    a.ldx(Size::DW, R3, R7, scr::NOW);
    a.jmp(JGT, R3, R2, receivers);
    a.ldx(Size::B, R2, R8, conn::STATE);
    a.alui(AND, R2, i32::from(ST_MPTCP));
    a.jmpi(JNE, R2, 0, receivers);
    allowance(a, lanes);
    edge(a, next, release, drop);
    // r2 = the receiver's edge: the ACK and its window, scaled.
    a.bind(receivers);
    a.ldx(Size::DW, R2, R7, scr::HDRW);
    a.alui(RSH, R2, 16);
    a.ldx(Size::B, R3, R8, conn::RSHIFT);
    a.alu(LSH, R2, R3);
    a.ldx(Size::DW, R3, R7, scr::ACK);
    a.alu32(ADD, R2, R3);
    a.bind(release);
    let kept = a.label();
    a.ldx(Size::W, R3, R8, conn::RE_ADV);
    not_before(a, R3, R2, R4, kept);
    a.stx(Size::W, R8, conn::RE_ADV, R2);
    a.bind(kept);
    a.ldx(Size::B, R2, R8, conn::STATE);
    a.alui(AND, R2, i32::from(!ST_OURS));
    a.stx(Size::B, R8, conn::STATE, R2);
}

/// The allowance of the connection (r8) for this ACK (DESIGN 1.1, 1.4), r2
/// = it, also into its `cap`. The room the others leave it of the window
/// of the tunnel (r9, signed: `allow`, or the cut of the probe in this
/// generation where that is lower, [`tstate::CUT`], less what the others
/// have in flight, the tunnel's less this one's, never below 0). Where it
/// was at its allowance (in this round or the last) and the ACK acked new
/// data, it grows: where the room is more than its cap and twice `slack`,
/// by `grow_k` (16.16) of what was acked, at most that (S a round across
/// the connections, each by its ACKs); where the tunnel is full, toward
/// `fair` by what was acked at most (the others shrink as their room
/// does: the sum stays). Not at its allowance for `hold`, it falls to what
/// it had in flight at most (in this round or the last) and `head` (at
/// least 4 segments: bbr's ProbeRTT, an idle sender). At most the room, or
/// `slack` beyond it where that is below `fair`, at most `fair` then; at
/// least `floor` and 2 segments. r0 to r5 and r9 used.
fn allowance(a: &mut Asm, lanes: Option<PacerLanes>) {
    // r9 = the window of the tunnel.
    let uncut = a.label();
    a.ldx(Size::DW, R1, R10, S_CTL);
    a.ldx(Size::W, R9, R1, ctl::ALLOW);
    a.ldx(Size::DW, R0, R10, S_FLY);
    a.ldx(Size::DW, R2, R0, tstate::CUT);
    a.mov(R3, R2);
    a.alui(RSH, R3, 32);
    a.ldx(Size::DW, R1, R10, S_CTL);
    a.ldx(Size::W, R4, R1, ctl::GENERATION);
    a.alu32i(XOR, R4, CUT_TAG);
    a.jmp(JNE, R3, R4, uncut);
    a.zext32(R2);
    a.jmp(JGE, R2, R9, uncut);
    a.mov(R9, R2);
    a.bind(uncut);
    // r9 = the room the others leave of it.
    let positive = a.label();
    let others = a.label();
    a.ldx(Size::DW, R1, R10, S_CTL);
    match lanes {
        None => fly_load(a, false, fly::INFLIGHT, R2),
        Some(l) => fly_sum(a, l.n, fly::INFLIGHT, R2, R3),
    }
    a.ldx(Size::DW, R3, R1, ctl::BIAS);
    a.alu(SUB, R2, R3);
    a.ldx(Size::W, R3, R8, conn::SND_NXT);
    a.ldx(Size::W, R4, R8, conn::M);
    a.alu32(SUB, R3, R4);
    a.jmp32i(JLT, R3, HALF, positive);
    a.movi(R3, 0);
    a.bind(positive);
    a.alu(SUB, R2, R3);
    a.jmpi(JSGT, R2, 0, others);
    a.movi(R2, 0);
    a.bind(others);
    a.alu(SUB, R9, R2);
    if lanes.is_some() {
        lane_room(a);
    }

    // r2 = the cap: its growth (r4 what was acked), or its validation.
    let bound = a.label();
    let validate = a.label();
    let grow = a.label();
    let added = a.label();
    a.ldx(Size::W, R2, R8, conn::CAP);
    a.ldx(Size::W, R3, R8, conn::ROUND_NO);
    a.ldx(Size::W, R4, R8, conn::LIM_ROUND);
    a.alu32(SUB, R3, R4);
    a.jmp32i(JSGT, R3, 1, validate);
    a.ldx(Size::DW, R4, R7, S_ACKED);
    a.jmpi(JEQ, R4, 0, bound);
    a.ldx(Size::W, R5, R1, ctl::SLACK);
    a.alui(LSH, R5, 1);
    a.alu(ADD, R5, R2);
    a.jmp(JSGT, R9, R5, grow);
    fair(a, lanes, R5, R0);
    a.ldx(Size::DW, R1, R10, S_CTL);
    a.jmp(JGE, R2, R5, bound);
    a.alu(SUB, R5, R2);
    a.jmp(JLE, R5, R4, added);
    a.mov(R5, R4);
    a.ja(added);
    a.bind(grow);
    a.ldx(Size::W, R5, R1, ctl::GROW_K);
    a.alu(MUL, R5, R4);
    a.alui(RSH, R5, 16);
    a.jmp(JLE, R5, R4, added);
    a.mov(R5, R4);
    a.bind(added);
    a.alu(ADD, R2, R5);
    a.ja(bound);
    let held = a.label();
    let most = a.label();
    let head = a.label();
    a.bind(validate);
    a.ldx(Size::W, R4, R1, ctl::HOLD);
    a.jmpi(JNE, R4, 0, held);
    a.movi(R4, HOLD_DEFAULT_NS as i32);
    a.bind(held);
    a.ldx(Size::DW, R5, R7, scr::NOW);
    a.ldx(Size::DW, R0, R8, conn::LIM_NS);
    a.alu(SUB, R5, R0);
    a.jmp(JLE, R5, R4, bound);
    a.ldx(Size::W, R4, R8, conn::LAST_MAX_IN);
    a.ldx(Size::W, R5, R8, conn::MAX_IN);
    a.jmp(JGE, R4, R5, most);
    a.mov(R4, R5);
    a.bind(most);
    a.ldx(Size::W, R5, R1, ctl::HEAD);
    a.ldx(Size::DW, R0, R7, scr::SEG);
    a.alui(LSH, R0, 2);
    a.jmp(JGE, R5, R0, head);
    a.mov(R5, R0);
    a.bind(head);
    a.alu(ADD, R4, R5);
    a.jmp(JLE, R2, R4, bound);
    a.mov(R2, R4);
    a.bind(bound);

    // Its bounds (signed: the room may be below 0).
    let room = a.label();
    let lower = a.label();
    let floor = a.label();
    let two = a.label();
    fair(a, lanes, R4, R0);
    a.ldx(Size::DW, R1, R10, S_CTL);
    a.mov(R5, R9);
    a.jmp(JSLE, R4, R5, room);
    a.ldx(Size::W, R5, R1, ctl::SLACK);
    a.alu(ADD, R5, R9);
    a.jmp(JSGT, R4, R5, room);
    a.mov(R5, R4);
    a.bind(room);
    a.jmp(JSLE, R2, R5, lower);
    a.mov(R2, R5);
    a.bind(lower);
    a.ldx(Size::W, R4, R1, ctl::FLOOR);
    a.jmp(JSLE, R4, R2, floor);
    a.mov(R2, R4);
    a.bind(floor);
    a.ldx(Size::DW, R4, R7, scr::SEG);
    a.alui(LSH, R4, 1);
    a.jmp(JSLE, R4, R2, two);
    a.mov(R2, R4);
    a.bind(two);
    a.stx(Size::W, R8, conn::CAP, R2);
}

/// With lanes: r9 (the room the tunnel's window leaves the connection, r3
/// what it has in flight) the smaller of it and the room its lane's window
/// leaves it (that less what the lane's others have in flight), where its
/// lane has a window; which one bound it into its `bound`. r0, r2, r4 used.
fn lane_room(a: &mut Asm) {
    let tunnel = a.label();
    let others = a.label();
    let done = a.label();
    a.ldx(Size::W, R4, R7, scr::LCTL + ctl_lane::ALLOW);
    a.jmpi(JEQ, R4, 0, tunnel);
    fly_load(a, true, fly::INFLIGHT, R2);
    a.ldx(Size::DW, R0, R7, scr::LCTL + ctl_lane::BIAS);
    a.alu(SUB, R2, R0);
    a.alu(SUB, R2, R3);
    a.jmpi(JSGT, R2, 0, others);
    a.movi(R2, 0);
    a.bind(others);
    a.alu(SUB, R4, R2);
    a.jmp(JSLE, R9, R4, tunnel);
    a.mov(R9, R4);
    a.sti(Size::B, R8, conn::BOUND, 1);
    a.ja(done);
    a.bind(tunnel);
    a.sti(Size::B, R8, conn::BOUND, 0);
    a.bind(done);
}

/// The edge of the connection (r8) for the allowance r2 (DESIGN 1.1): the
/// allowance beyond what left the network (the highest SACKed sequence,
/// or the ACK and a segment per duplicate ACK without SACK blocks,
/// `credit`, at most the allowance: anchored at the ACK alone the repair
/// of a hole would open a whole allowance at once, a burst at the
/// sender's line rate into the bottleneck), never left of the edge the
/// sender has (`re_adv`: held there), never right of the receiver's (on to
/// `release` with r2 = that, the frame as it was). The window of the ACK
/// says it in units of the scale: a held edge rounded down (by less than a
/// unit, the truncation RFC 7323 2.4 has senders accept; rounded up it
/// would creep right on every ACK), one that grows rounded up, never a
/// zero window; at least the receiver's window, the frame as it was. Then
/// the TCP checksum kept right: where it could not be, on to `drop` (the
/// sender never sees the frame); where the window could not be written,
/// as it was. The new edge into `re_adv`, the connection the box's
/// ([`ST_OURS`]); on to `next`. r0 to r5 and r9 used.
fn edge(a: &mut Asm, next: Label, release: Label, drop: Label) {
    // r5 = the anchor: the highest SACKed sequence, or the ACK and the
    // credit where that is ahead.
    let credit = a.label();
    let anchored = a.label();
    a.ldx(Size::W, R3, R8, conn::CREDIT);
    a.jmp(JLE, R3, R2, credit);
    a.mov(R3, R2);
    a.bind(credit);
    a.ldx(Size::DW, R4, R7, scr::ACK);
    a.alu32(ADD, R3, R4);
    a.ldx(Size::W, R5, R8, conn::SACK_HI);
    not_before(a, R5, R3, R0, anchored);
    a.mov(R5, R3);
    a.bind(anchored);
    // r5 = the edge it wants; held at re_adv where that is ahead (r9 = 1).
    let free = a.label();
    a.alu32(ADD, R5, R2);
    a.movi(R9, 0);
    a.ldx(Size::W, R3, R8, conn::RE_ADV);
    not_before(a, R5, R3, R0, free);
    a.mov(R5, R3);
    a.movi(R9, 1);
    a.bind(free);
    // r1 = the scale, r0 = the window of the ACK, r2 = the receiver's edge.
    a.ldx(Size::B, R1, R8, conn::RSHIFT);
    a.ldx(Size::DW, R0, R7, scr::HDRW);
    a.alui(RSH, R0, 16);
    a.mov(R2, R0);
    a.alu(LSH, R2, R1);
    a.ldx(Size::DW, R3, R7, scr::ACK);
    a.alu32(ADD, R2, R3);
    not_before(a, R5, R2, R4, release);
    // r4 = the window for it.
    let rounded = a.label();
    let some = a.label();
    a.mov(R4, R5);
    a.alu32(SUB, R4, R3);
    a.jmpi(JNE, R9, 0, rounded);
    a.movi(R3, 1);
    a.alu(LSH, R3, R1);
    a.alui(ADD, R3, -1);
    a.alu(ADD, R4, R3);
    a.bind(rounded);
    a.alu(RSH, R4, R1);
    a.jmpi(JNE, R4, 0, some);
    a.movi(R4, 1);
    a.bind(some);
    a.jmp(JGE, R4, R0, release);
    // The edges (the box's as the window gives it) onto the stack; the
    // window into the frame, as on the wire.
    a.stx(Size::DW, R7, S_RCV_EDGE, R2);
    a.mov(R9, R4);
    a.alu(LSH, R4, R1);
    a.ldx(Size::DW, R3, R7, scr::ACK);
    a.alu32(ADD, R4, R3);
    a.stx(Size::DW, R7, S_EDGE, R4);
    a.mov(R2, R9);
    a.swap16(R2);
    a.stx(Size::H, R7, scr::OPT, R2);
    let stored = a.label();
    a.mov(R1, R6);
    a.ldx(Size::DW, R2, R7, scr::L4);
    a.zext32(R2);
    a.alui(ADD, R2, TCP_WINDOW);
    a.mov(R3, R7);
    a.alui(ADD, R3, i32::from(scr::OPT));
    a.movi(R4, 2);
    a.movi(R5, 0);
    a.call(SKB_STORE_BYTES);
    a.jmpi(JEQ, R0, 0, stored);
    a.ldx(Size::DW, R2, R7, S_RCV_EDGE);
    a.ja(release);
    // The checksum: the old and the new window as on the wire (16 bits at
    // an even offset of the header).
    a.bind(stored);
    a.mov(R1, R6);
    a.ldx(Size::DW, R2, R7, scr::L4);
    a.zext32(R2);
    a.alui(ADD, R2, TCP_CHECK);
    a.ldx(Size::DW, R3, R7, scr::HDRW);
    a.alui(RSH, R3, 16);
    a.swap16(R3);
    a.mov(R4, R9);
    a.swap16(R4);
    a.movi(R5, 2);
    a.call(L4_CSUM_REPLACE);
    a.jmpi(JNE, R0, 0, drop);
    let kept = a.label();
    a.ldx(Size::DW, R2, R7, S_EDGE);
    a.ldx(Size::W, R3, R8, conn::RE_ADV);
    not_before(a, R3, R2, R4, kept);
    a.stx(Size::W, R8, conn::RE_ADV, R2);
    a.bind(kept);
    a.ldx(Size::B, R2, R8, conn::STATE);
    a.alui(OR, R2, i32::from(ST_OURS));
    a.stx(Size::B, R8, conn::STATE, R2);
    add1(a, stat::REWRITTEN, R2);
    a.ja(next);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_switch_of_the_hold_is_a_target_and_a_window() {
        assert_eq!(parse_hold("45,3000"), Ok((45, 3000, None)));
        assert_eq!(parse_hold(" 1 , 600000 "), Ok((1, 600_000, None)));
        // The form of before: its device has no say.
        assert_eq!(
            parse_hold("wlhold,45,3000"),
            Ok((45, 3000, Some("wlhold".to_string())))
        );
        for bad in [
            "",
            "45",
            "wlhold,45",
            "45,3000,1,2",
            ",45,3000",
            "0,3000",
            "1001,3000",
            "-5,3000",
            "4.5,3000",
            "45,0",
            "45,600001",
            "45,3s",
            "wlhold,45,0",
        ] {
            assert!(parse_hold(bad).is_err(), "{bad:?}");
        }
    }

    /// The hold runs from 6.5 on: before, an ifb drops what a BPF program
    /// redirects to it from the incoming side.
    #[test]
    fn the_hold_needs_6_5() {
        assert!(hold_kernel(Some((6, 5))).is_ok());
        assert!(hold_kernel(Some((6, 12))).is_ok());
        assert!(hold_kernel(Some((7, 0))).is_ok());
        for old in [(6, 1), (6, 4), (5, 18), (4, 19)] {
            let e = hold_kernel(Some(old)).unwrap_err();
            assert!(e.contains("drops"), "{e}");
        }
        assert!(hold_kernel(None).is_err());
    }
}
