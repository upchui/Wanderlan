//! The measuring of the pacer of the tunnels, in eBPF: the block of the
//! ACKs that come out of a tunnel (incoming on it), for the data the block
//! of [`super::pace`] saw leave (see there).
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
//! The SACK option is looked for only where the options are not the
//! timestamp alone (one load tells, most ACKs), up to 8 options as the
//! prototype walks them, its blocks (at most 4) behind the walk once.
//! Nothing is rewritten yet (the box never sets the window, "P3:"): the
//! edge the receiver advertised is kept as the one never to go below.

use super::bpf::*;
use super::pace::{
    ACK, FIN, HALF, OPT_SACK, RST, S_ACK, S_CTL, S_HDRW, S_KEY, S_L4, S_NOW, S_OPT, S_PAY, S_SEG,
    S_X, SYN, add, add1, before, conn, ctl, gate, lookup, not_before, opened, option, parse,
    retire, stat, syn_options, tracked,
};
use super::pacer::{CN_PACEONLY, HS_FIN, HS_SYN, HS_SYNACK, HS_WS, ST_CTRL, ST_OURS};
use super::tc::Direction;

/// The steps of the walk over the options of an ACK for its SACK option.
const SACK_STEPS: usize = 8;
/// The SACK blocks looked at.
const SACK_BLOCKS: usize = 4;
/// The options of most ACKs: NOP NOP and a timestamp (01 01 08 0a), as a
/// load of 4 bytes has them.
const NOP_NOP_TS: i32 = 0x0a08_0101;

/// The block of the ACKs from a tunnel (incoming on it), r6 the skb: on to
/// `next`, always, the frame as it was. Nothing is left in the registers.
pub(super) fn emit(a: &mut Asm, access: Access, next: Label) {
    gate(a, next);
    parse(a, access, Direction::Ingress, next);
    lookup(a, MAP_CONN, S_KEY);
    a.mov(R8, R0);

    // A SYN: the other side opens a connection to one behind this box
    // (which may send on it), a new entry; a SYN-ACK answers one from here.
    // Their windows are never scaled.
    let not_syn = a.label();
    let synack = a.label();
    let fill = a.label();
    a.ldx(Size::DW, R2, R10, S_HDRW);
    a.alui(AND, R2, SYN);
    a.jmpi(JEQ, R2, 0, not_syn);
    syn_options(a);
    a.ldx(Size::DW, R2, R10, S_HDRW);
    a.alui(AND, R2, ACK);
    a.jmpi(JNE, R2, 0, synack);
    opened(a, next);
    a.ldx(Size::DW, R2, R10, S_NOW);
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
    a.ldx(Size::DW, R2, R10, S_X[0]);
    a.movi(R3, 0);
    a.jmpi(JEQ, R2, 0xff, unscaled);
    a.alui(OR, R9, i32::from(HS_WS));
    a.mov(R3, R2);
    a.bind(unscaled);
    a.stx(Size::B, R8, conn::HS_IN, R9);
    a.stx(Size::B, R8, conn::RSHIFT, R3);
    a.ldx(Size::DW, R2, R10, S_X[1]);
    a.stx(Size::H, R8, conn::MSS_IN, R2);
    a.ldx(Size::DW, R2, R10, S_HDRW);
    a.alui(RSH, R2, 16);
    a.stx(Size::W, R8, conn::SYN_WIN, R2);
    a.ja(next);

    // An ACK of a connection not in the map.
    let have = a.label();
    a.bind(not_syn);
    a.jmpi(JNE, R8, 0, have);
    a.ldx(Size::DW, R2, R10, S_HDRW);
    a.alui(AND, R2, ACK);
    a.jmpi(JEQ, R2, 0, next);
    add1(a, stat::UNK_ACKS, R2);
    a.ja(next);
    a.bind(have);

    reset(a, next);
    a.ldx(Size::DW, R2, R10, S_HDRW);
    a.alui(AND, R2, ACK);
    a.jmpi(JEQ, R2, 0, next);
    tracked(a, next);
    mss(a);
    control(a);
    sack_walk(a);
    acked(a, next);
    per_ack(a);
    rounds(a, next);
}

/// A RST (r8 the connection): it ends and its entry goes; on to `next`.
/// Else on after it. r0 to r5 used.
fn reset(a: &mut Asm, next: Label) {
    let alive = a.label();
    a.ldx(Size::DW, R2, R10, S_HDRW);
    a.alui(AND, R2, RST);
    a.jmpi(JEQ, R2, 0, alive);
    retire(a);
    a.ld_map_fd(R1, MAP_CONN);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(S_KEY));
    a.call(MAP_DELETE_ELEM);
    a.ja(next);
    a.bind(alive);
}

/// [`S_SEG`] = the MSS of the connection (r8): that of its SYN (1300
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
    a.stx(Size::DW, R10, S_SEG, R2);
}

/// The first ACK of a connection whose handshake the box saw (not made
/// mid-stream): what a controller of its window starts from (the scale
/// only where both sides sent the option; its allowance; its rounds; the
/// edge of the handshake, not to go below). r2 the MSS; r2 to r4 used.
fn control(a: &mut Asm) {
    let done = a.label();
    let scaled = a.label();
    let unscaled = a.label();
    let cap = a.label();
    a.ldx(Size::B, R3, R8, conn::FLAGS);
    a.alui(AND, R3, i32::from(CN_PACEONLY));
    a.jmpi(JNE, R3, 0, done);
    a.ldx(Size::B, R3, R8, conn::STATE);
    a.mov(R4, R3);
    a.alui(AND, R4, i32::from(ST_CTRL));
    a.jmpi(JNE, R4, 0, done);
    a.alui(OR, R3, i32::from(ST_CTRL));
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
    a.ldx(Size::DW, R3, R10, S_NOW);
    a.stx(Size::DW, R8, conn::LIM_NS, R3);
    a.ldx(Size::DW, R3, R10, S_HDRW);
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
/// within (ack, snd_nxt] (the ACK where none); `S_X[0]` = the bytes of a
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
    a.ldx(Size::DW, R2, R10, S_HDRW);
    a.alui(RSH, R2, 8);
    a.alui(AND, R2, 0xff);
    a.jmpi(JLT, R2, 30, none);
    a.jmpi(JNE, R2, 32, walk);
    a.ldx(Size::DW, R2, R10, S_L4);
    a.zext32(R2);
    a.alui(ADD, R2, 20);
    load_at(a, S_OPT, 4, none);
    a.ldx(Size::W, R2, R10, S_OPT);
    a.jmpi(JEQ, R2, NOP_NOP_TS, none);
    a.bind(walk);
    a.ldx(Size::DW, R9, R10, S_L4);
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

    // The option (r9 its offset, r3 its length): `S_X[1]` = its offset |
    // its blocks << 32. r9 = the highest right edge from here on; the first
    // two blocks into `S_X[2]` and `S_X[3]` (left << 32 | right).
    a.bind(found);
    a.alui(ADD, R3, -2);
    a.alui(RSH, R3, 3);
    a.alui(LSH, R3, 32);
    a.alu(OR, R3, R9);
    a.stx(Size::DW, R10, S_X[1], R3);
    a.ldx(Size::DW, R9, R10, S_ACK);
    // After how many blocks the walk ended: none, the first, the first two
    // (or more).
    let ended = [a.label(), a.label(), a.label()];
    for (b, n) in (0..SACK_BLOCKS).zip(0_i32..) {
        let stop = ended[b.min(2)];
        let edge = a.label();
        a.ldx(Size::DW, R2, R10, S_X[1]);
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
            a.stx(Size::DW, R10, S_X[2 + b], R0);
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
    a.ldx(Size::DW, R3, R10, S_ACK);
    before(a, R1, R3, R0, dsack);
    // Inside the second block.
    a.ldx(Size::DW, R4, R10, S_X[3]);
    a.mov(R3, R4);
    a.alui(RSH, R3, 32);
    a.zext32(R4);
    before(a, R4, R2, R0, no_dsack);
    before(a, R1, R3, R0, no_dsack);
    a.ja(dsack);
    a.bind(ended[1]);
    first_block(a, no_dsack);
    a.ldx(Size::DW, R3, R10, S_ACK);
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
    a.stx(Size::DW, R10, S_X[0], R3);
    a.ja(walked);

    a.bind(none);
    a.ldx(Size::DW, R9, R10, S_ACK);
    a.movi(R3, 0);
    a.stx(Size::DW, R10, S_X[0], R3);
    a.bind(walked);
}

/// r1 = the left edge of the first SACK block, r2 its right one; on to
/// `empty` where it holds nothing. r0 used.
fn first_block(a: &mut Asm, empty: Label) {
    a.ldx(Size::DW, R2, R10, S_X[2]);
    a.mov(R1, R2);
    a.alui(RSH, R1, 32);
    a.zext32(R2);
    not_before(a, R1, R2, R0, empty);
}

/// The cumulative ACK and what left the network (r9 the highest right
/// edge of the SACK blocks): new data acked (the credit of the duplicate
/// ACKs shrinks by it), a duplicate ACK (without SACK blocks a segment
/// left: credit), an old ACK (on to `next`, as it is); then what left up to
/// max(ACK, highest SACK), at most what was sent, leaves the sum once:
/// delivered.
fn acked(a: &mut Asm, next: Label) {
    let not_new = a.label();
    let counted = a.label();
    let old = a.label();
    // r1 = ack, r2 = snd_una, r0 = snd_nxt.
    a.ldx(Size::DW, R1, R10, S_ACK);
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
    a.ldx(Size::DW, R3, R10, S_PAY);
    a.jmpi(JNE, R3, 0, counted);
    a.ldx(Size::DW, R3, R10, S_HDRW);
    a.mov(R4, R3);
    a.alui(AND, R4, FIN);
    a.jmpi(JNE, R4, 0, counted);
    a.alui(RSH, R3, 16);
    a.ldx(Size::W, R4, R8, conn::LAST_RAW);
    a.jmp(JNE, R3, R4, counted);
    not_before(a, R1, R0, R3, counted);
    a.ldx(Size::DW, R3, R10, S_X[0]);
    a.alui(RSH, R3, 32);
    a.jmpi(JNE, R3, 0, counted);
    a.ldx(Size::W, R3, R8, conn::CREDIT);
    a.ldx(Size::DW, R4, R10, S_SEG);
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
    a.ldx(Size::DW, R3, R10, S_X[0]);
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
    add(a, stat::INFLIGHT, R4);
    a.bind(left);
}

/// Per ACK: the segments of a D-SACK block, the window, the ACK; the
/// tunnel's in flight (its sum and count, the peak of the epoch) and the
/// RTT of the timed segment where this ACK covers it (the lowest and the
/// highest of the epoch), in the slot of the epoch the daemon names (two
/// straight copies, one per slot).
fn per_ack(a: &mut Asm) {
    let no_dsack = a.label();
    a.ldx(Size::DW, R2, R10, S_X[0]);
    a.zext32(R2);
    a.jmpi(JEQ, R2, 0, no_dsack);
    a.ldx(Size::DW, R3, R10, S_SEG);
    a.alu(ADD, R2, R3);
    a.alui(ADD, R2, -1);
    a.alu(DIV, R2, R3);
    add(a, stat::DSACK_SEGS, R2);
    // P3: dsack_ctl, where the box rewrites the window of the connection
    // (ST_OURS).
    a.bind(no_dsack);
    a.ldx(Size::DW, R2, R10, S_HDRW);
    a.alui(RSH, R2, 16);
    a.stx(Size::W, R8, conn::LAST_RAW, R2);
    add1(a, stat::ACKS, R2);

    // r1 = the epoch, r9 = the tunnel's in flight (its sum less what the
    // daemon found too much in it).
    a.ldx(Size::DW, R1, R10, S_CTL);
    a.ldx(Size::DW, R2, R1, ctl::BIAS);
    a.ldx(Size::W, R1, R1, ctl::EPOCH);
    a.ldx(Size::DW, R9, R7, stat::INFLIGHT);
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
    a.ldx(Size::DW, R0, R10, S_ACK);
    before(a, R0, R3, R0, no_rtt);
    a.sti(Size::DW, R8, conn::RTT_MARK, 0);
    a.ldx(Size::DW, R4, R10, S_NOW);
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

/// The epoch fields of slot `s` of the counters: a new epoch (r1) starts
/// them empty (racy: a CPU may still add a sample of the one before); the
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
/// flight in a round. Whether it is at its allowance (only
/// where the box sets its window, never yet). The edge the receiver
/// advertised, which a later rewrite never goes below.
fn rounds(a: &mut Asm, next: Label) {
    let open = a.label();
    a.ldx(Size::B, R2, R8, conn::HS_OUT);
    a.alui(AND, R2, i32::from(HS_FIN));
    a.jmpi(JEQ, R2, 0, open);
    a.ldx(Size::DW, R2, R10, S_ACK);
    a.ldx(Size::W, R3, R8, conn::SND_NXT);
    before(a, R2, R3, R4, open);
    retire(a);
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
    a.ldx(Size::DW, R2, R10, S_ACK);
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
    pace_interval(a);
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

    // P3: at its allowance (the sender used the window up to the edge the
    // box set, ST_OURS): lim_round = round_no, lim_ns = now.
    let unlimited = a.label();
    a.ldx(Size::W, R2, R8, conn::ROUND_NO);
    a.ldx(Size::W, R3, R8, conn::LIM_ROUND);
    a.alu32(SUB, R2, R3);
    a.jmp32i(JSGT, R2, 1, unlimited);
    add1(a, stat::LIM_ACKS, R2);
    a.ldx(Size::DW, R2, R10, S_CTL);
    a.ldx(Size::W, R2, R2, ctl::EPOCH);
    a.ldx(Size::W, R3, R8, conn::BULK_EPOCH);
    a.jmp(JEQ, R3, R2, unlimited);
    a.stx(Size::W, R8, conn::BULK_EPOCH, R2);
    add1(a, stat::BULK, R2);
    a.bind(unlimited);

    // The box does not rewrite (P3 behind CF_ON, not CF_MEASURE, the lease:
    // the allowance with the cut of the probe, the growth and the
    // validation of the cap, the edge, the window and its checksum,
    // rewritten, ST_OURS): the sender sees the receiver's edge.
    let kept = a.label();
    a.ldx(Size::DW, R2, R10, S_HDRW);
    a.alui(RSH, R2, 16);
    a.ldx(Size::B, R3, R8, conn::RSHIFT);
    a.alu(LSH, R2, R3);
    a.ldx(Size::DW, R3, R10, S_ACK);
    a.alu(ADD, R2, R3);
    a.zext32(R2);
    a.ldx(Size::W, R3, R8, conn::RE_ADV);
    not_before(a, R3, R2, R4, kept);
    a.stx(Size::W, R8, conn::RE_ADV, R2);
    a.bind(kept);
    a.ldx(Size::B, R2, R8, conn::STATE);
    a.alui(AND, R2, i32::from(!ST_OURS));
    a.stx(Size::B, R8, conn::STATE, R2);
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

/// The pacing interval of the connection (r8) for its next round (DESIGN
/// 1.3; r5 = [`slow_start`]), its `ns_per_kib` and `at_cap`: at its
/// allowance for 2 rounds, by its cap (`cap_k / cap`, the window binds and
/// pacing only removes bursts; at_cap 1); past its slow start, by what it
/// had in flight (`cap_k / last_max_in`; at_cap 2); both no slower than
/// the share of the line (`bhat_npk`). Else ramping (`ramp_k /
/// last_max_in`, no slower than the free line, `free_npk`; at_cap 0). A
/// zero is no bound (a division by 0 gives 0 in BPF). r1 to r5 used.
fn pace_interval(a: &mut Asm) {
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
    a.movi(R5, 1);
    a.ja(bound);
    a.bind(second);
    a.ldx(Size::W, R2, R8, conn::LAST_MAX_IN);
    a.jmpi(JNE, R5, 0, ramp);
    a.jmpi(JEQ, R2, 0, ramp);
    a.ldx(Size::DW, R3, R1, ctl::CAP_K);
    a.alu(DIV, R3, R2);
    a.ldx(Size::W, R4, R1, ctl::BHAT_NPK);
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
