//! The measuring of the pacer of the tunnels, in eBPF: the block of the
//! data that leaves into a tunnel ([`emit`]), and what it shares with the
//! block of the ACKs that come back ([`super::win`]).
//!
//! The blocks follow the TCP connections through the tunnel, one entry per
//! connection in [`super::pacer::CONN_MAP`] (the key: the tunnel, the VLAN,
//! the local end, behind this box, and the remote one), and add what they
//! see to the counters of the tunnel in [`super::pacer::STAT_MAP`]: the
//! bytes in flight (what left less what left the network, by the ACKs and
//! their SACK blocks), what was delivered, sent and sent again, what was
//! lost or reordered before the box (first seen after a gap), what the
//! receiver reported twice (D-SACK), the round-trip times (one timed
//! segment per connection at a time, Karn) and per ACK the tunnel's in
//! flight. The daemon reads them ([`super::pacer`]). It is the accounting
//! of the prototype of the controller (`rwnd.bpf.c`), ported as it is; its
//! departure times and the windows it rewrites come later (the places are
//! marked "P2:" and "P3:").
//!
//! Only while the daemon asks for it: the entry of the tunnel in
//! [`super::pacer::CTL_MAP`] with [`CF_MEASURE`] or [`CF_ON`], its lease
//! not over ([`gate`]). Without it a frame costs one lookup. The counters
//! of a tunnel are made from the zeros of [`super::pacer::ZEROS_MAP`] by
//! its first frame, the entry of a connection likewise by its SYN (either
//! way), or by its first data where the box did not see it open (made
//! mid-stream, [`CN_PACEONLY`]). A connection counts once both sides of its
//! handshake passed (or made mid-stream) until a RST, or until its FIN was
//! acked; what it had in flight then leaves the sum ([`retire`]).
//!
//! The blocks never change, drop or delay a frame. On every tunnel, after
//! the blocks that drop (a frame they drop is not counted) and after the
//! MSS clamping (they see the MSS that holds), before the hash of the
//! source port through NAT.
//!
//! The headers are read as the prototype reads them ([`parse`]): IPv4 or
//! IPv6 right after the Ethernet header, TCP, whole packets (no fragment,
//! no IPv6 extension header). The variant that gets at the frame directly
//! ([`Access::Direct`]) reads the IP and TCP headers in the frame; the TCP
//! options (behind the header, at offsets that vary) and a TCP header
//! behind IPv4 options stay with the helper. One option at a time onto the
//! same place of the stack, as `mss` walks them.
//!
//! The stack, the same for both blocks: the spills, 8-byte stores and loads
//! only, in [-416, -305]; the key of a connection in [-464, -417], 8-byte
//! stores of words put together in registers (never a narrow store or a
//! helper into a spilled slot, see `st8` in [`super::frag`]); the headers
//! and the options the helper loads in [-104, -33], where `mss` loads its
//! headers too. The other blocks of a tunnel write elsewhere (the storm
//! limits below -464, the counters at -136 and -144, the breakouts and the
//! devices above -312).

use super::bpf::*;
use super::pacer::{
    CF_MEASURE, CF_ON, CN_OWN, CN_PACEONLY, HOLE0, HOLE1, HS_FIN, HS_SYN, HS_SYNACK, HS_WS, ST_DONE,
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

/// A connection of the box's own: its bit of the flags, also the bit 32 of
/// [`S_HDRW`] says so.
const _: () = assert!(CN_OWN == 1);

/// Where the fields of a connection ([`super::pacer::Conn`]) are in its
/// value (the test `the_offsets_are_those_of_the_layouts` holds them to its
/// layout).
pub(super) mod conn {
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
    pub(in crate::sys) const ACT_EPOCH: i16 = 136;
    pub(in crate::sys) const MSS: i16 = 140;
    pub(in crate::sys) const MSS_IN: i16 = 142;
    pub(in crate::sys) const HS_OUT: i16 = 144;
    pub(in crate::sys) const HS_IN: i16 = 145;
    pub(in crate::sys) const RSHIFT: i16 = 146;
    pub(in crate::sys) const STATE: i16 = 147;
    pub(in crate::sys) const FLAGS: i16 = 148;
    pub(in crate::sys) const HOLES: i16 = 149;
    pub(in crate::sys) const LIM_STREAK: i16 = 151;
}

/// Where the fields of what the daemon says to the programs of a tunnel
/// ([`super::pacer::TunCtl`]) are in its value.
pub(super) mod ctl {
    pub(in crate::sys) const LEASE_NS: i16 = 0;
    pub(in crate::sys) const BIAS: i16 = 16;
    pub(in crate::sys) const FLAGS: i16 = 48;
    pub(in crate::sys) const GENERATION: i16 = 52;
    pub(in crate::sys) const EPOCH: i16 = 60;
    pub(in crate::sys) const INIT_CAP: i16 = 88;
    pub(in crate::sys) const OWN_IIF: i16 = 124;
}

/// Where the counters of a tunnel ([`super::pacer::TunStat`]) are in its
/// value.
pub(super) mod stat {
    pub(in crate::sys) const INFLIGHT: i16 = 0;
    pub(in crate::sys) const DELIVERED: i16 = 8;
    pub(in crate::sys) const SENT: i16 = 16;
    pub(in crate::sys) const SENT_SEGS: i16 = 24;
    pub(in crate::sys) const RETRANS_SEGS: i16 = 32;
    pub(in crate::sys) const LATE_SEGS: i16 = 48;
    pub(in crate::sys) const DSACK_SEGS: i16 = 56;
    pub(in crate::sys) const HOLE_FULL: i16 = 72;
    pub(in crate::sys) const OWN_BYTES: i16 = 80;
    pub(in crate::sys) const FWD_BYTES: i16 = 88;
    pub(in crate::sys) const NONTCP_BYTES: i16 = 96;
    pub(in crate::sys) const PACEONLY_BYTES: i16 = 104;
    pub(in crate::sys) const PACEONLY_NEW: i16 = 112;
    pub(in crate::sys) const UNK_ACKS: i16 = 120;
    pub(in crate::sys) const ACKS: i16 = 128;
    pub(in crate::sys) const LIM_ACKS: i16 = 144;
    pub(in crate::sys) const SK_FWD: i16 = 160;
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
}

// The stack (offsets from r10).
/// The interface (`__sk_buff.ifindex`, the key of its entries in the
/// control map and the counters, 4 bytes), then 0 (the key of the zeros).
pub(super) const S_IDX: i16 = -312;
/// The control entry of the tunnel (a pointer into the map).
pub(super) const S_CTL: i16 = -320;
/// The time (ns, `bpf_ktime_get_ns`).
pub(super) const S_NOW: i16 = -328;
/// The sequence number of the frame, host order.
pub(super) const S_SEQ: i16 = -336;
/// Its ACK number (incoming).
pub(super) const S_ACK: i16 = -344;
/// Its payload (bytes).
pub(super) const S_PAY: i16 = -352;
/// Its TCP flags, the length of its TCP header (bytes) << 8, its window
/// (raw, host order) << 16; outgoing, 1 << 32 for a frame of the box's own.
pub(super) const S_HDRW: i16 = -360;
/// Where its TCP header starts in the frame, where it ends << 32.
pub(super) const S_L4: i16 = -368;
/// Incoming: the MSS of the connection.
pub(super) const S_SEG: i16 = -376;
/// The walks over the options and the arguments of [`old_data`].
pub(super) const S_X: [i16; 5] = [-384, -392, -400, -408, -416];
/// The key of the connection ([`super::pacer::ConnKey`], 44 bytes), in
/// words of 8 bytes.
pub(super) const S_KEY: i16 = -464;
const KEY: [i16; 6] = [-464, -456, -448, -440, -432, -424];
/// The IPv6 header and the TCP header after it; the IPv4 header without
/// options and the TCP header after it, the TCP header in the same place.
const S_IP6: i16 = -104;
const S_IP4: i16 = -84;
const S_TCP: i16 = -64;
/// An option of TCP: its kind and length, or its value, or a SACK block.
pub(super) const S_OPT: i16 = -40;

/// The length of the option at [`S_OPT`].
const S_OPT_LEN: i16 = S_OPT + 1;

/// r0 = the value of the map `map` at the key on the stack at `key` (0
/// where there is none). r0 to r5 used.
pub(super) fn lookup(a: &mut Asm, map: i32, key: i16) {
    a.ld_map_fd(R1, map);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(key));
    a.call(MAP_LOOKUP_ELEM);
}

/// The counter `field` of the tunnel (r7) += `reg` (atomic).
pub(super) fn add(a: &mut Asm, field: i16, reg: u8) {
    a.atomic_add(Size::DW, R7, field, reg);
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
/// programs of the tunnel to measure (its control entry with
/// [`CF_MEASURE`] or [`CF_ON`], the lease not over). Then r7 = the counters
/// of the tunnel (made from zeros where it has none yet; on to `next` where
/// that fails: more tunnels than the map holds), and [`S_CTL`], [`S_NOW`].
/// r0 to r5 and r9 used.
pub(super) fn gate(a: &mut Asm, next: Label) {
    let have = a.label();
    a.ldx(Size::W, R2, R6, SKB_IFINDEX);
    a.stx(Size::DW, R10, S_IDX, R2);
    lookup(a, MAP_TUN_CTL, S_IDX);
    a.jmpi(JEQ, R0, 0, next);
    a.ldx(Size::W, R2, R0, ctl::FLAGS);
    a.alui(AND, R2, (CF_ON | CF_MEASURE) as i32);
    a.jmpi(JEQ, R2, 0, next);
    a.stx(Size::DW, R10, S_CTL, R0);
    a.ldx(Size::DW, R9, R0, ctl::LEASE_NS);
    a.call(KTIME_GET_NS);
    a.jmp(JGT, R0, R9, next);
    a.stx(Size::DW, R10, S_NOW, R0);
    lookup(a, MAP_TUN_STAT, S_IDX);
    a.jmpi(JNE, R0, 0, have);
    lookup(a, MAP_TUN_ZEROS, S_IDX + 4);
    a.jmpi(JEQ, R0, 0, next);
    a.mov(R3, R0);
    a.ld_map_fd(R1, MAP_TUN_STAT);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(S_IDX));
    a.movi(R4, NOEXIST);
    a.call(MAP_UPDATE_ELEM);
    lookup(a, MAP_TUN_STAT, S_IDX);
    a.jmpi(JEQ, R0, 0, next);
    a.bind(have);
    a.mov(R7, R0);
}

/// r2 = the 32-bit words at `lo` and `hi` of `h` (the low and the high
/// half), onto the stack at `to`. r2 and r3 used.
fn pair(a: &mut Asm, h: Bytes, (lo, hi): (i16, i16), to: i16) {
    h.ldx(a, Size::W, R2, lo);
    h.ldx(a, Size::W, R3, hi);
    a.alui(LSH, R3, 32);
    a.alu(OR, R2, R3);
    a.stx(Size::DW, R10, to, R2);
}

/// Reads the headers of a TCP frame, as the prototype does: IPv4 (no
/// fragment, a whole packet; its options skipped) or IPv6 (TCP right
/// after the header, no extension header) after the Ethernet header, a TCP
/// header of at least 20 bytes; on to `nontcp` where the frame is none.
/// Then the key of the connection at [`S_KEY`] (the local end the source
/// where `direction` is `Egress`, else the destination), and [`S_SEQ`],
/// [`S_ACK`] (incoming), [`S_HDRW`] (outgoing with whether the frame is the
/// box's own: it came in through no interface, or through the one the
/// daemon names, [`super::pacer::TunCtl::own_iif`]), [`S_L4`], [`S_PAY`]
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
    pair(a, h6, (local6 + 4, local6 + 8), KEY[2]);
    pair(a, h6, (local6 + 12, remote6), KEY[3]);
    pair(a, h6, (remote6 + 4, remote6 + 8), KEY[4]);
    h6.ldx(a, Size::W, R2, remote6 + 12);
    a.stx(Size::DW, R10, KEY[5], R2);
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
    a.stx(Size::DW, R10, KEY[2], R2);
    a.stx(Size::DW, R10, KEY[4], R2);
    h4.ldx(a, Size::W, R2, local4);
    a.stx(Size::DW, R10, KEY[3], R2);
    h4.ldx(a, Size::W, R2, remote4);
    a.stx(Size::DW, R10, KEY[5], R2);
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
    a.stx(Size::DW, R10, KEY[1], R5);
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
    a.stx(Size::DW, R10, KEY[0], lport);
    t.ldx(a, Size::W, R2, 4);
    a.swap32(R2);
    a.stx(Size::DW, R10, S_SEQ, R2);
    if !egress {
        t.ldx(a, Size::W, R2, 8);
        a.swap32(R2);
        a.stx(Size::DW, R10, S_ACK, R2);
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
    a.stx(Size::DW, R10, S_HDRW, R2);
    // r1 = where the TCP header starts, r0 = where it ends.
    a.mov(R1, R8);
    a.zext32(R1);
    a.mov(R0, R1);
    a.alu(ADD, R0, R3);
    a.mov(R4, R0);
    a.alui(LSH, R4, 32);
    a.alu(OR, R4, R1);
    a.stx(Size::DW, R10, S_L4, R4);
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
    a.stx(Size::DW, R10, S_PAY, R4);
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

/// The kind of an option of TCP (EOL, NOP, MSS, window scale, SACK).
pub(super) const OPT_EOL: i32 = 0;
pub(super) const OPT_NOP: i32 = 1;
const OPT_MSS: i32 = 2;
const OPT_WS: i32 = 3;
pub(super) const OPT_SACK: i32 = 5;

/// One step of a walk over the options of TCP (r9 the offset in the frame,
/// up to the end of the TCP header in [`S_L4`]): on to `done` at its end,
/// at EOL, at an option of a length below 2 or beyond the header, or where
/// the frame is shorter; over a NOP to `stepped`. Else falls through with
/// r2 = its kind, r3 = its length (the option fits). Its kind and length
/// are loaded at once (2 bytes: a last NOP of the header, where the frame
/// ends with it, ends the walk as the end would). r0 to r5 used.
pub(super) fn option(a: &mut Asm, done: Label, stepped: Label) {
    let not_nop = a.label();
    a.ldx(Size::DW, R2, R10, S_L4);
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
    a.ldx(Size::DW, R5, R10, S_L4);
    a.alui(RSH, R5, 32);
    a.jmp(JGT, R4, R5, done);
}

/// The window scale and the MSS of a SYN: `S_X[0]` = the scale (0xff where
/// none; at most 14), `S_X[1]` = the MSS (0 where none). The options are
/// walked as the prototype walks them: from byte 20 while below the end of
/// the header, the value of an option loaded on its own (1 byte for the
/// scale, 2 for the MSS: an option of 3 bytes at the end of the frame, as
/// a SYN without data ends with NOP WS, is read). r0 to r5 and r9 used.
pub(super) fn syn_options(a: &mut Asm) {
    let done = a.label();
    a.movi(R2, 0xff);
    a.stx(Size::DW, R10, S_X[0], R2);
    a.movi(R2, 0);
    a.stx(Size::DW, R10, S_X[1], R2);
    a.ldx(Size::DW, R9, R10, S_L4);
    a.zext32(R9);
    a.alui(ADD, R9, TCP);
    for _ in 0..SYN_STEPS {
        let stepped = a.label();
        let not_ws = a.label();
        let not_mss = a.label();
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
        a.stx(Size::DW, R10, S_X[0], R2);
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
        a.stx(Size::DW, R10, S_X[1], R2);
        a.bind(mss_read);
        a.alui(ADD, R9, 4);
        a.ja(stepped);
        a.bind(not_mss);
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
pub(super) fn retire(a: &mut Asm) {
    let done = a.label();
    tracked(a, done);
    a.ldx(Size::W, R2, R8, conn::SND_NXT);
    a.ldx(Size::W, R3, R8, conn::M);
    a.alu32(SUB, R2, R3);
    a.jmpi(JEQ, R2, 0, done);
    a.jmp32i(JGE, R2, HALF, done);
    a.movi(R3, 0);
    a.alu(SUB, R3, R2);
    add(a, stat::INFLIGHT, R3);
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
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(S_KEY));
    a.movi(R4, flags);
    a.call(MAP_UPDATE_ELEM);
    a.mov(R9, R0);
    lookup(a, MAP_CONN, S_KEY);
    a.jmpi(JEQ, R0, 0, failed);
    a.mov(R8, R0);
}

/// A new entry where a SYN opens a connection ([`ANY`]: one that was there
/// ends, [`retire`]): r8 = it; on to `failed` where there is none.
pub(super) fn opened(a: &mut Asm, failed: Label) {
    let fresh = a.label();
    a.jmpi(JEQ, R8, 0, fresh);
    retire(a);
    // P2: the departure time of the old entry for the new one (never
    // before its queue).
    a.bind(fresh);
    make(a, ANY, failed);
}

/// A RST (r8 the connection): it ends and its entry goes; on to `next`.
/// Else on after it. r0 to r5 used.
pub(super) fn reset(a: &mut Asm, next: Label) {
    let alive = a.label();
    a.ldx(Size::DW, R2, R10, S_HDRW);
    a.alui(AND, R2, RST);
    a.jmpi(JEQ, R2, 0, alive);
    retire(a);
    // P2: deleted after its departure time is set (never before its
    // queue).
    a.ld_map_fd(R1, MAP_CONN);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(S_KEY));
    a.call(MAP_DELETE_ELEM);
    a.ja(next);
    a.bind(alive);
}

/// The block of the data into a tunnel (outgoing on it), r6 the skb: on to
/// `next`, always, the frame as it was. Nothing is left in the registers.
pub(super) fn emit(a: &mut Asm, access: Access, next: Label) {
    let nontcp = a.label();
    gate(a, next);
    parse(a, access, Direction::Egress, nontcp);

    // The payload of the box's own sockets and that of forwarded frames
    // (which may still carry a socket: a veth keeps it).
    let fwd = a.label();
    let counted = a.label();
    a.ldx(Size::DW, R2, R10, S_PAY);
    a.ldx(Size::DW, R3, R10, S_HDRW);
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

    lookup(a, MAP_CONN, S_KEY);
    a.mov(R8, R0);

    // A SYN: a device behind this box (or the box) opens a connection, a
    // new entry; a SYN-ACK answers one from the other side.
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
    a.movi(R9, i32::from(HS_SYN));
    a.ja(fill);
    a.bind(synack);
    a.jmpi(JEQ, R8, 0, next);
    a.ldx(Size::B, R2, R8, conn::HS_OUT);
    a.alui(AND, R2, i32::from(HS_SYNACK));
    a.jmpi(JNE, R2, 0, next);
    a.movi(R9, i32::from(HS_SYNACK));
    a.bind(fill);
    let unscaled = a.label();
    a.ldx(Size::DW, R2, R10, S_X[0]);
    a.jmpi(JEQ, R2, 0xff, unscaled);
    a.alui(OR, R9, i32::from(HS_WS));
    a.bind(unscaled);
    a.stx(Size::B, R8, conn::HS_OUT, R9);
    a.ldx(Size::DW, R2, R10, S_HDRW);
    a.alui(RSH, R2, 32);
    a.ldx(Size::B, R3, R8, conn::FLAGS);
    a.alu(OR, R3, R2);
    a.stx(Size::B, R8, conn::FLAGS, R3);
    a.ldx(Size::DW, R2, R10, S_X[1]);
    a.stx(Size::H, R8, conn::MSS, R2);
    a.ldx(Size::DW, R2, R10, S_SEQ);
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
    a.ldx(Size::DW, R2, R10, S_NOW);
    a.stx(Size::DW, R8, conn::LAST_NS, R2);
    // P2: the rate of a new entry (ns_per_kib, the free share of the line);
    // the departure time (the stamp) of a SYN.
    a.ja(next);

    // Data of a connection not in the map: made mid-stream (the box did
    // not see it open: a restart, an eviction), counted, never rewritten.
    // A pure ACK of one does not make it.
    let have = a.label();
    a.bind(not_syn);
    a.jmpi(JNE, R8, 0, have);
    a.ldx(Size::DW, R2, R10, S_PAY);
    a.jmpi(JEQ, R2, 0, next);
    make(a, NOEXIST, next);
    a.jmpi(JNE, R9, 0, have);
    a.ldx(Size::DW, R2, R10, S_HDRW);
    a.alui(RSH, R2, 32);
    a.alui(OR, R2, i32::from(CN_PACEONLY));
    a.stx(Size::B, R8, conn::FLAGS, R2);
    a.ldx(Size::DW, R2, R10, S_SEQ);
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
    a.ldx(Size::DW, R2, R10, S_NOW);
    a.stx(Size::DW, R8, conn::LAST_NS, R2);
    // P2: its departure time behind every queue of the tunnel (t_last =
    // the latest of now and t_hi), its rate (ns_per_kib, the free share).
    add1(a, stat::PACEONLY_NEW, R2);
    a.bind(have);

    reset(a, next);
    tracked(a, next);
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
    data(a, next);

    a.bind(nontcp);
    a.ldx(Size::W, R2, R6, SKB_LEN);
    add(a, stat::NONTCP_BYTES, R2);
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
/// FIN; then on to `next`. A pure ACK or window update goes on at once.
fn data(a: &mut Asm, next: Label) {
    let new = a.label();
    let old = a.label();
    let end = a.label();
    let old_data_at = a.label();
    // r1 = FIN, r2 = the payload.
    a.ldx(Size::DW, R1, R10, S_HDRW);
    a.alui(AND, R1, FIN);
    a.ldx(Size::DW, R2, R10, S_PAY);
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
    a.ldx(Size::DW, R3, R10, S_SEQ);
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
    a.stx(Size::DW, R10, S_X[4], R1);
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
    a.stx(Size::DW, R10, S_X[4], R4);
    let some = a.label();
    a.jmpi(JNE, R2, 0, some);
    a.movi(R2, 1);
    a.bind(some);
    a.alui(LSH, R0, 32);
    a.alu(OR, R0, R3);
    a.stx(Size::DW, R10, S_X[0], R0);
    a.alui(LSH, R2, 32);
    a.alu(OR, R2, R5);
    a.stx(Size::DW, R10, S_X[1], R2);
    a.movi(R2, BACK_TO_NEW);
    a.stx(Size::DW, R10, S_X[2], R2);
    a.ja(old_data_at);

    // Not beyond what was sent: data below it not yet acked, a first
    // sighting (in a hole) or sent again (a window probe or keepalive
    // carries old or no data).
    a.bind(old);
    a.movi(R9, 0);
    a.ldx(Size::DW, R2, R10, S_PAY);
    a.jmpi(JEQ, R2, 0, end);
    a.ldx(Size::W, R2, R8, conn::SND_UNA);
    not_before(a, R2, R4, R0, end);
    let from_una = a.label();
    not_before(a, R3, R2, R0, from_una);
    a.mov(R3, R2);
    a.bind(from_una);
    a.alui(LSH, R4, 32);
    a.alu(OR, R4, R3);
    a.stx(Size::DW, R10, S_X[0], R4);
    a.alui(LSH, R1, 32);
    a.alu(OR, R1, R5);
    a.stx(Size::DW, R10, S_X[1], R1);
    a.movi(R2, BACK_TO_END);
    a.stx(Size::DW, R10, S_X[2], R2);

    a.bind(old_data_at);
    old_data(a, new, end);

    // The new data counted: in flight, sent, its segments; the connection
    // active in this epoch; r9 = the end of the timed segment (0: none).
    a.bind(new);
    a.ldx(Size::W, R0, R8, conn::SND_NXT);
    a.ldx(Size::DW, R3, R10, S_SEQ);
    a.ldx(Size::DW, R2, R10, S_PAY);
    a.ldx(Size::DW, R1, R10, S_HDRW);
    a.alui(AND, R1, FIN);
    a.mov(R4, R3);
    a.alu(ADD, R4, R2);
    a.alu(ADD, R4, R1);
    a.zext32(R4);
    mark(a);
    a.stx(Size::W, R8, conn::SND_NXT, R4);
    a.alu32(SUB, R4, R0);
    add(a, stat::INFLIGHT, R4);
    add(a, stat::SENT, R4);
    let segs = a.label();
    a.ldx(Size::DW, R1, R10, S_X[4]);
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
    a.ldx(Size::DW, R1, R10, S_HDRW);
    a.alui(AND, R1, FIN);
    a.jmpi(JEQ, R1, 0, open);
    a.ldx(Size::B, R1, R8, conn::HS_OUT);
    a.alui(OR, R1, i32::from(HS_FIN));
    a.stx(Size::B, R8, conn::HS_OUT, R1);
    a.bind(open);
    a.ldx(Size::DW, R1, R10, S_NOW);
    a.stx(Size::DW, R8, conn::LAST_NS, R1);
    // P2: the departure time of the frame (the rate of the connection, the
    // lead limits, the drain at the line rate, the deadline when off),
    // t_last, t_hi, the lead counts, seterr and stale; the RTT mark with
    // that time.
    a.jmpi(JEQ, R9, 0, next);
    // When it leaves: its own time (a sender's departure time) where that
    // is ahead by at most 1 s, else now.
    let t0 = a.label();
    a.ldx(Size::DW, R2, R6, SKB_TSTAMP);
    a.jmp(JLE, R2, R1, t0);
    a.mov(R3, R1);
    a.alui(ADD, R3, 1_000_000_000);
    a.jmp(JGT, R2, R3, t0);
    a.mov(R1, R2);
    a.bind(t0);
    a.alui(RSH, R1, 10);
    a.zext32(R1);
    a.alui(LSH, R9, 32);
    a.alu(OR, R9, R1);
    a.stx(Size::DW, R8, conn::RTT_MARK, R9);
    a.ja(next);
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
    a.ldx(Size::DW, R5, R10, S_NOW);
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

/// Old data [s, e) (`S_X[0]`: s | e << 32; s not below the cumulative
/// ACK), in segments of `seg` bytes, `n` of them at most (`S_X[1]`: seg |
/// n << 32): first sightings (what lay in a hole: lost or reordered before
/// the box) and segments sent again (the rest: the connection's
/// retransmissions, its timed segment given up, Karn). Then back to `new`
/// or `end` (`S_X[2]`, [`BACK_TO_NEW`] or [`BACK_TO_END`]; r9 = 0 there).
/// r0 to r5 and r9 used.
fn old_data(a: &mut Asm, new: Label, end: Label) {
    a.ldx(Size::DW, R1, R10, S_X[0]);
    a.mov(R2, R1);
    a.zext32(R1);
    a.alui(RSH, R2, 32);
    a.movi(R9, 0);
    hole_take(a, 0);
    hole_take(a, 1);
    // r3 = seg (at least 1), r4 = n; r5 = the segments: of the length, at
    // most n, at least 1.
    a.ldx(Size::DW, R3, R10, S_X[1]);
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
    a.bind(none_late);
    let back = a.label();
    a.alu(SUB, R5, R0);
    a.jmpi(JEQ, R5, 0, back);
    a.ldx(Size::W, R1, R8, conn::RETRANS);
    a.alu(ADD, R1, R5);
    a.stx(Size::W, R8, conn::RETRANS, R1);
    a.sti(Size::DW, R8, conn::RTT_MARK, 0);
    add(a, stat::RETRANS_SEGS, R5);
    // P3: retrans_ctl, where the box rewrites the window of the connection
    // (ST_OURS), it has 0.8 of its cap in flight and the data was sent in
    // this generation; the cut of the probe into the tunnel's state
    // (CF_CUT).
    a.bind(back);
    a.ldx(Size::DW, R1, R10, S_X[2]);
    a.jmpi(JEQ, R1, BACK_TO_NEW, new);
    a.movi(R9, 0);
    a.ja(end);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::pacer::{Conn, TunCtl, TunStat};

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
                ("act_epoch", conn::ACT_EPOCH, 4),
                ("mss", conn::MSS, 2),
                ("mss_in", conn::MSS_IN, 2),
                ("hs_out", conn::HS_OUT, 1),
                ("hs_in", conn::HS_IN, 1),
                ("rshift", conn::RSHIFT, 1),
                ("state", conn::STATE, 1),
                ("flags", conn::FLAGS, 1),
                ("holes", conn::HOLES, 1),
                ("lim_streak", conn::LIM_STREAK, 1),
            ],
        );
        check(
            &TunCtl::layout(),
            &[
                ("lease_ns", ctl::LEASE_NS, 8),
                ("bias", ctl::BIAS, 8),
                ("flags", ctl::FLAGS, 4),
                ("generation", ctl::GENERATION, 4),
                ("epoch", ctl::EPOCH, 4),
                ("init_cap", ctl::INIT_CAP, 4),
                ("own_iif", ctl::OWN_IIF, 4),
            ],
        );
        let mut counters = vec![
            ("inflight", stat::INFLIGHT, 8),
            ("delivered", stat::DELIVERED, 8),
            ("sent", stat::SENT, 8),
            ("sent_segs", stat::SENT_SEGS, 8),
            ("retrans_segs", stat::RETRANS_SEGS, 8),
            ("late_segs", stat::LATE_SEGS, 8),
            ("dsack_segs", stat::DSACK_SEGS, 8),
            ("hole_full", stat::HOLE_FULL, 8),
            ("own_bytes", stat::OWN_BYTES, 8),
            ("fwd_bytes", stat::FWD_BYTES, 8),
            ("nontcp_bytes", stat::NONTCP_BYTES, 8),
            ("paceonly_bytes", stat::PACEONLY_BYTES, 8),
            ("paceonly_new", stat::PACEONLY_NEW, 8),
            ("unk_acks", stat::UNK_ACKS, 8),
            ("acks", stat::ACKS, 8),
            ("lim_acks", stat::LIM_ACKS, 8),
            ("sk_fwd", stat::SK_FWD, 8),
            ("rtt_sum", stat::RTT_SUM, 8),
            ("rtt_cnt", stat::RTT_CNT, 8),
            ("fsum", stat::FSUM, 8),
            ("fcnt", stat::FCNT, 8),
            ("bulk", stat::BULK, 8),
            ("act", stat::ACT, 8),
            ("act_own", stat::ACT_OWN, 8),
        ];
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
}
