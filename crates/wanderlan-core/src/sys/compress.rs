//! The compression of the VXLAN packets between the WireGuard devices: the
//! headers of a frame through an encrypted tunnel that the other end can
//! write back by itself leave out of the packet WireGuard encrypts, per
//! packet, with no state on either side.
//!
//! Inside WireGuard every VXLAN packet of wanderlan is IPv4 without options
//! between the inner addresses of the two sites (also with IPv6 outside),
//! UDP without a checksum to the port of the tunnels inside, VXLAN with
//! only the flag of the VNI. Of its 20 + 8 + 8 + 14 (18 with a VLAN tag)
//! bytes up to the payload of the frame, the receiver knows or can compute:
//!
//! * the destination port (the port of its own tunnels inside,
//!   [`Compress::port`]), the UDP length (the IP length less 20) and the
//!   UDP checksum (none): 6 bytes;
//! * the flags and the reserved bytes of VXLAN (`08 00 00 00`, the byte
//!   after the VNI 0): 5 bytes;
//! * the TPID of a VLAN tag (`81 00`): 2 bytes;
//! * the EtherType of IPv4, IPv6 and ARP, as a code: 2 bytes.
//!
//! A compressed packet keeps the IPv4 header as it was (version, TOS with
//! its ECN, ID, flags, TTL, both addresses: what WireGuard reads, routes by
//! and checks), with the IP protocol 253 (RFC 3692: for experiments) as its
//! mark, the length less what was left out, the checksum updated for both.
//! After it, instead of UDP, VXLAN and the Ethernet header:
//!
//! | Bytes | What |
//! |---|---|
//! | 2 | UDP source port (the hash of the flow inside) |
//! | 3 | VNI |
//! | 1 | kind: `0x10` (version 1) \| `0x08` with a VLAN tag \| the code of the EtherType (1 IPv4, 2 IPv6, 3 ARP, 0 another) |
//! | 12 | destination and source MAC |
//! | 2 | the TCI of the tag (with a tag) |
//! | 2 | the EtherType (code 0 only) |
//!
//! So a frame with a tag (every frame through a tunnel of wanderlan has
//! one) and IPv4, IPv6 or ARP behind it loses 14 bytes, one without a tag
//! 12; with another EtherType 2 less. The frame and every byte of its
//! headers come out of the decoder as they went in (the VNI and the source
//! port travel along: no table at either end, no state per peer or flow).
//!
//! What is compressed ([`emit_encode`], outgoing on a network's WireGuard
//! device and on each of its lane devices, last in their programs, after
//! the steering to the lanes): a VXLAN packet of IPv4 without options and
//! not fragmented, whose IP length is that of the skb, to the inner address
//! and port of a peer that decodes ([`Compress::peers`]), without a UDP
//! checksum, with exactly the flag of the VNI, whose frame is not TCP over
//! IPv4 or IPv6 right after the Ethernet header or its one tag (a fragment
//! of an inner TCP packet over IPv4 neither: its protocol says TCP), at
//! least 64 bytes long, and no GSO packet. UDP, ICMP, ICMPv6, ARP, the
//! parts of a split frame, broadcasts and frames of every other protocol
//! are compressed; TCP is not: it comes in GSO packets on the way out and
//! is merged by GRO on the way in, which see only packets of UDP (GRO runs
//! before tc ingress; a packet of protocol 253 meets no GRO, a forwarded
//! frame of UDP is never merged anyway).
//!
//! What is decoded ([`emit_decode`], incoming on a network's WireGuard
//! device and on each lane device that hands on itself, first in their
//! programs; a lane device that hands everything to the network's device
//! is decoded there): every packet of IPv4 with protocol 253. One that does
//! not decode cleanly (options, a fragment, a length other than that of the
//! skb, too short for its kind, another version, a helper that fails) is
//! dropped and counted ([`Count::Undecodable`]), never passed on half
//! rebuilt. Each box decodes always, whatever it sends: a peer that turns
//! the compression off or starts again finds the decoder in place.
//!
//! Both work with `bpf_skb_adjust_room` at the network header
//! (`BPF_ADJ_ROOM_NET`: right after the IPv4 header; a WireGuard device has
//! no MAC header, `skb_mac_header_len` is 0 at both hooks) with
//! `BPF_F_ADJ_ROOM_NO_CSUM_RESET`: the payload stays where it is in memory,
//! so the start of a checksum still to be computed (`CHECKSUM_PARTIAL`, the
//! frame of a socket of the box) stays right, and so does WireGuard's
//! `CHECKSUM_UNNECESSARY` of a decrypted packet, whose bytes are the same
//! again. The bytes go through the stack: the IP header and the first 34
//! bytes after it are loaded with `bpf_skb_load_bytes` (the checks before
//! read them directly where the variant does, [`super::hookgen`]),
//! rewritten in place and stored with `bpf_skb_store_bytes`: two stores on
//! the way out (the IP header, the compressed one), one on the way in. The
//! way out shrinks the packet first, so that a helper that fails there
//! leaves it as it was (it then leaves uncompressed); one that fails after
//! it drops the packet and counts it ([`Count::CompressFailed`]). The stack
//! is written in an order that the verifier of every 6.6 takes (see
//! [`super::hookgen`]): no narrow store at the start of an 8-byte slot
//! before another one into that slot.

use super::bpf::*;
use super::ctable::{self, Stat};
use super::hook::{Compress, Count};

/// The IP protocol of a compressed packet.
pub const PROTO: u8 = 253;
/// The high nibble of the kind: the version of the format.
pub const VERSION: u8 = 0x10;
/// The bits of the kind that must be as a decoder of this version knows
/// them: the version, and the reserved bit.
const KIND_FIXED: i32 = 0xf4;
/// A bit of the kind: the frame had a VLAN tag (802.1Q).
pub const TAGGED: u8 = 0x08;
/// The codes of the EtherType in the kind (0: another one, carried).
const CODES: [(u8, u16); 3] = [(1, 0x0800), (2, 0x86dd), (3, 0x0806)];
/// The switch that turns the compression off on a box (`0`; unset or `1`:
/// on): it then says to no peer that it decodes, so that none compresses
/// to it, and compresses nothing itself; it still decodes (a peer may
/// compress until its next answer to a probe, within seconds).
pub const ENV: &str = "WANDERLAN_COMPRESS";

/// The switch of this process, as its start read it ([`start`]).
static OFF: std::sync::OnceLock<bool> = std::sync::OnceLock::new();

/// Whether a value of [`ENV`] turns the compression off, or what is wrong
/// with it.
pub fn off_of(value: Option<&str>) -> Result<bool, String> {
    match value.map(str::trim) {
        None | Some("" | "1") => Ok(false),
        Some("0") => Ok(true),
        Some(v) => Err(format!("{ENV}={v} is neither 1 nor 0")),
    }
}

/// Reads the switch once, at the start of the daemon: off for `0` (a value
/// that is neither leaves it on; the error says so).
pub fn start(value: Option<&str>) -> Result<bool, String> {
    let read = off_of(value);
    let off = *OFF.get_or_init(|| read.clone().unwrap_or(false));
    read.map(|_| off)
}

/// Whether the compression is off in this process (on where [`start`] did
/// not read the switch: tests, other processes).
pub fn off() -> bool {
    OFF.get().copied().unwrap_or(false)
}

/// What the packet needs at least for the way out (the IP header, UDP,
/// VXLAN, the Ethernet header with a tag, the inner IPv4 header up to its
/// protocol).
const MIN_OUT: i32 = 64;
/// The headers it rewrites (IP, UDP, VXLAN and the Ethernet header with a
/// tag).
const HDRS: i32 = 20 + 8 + 8 + 18;
/// The compressed header without a tag and EtherType.
const SHORT: i32 = 18;

/// Where the headers go on the stack (8-byte aligned; between the counters,
/// -144 down, see [`super::hookgen::count`], and the blocks of the lanes,
/// -312 down): the IP header at 0, the original header
/// after it at 20; the compressed header is put together in its place from
/// 30 on (where VXLAN's reserved bytes were).
const S: i16 = -296;
/// Where the compressed header starts on the stack.
const S_C: i16 = S + 30;

/// `bpf_skb_adjust_room` right after the network header.
const BPF_ADJ_ROOM_NET: i32 = 0;
/// `BPF_F_ADJ_ROOM_NO_CSUM_RESET`.
const BPF_F_ADJ_ROOM_NO_CSUM_RESET: i32 = 1 << 5;
/// `bpf_map_update_elem` only where there is no entry.
const BPF_NOEXIST: i32 = 1;

/// The offset of the IP header: 0 on a WireGuard device, after the
/// Ethernet header in a test run.
fn offset(c: &Compress) -> i32 {
    if c.l3 { 0 } else { ETH }
}

/// What a frame (by the EtherType right after its MACs) carries, and the
/// way through the encoder.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Kind {
    tagged: bool,
    /// An EtherType without a code (carried).
    other: bool,
}

impl Kind {
    /// The four.
    const ALL: [Self; 4] = [
        Self {
            tagged: false,
            other: false,
        },
        Self {
            tagged: false,
            other: true,
        },
        Self {
            tagged: true,
            other: false,
        },
        Self {
            tagged: true,
            other: true,
        },
    ];

    /// The bytes of the compressed header.
    fn len(self) -> i32 {
        SHORT + if self.tagged { 2 } else { 0 } + if self.other { 2 } else { 0 }
    }

    /// The bytes of the headers it replaces after the IP header.
    fn original(self) -> i32 {
        if self.tagged { 34 } else { 30 }
    }

    /// The bytes left out.
    fn saved(self) -> i32 {
        self.original() - self.len()
    }
}

/// The block that compresses the VXLAN packets to the peers of `c` (r6 the
/// skb): on to `next` with the packet compressed or as it was, to `drop`
/// where the packet was half rewritten (counted with `count`). Nothing is
/// left in the registers. No code without peers. To the peers of the table
/// ([`Compress::table`]) a frame goes short or as a definition where its
/// conversation has an entry ([`table_encode`]).
pub(super) fn emit_encode(
    a: &mut Asm,
    access: Access,
    c: &Compress,
    count: bool,
    next: Label,
    drop: Label,
) {
    if c.peers.is_empty() {
        return;
    }
    let off = offset(c);
    let table = !c.table.is_empty();
    let failed = a.label();
    let peer = a.label();
    let tagged = a.label();
    // IPv4, no GSO packet, long enough.
    a.ldx(Size::W, R2, R6, SKB_PROTOCOL);
    a.jmpi(JNE, R2, be16(0x0800), next);
    a.ldx(Size::W, R2, R6, SKB_GSO_SIZE);
    a.jmpi(JNE, R2, 0, next);
    // (The addresses and ports first: what is no tunnel packet, the TCP
    // of the lane relay's legs, leaves after fewer bytes.)
    let h = read(a, access, (off, 24), S, R5, next);
    // IPv4 without options, UDP, no fragment.
    h.ldx(a, Size::B, R2, 0);
    a.jmpi(JNE, R2, 0x45, next);
    h.ldx(a, Size::B, R2, 9);
    a.jmpi(JNE, R2, PROTO_UDP, next);
    h.ldx(a, Size::H, R2, 6);
    a.alui(AND, R2, 0xff3f);
    a.jmpi(JNE, R2, 0, next);
    // To a peer that decodes, at the port of its tunnels (with the table:
    // r9 its slot + 1, 0 for a peer without).
    h.ldx(a, Size::W, R2, 16);
    h.ldx(a, Size::H, R3, 22);
    for (addr, port) in &c.peers {
        let other = a.label();
        a.jmp32i(JNE, R2, u32::from_ne_bytes(addr.octets()), other);
        if table {
            a.jmpi(JNE, R3, be16(*port), other);
            let slot = c
                .table
                .iter()
                .find(|(t, _)| t == addr)
                .map_or(0, |(_, s)| i32::from(*s) + 1);
            a.movi(R9, slot);
            a.ja(peer);
        } else {
            a.jmpi(JEQ, R3, be16(*port), peer);
        }
        a.bind(other);
    }
    a.ja(next);
    a.bind(peer);
    let h = read(a, access, (off, MIN_OUT), S, R5, next);
    // No UDP checksum; VXLAN with the flag of the VNI alone.
    h.ldx(a, Size::H, R2, 26);
    a.jmpi(JNE, R2, 0, next);
    h.ldx(a, Size::W, R2, 28);
    a.jmp32i(JNE, R2, u32::from_ne_bytes([8, 0, 0, 0]), next);
    h.ldx(a, Size::B, R2, 35);
    a.jmpi(JNE, R2, 0, next);
    // r7: the IP length, that of the skb, and of UDP with its header.
    h.ldx(a, Size::H, R7, 2);
    a.swap16(R7);
    a.ldx(Size::W, R2, R6, SKB_LEN);
    if off != 0 {
        a.alui(SUB, R2, off);
    }
    a.jmp(JNE, R2, R7, next);
    h.ldx(a, Size::H, R2, 24);
    a.swap16(R2);
    a.alui(ADD, R2, 20);
    a.jmp(JNE, R2, R7, next);

    // The frame: r8 its kind; TCP over IPv4 or IPv6 stays as it is.
    let ways = Kind::ALL.map(|k| (k, a.label()));
    let tab = a.label();
    let go = |tagged: bool, other: bool| {
        if table {
            tab
        } else {
            way_of(&ways, Kind { tagged, other }, next)
        }
    };
    h.ldx(a, Size::H, R2, 48);
    a.jmpi(JEQ, R2, be16(0x8100), tagged);
    for tag in [false, true] {
        if tag {
            a.bind(tagged);
            h.ldx(a, Size::H, R2, 52);
        }
        // Where the inner IP header is.
        let ip = if tag { 54 } else { 50 };
        let base = i32::from(VERSION) | if tag { i32::from(TAGGED) } else { 0 };
        for (code, ether_type) in CODES {
            let not = a.label();
            a.jmpi(JNE, R2, be16(ether_type), not);
            a.movi(R8, base | i32::from(code));
            match ether_type {
                0x0800 => {
                    h.ldx(a, Size::B, R2, ip + 9);
                    a.jmpi(JEQ, R2, 6, next);
                }
                0x86dd => {
                    h.ldx(a, Size::B, R2, ip + 6);
                    a.jmpi(JEQ, R2, 6, next);
                }
                _ => {}
            }
            a.ja(go(tag, false));
            a.bind(not);
        }
        a.movi(R8, base);
        a.ja(go(tag, true));
    }

    if table {
        a.bind(tab);
        table_encode(a, access, off, &ways, next, failed);
    }
    for (kind, label) in ways {
        a.bind(label);
        squeeze(a, access, kind, off, !table, next, failed);
    }
    a.bind(failed);
    if count {
        super::hookgen::count(a, Count::CompressFailed);
    }
    a.ja(drop);
}

/// The label of the way of `kind` in `ways`.
fn way_of(ways: &[(Kind, Label); 4], kind: Kind, none: Label) -> Label {
    ways.iter()
        .find(|(k, _)| *k == kind)
        .map_or(none, |(_, l)| *l)
}

/// On to the way of the kind byte of v1 in r8 (its tag bit, its code).
fn by_kind(a: &mut Asm, ways: &[(Kind, Label); 4]) {
    let coded = a.label();
    let tagged = Kind {
        tagged: true,
        other: true,
    };
    let untagged = Kind {
        tagged: false,
        other: true,
    };
    a.mov(R2, R8);
    a.alui(AND, R2, i32::from(TAGGED) | 3);
    a.jmpi(JEQ, R2, i32::from(TAGGED), way_of(ways, tagged, coded));
    a.jmpi(JEQ, R2, 0, way_of(ways, untagged, coded));
    a.bind(coded);
    a.alui(AND, R2, i32::from(TAGGED));
    a.jmpi(
        JNE,
        R2,
        0,
        way_of(
            ways,
            Kind {
                tagged: true,
                other: false,
            },
            coded,
        ),
    );
    a.ja(way_of(
        ways,
        Kind {
            tagged: false,
            other: false,
        },
        coded,
    ));
}

/// Where the blocks of the table keep their values on the stack, after the
/// headers (each slot written with stores of 8 bytes only, or by a helper
/// before any): the encoder the handle, the decoder the first bytes of a
/// packet of the table (kind, index, an EtherType).
const S_T0: i16 = S + 56;
/// The decoder the key of the entry, the encoder the value of a new
/// conversation noted (1).
const S_KEY: i16 = S + 64;
/// The key of the counters of the slot.
const S_STAT: i16 = S + 72;
/// The key of the conversation (20 bytes, [`ctable::Key`]).
const S_TXKEY: i16 = S + 80;

/// The table's way out of a frame to a peer (r7 the IP length, r8 the kind
/// byte of v1, r9 the slot + 1 of the peer, 0 for one without): the
/// conversation looked up ([`ctable::TX_MAP`]); confirmed, the frame
/// leaves short; defining, as a definition; else as v1 (`v1`), its
/// conversation noted where it has no entry ([`ctable::WANT_MAP`]).
fn table_encode(
    a: &mut Asm,
    access: Access,
    off: i32,
    v1: &[(Kind, Label); 4],
    next: Label,
    failed: Label,
) {
    if access == Access::Direct {
        load_bytes(a, off, HDRS, S, next);
    }
    let plain = a.label();
    let to_v1 = a.label();
    let miss = a.label();
    let short = a.label();
    let def = a.label();
    a.jmpi(JEQ, R9, 0, to_v1);
    // The key: the VNI, the slot (in VXLAN's reserved byte, 0), the MACs,
    // the TPID and the TCI of a tag (else 0).
    a.ldx(Size::DW, R2, R10, S + 32);
    a.mov(R3, R9);
    a.alui(ADD, R3, -1);
    a.alui(LSH, R3, 24);
    a.alu(OR, R2, R3);
    a.stx(Size::DW, R10, S_TXKEY, R2);
    a.ldx(Size::DW, R2, R10, S + 40);
    a.stx(Size::DW, R10, S_TXKEY + 8, R2);
    let untagged = a.label();
    a.movi(R2, 0);
    a.mov(R3, R8);
    a.alui(AND, R3, i32::from(TAGGED));
    a.jmpi(JEQ, R3, 0, untagged);
    a.ldx(Size::W, R2, R10, S + 48);
    a.bind(untagged);
    a.stx(Size::DW, R10, S_TXKEY + 16, R2);
    // Its handle, the handle's state (marked as used).
    a.ld_map_fd(R1, MAP_CT_TX);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(S_TXKEY));
    a.call(MAP_LOOKUP_ELEM);
    a.jmpi(JEQ, R0, 0, miss);
    a.ldx(Size::W, R2, R0, 0);
    a.stx(Size::DW, R10, S_T0, R2);
    a.ld_map_fd(R1, MAP_CT_ST);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(S_T0));
    a.call(MAP_LOOKUP_ELEM);
    a.jmpi(JEQ, R0, 0, plain);
    let touched = a.label();
    let at = i16::try_from(ctable::ST_TOUCHED).unwrap_or(4);
    a.ldx(Size::B, R3, R0, at);
    a.jmpi(JNE, R3, 0, touched);
    a.sti(Size::B, R0, at, 1);
    a.bind(touched);
    a.ldx(Size::B, R3, R0, 0);
    a.mov(R4, R3);
    a.alui(
        AND,
        R4,
        i32::from(ctable::ST_CONFIRMED | ctable::ST_DEFINING),
    );
    a.jmpi(JEQ, R4, i32::from(ctable::ST_CONFIRMED), short);
    a.jmpi(JEQ, R4, i32::from(ctable::ST_DEFINING), def);
    a.ja(plain);

    // No entry: the conversation noted (one more packet), the frame as v1.
    a.bind(miss);
    let new = a.label();
    a.ld_map_fd(R1, MAP_CT_WANT);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(S_TXKEY));
    a.call(MAP_LOOKUP_ELEM);
    a.jmpi(JEQ, R0, 0, new);
    a.movi(R1, 1);
    a.atomic_add(Size::DW, R0, 0, R1);
    a.ja(plain);
    a.bind(new);
    a.sti(Size::DW, R10, S_KEY, 1);
    a.ld_map_fd(R1, MAP_CT_WANT);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(S_TXKEY));
    a.mov(R3, R10);
    a.alui(ADD, R3, i32::from(S_KEY));
    a.movi(R4, BPF_NOEXIST);
    a.call(MAP_UPDATE_ELEM);
    a.bind(plain);
    stat(a, Stat::TxPlain);
    a.bind(to_v1);
    by_kind(a, v1);

    // Short: the kind (the code, the generation) and the index after the
    // IP header.
    let shorts = Kind::ALL.map(|k| (k, a.label()));
    a.bind(short);
    a.mov(R2, R8);
    a.alui(AND, R2, 3);
    a.mov(R4, R3);
    a.alui(AND, R4, i32::from(ctable::ST_GEN));
    a.alui(LSH, R4, 3);
    a.alu(OR, R2, R4);
    a.stx(Size::B, R10, S + 20, R2);
    a.ldx(Size::B, R2, R10, S_T0);
    a.stx(Size::B, R10, S + 21, R2);
    by_kind(a, &shorts);
    // A definition: the kind (the tag, the code, the generation) where
    // VXLAN's reserved bytes were, before the VNI; the index after it.
    let defs = Kind::ALL.map(|k| (k, a.label()));
    a.bind(def);
    a.mov(R2, R8);
    a.alui(AND, R2, 3);
    a.mov(R4, R3);
    a.alui(AND, R4, i32::from(ctable::ST_GEN));
    a.alui(LSH, R4, 3);
    a.alu(OR, R2, R4);
    a.mov(R4, R8);
    a.alui(AND, R4, i32::from(TAGGED));
    a.alui(LSH, R4, 2);
    a.alu(OR, R2, R4);
    a.alui(OR, R2, i32::from(ctable::KIND_DEF));
    a.stx(Size::B, R10, S + 31, R2);
    a.ldx(Size::B, R2, R10, S_T0);
    a.stx(Size::B, R10, S + 35, R2);
    by_kind(a, &defs);

    for (kind, label) in shorts {
        a.bind(label);
        // Another EtherType after the index.
        if kind.other {
            a.ldx(Size::H, R2, R10, if kind.tagged { S + 52 } else { S + 48 });
            a.stx(Size::H, R10, S + 22, R2);
        }
        let len = table_len(kind, false);
        shrink(a, kind.original() - len, ctable::PROTO, next);
        store(a, off, S, 20 + len, failed);
        stat(a, Stat::TxShort);
        a.ja(next);
    }
    for (kind, label) in defs {
        a.bind(label);
        // The TCI over the TPID, another EtherType after it (as v1).
        if kind.tagged {
            a.ldx(Size::H, R2, R10, S + 50);
            if kind.other {
                a.ldx(Size::H, R3, R10, S + 52);
                a.stx(Size::H, R10, S + 50, R3);
            }
            a.stx(Size::H, R10, S + 48, R2);
        }
        let len = table_len(kind, true);
        shrink(a, kind.original() - len, ctable::PROTO, next);
        store(a, off, S, 20, failed);
        store(a, off + 20, S + 31, len, failed);
        stat(a, Stat::TxDef);
        a.ja(next);
    }
}

/// The bytes after the IP header of a packet of the table of a frame of
/// `kind`: short (kind, index, an EtherType), or a definition (kind, VNI,
/// index, MACs, a TCI, an EtherType).
fn table_len(kind: Kind, def: bool) -> i32 {
    let other = if kind.other { 2 } else { 0 };
    if def {
        17 + if kind.tagged { 2 } else { 0 } + other
    } else {
        2 + other
    }
}

/// The IP header on the stack `saved` bytes shorter and of protocol `to`,
/// the packet shrunk by as much: on to `next` where the helper fails (the
/// packet as it was).
fn shrink(a: &mut Asm, saved: i32, to: u8, next: Label) {
    ip_header(a, -saved, 17, to);
    a.mov(R1, R6);
    a.movi(R2, -saved);
    a.movi(R3, BPF_ADJ_ROOM_NET);
    a.movi(R4, BPF_F_ADJ_ROOM_NO_CSUM_RESET);
    a.call(SKB_ADJUST_ROOM);
    a.jmpi(JNE, R0, 0, next);
}

/// One more in the counter `which` of the slot of r9 (its slot + 1; 0: the
/// counters of no slot, [`ctable::NO_SLOT`]), per CPU.
fn stat(a: &mut Asm, which: Stat) {
    let have = a.label();
    let done = a.label();
    let at = i16::try_from(which as usize * 8).unwrap_or(0);
    a.mov(R2, R9);
    a.alui(ADD, R2, -1);
    a.jmpi(JLE, R2, i32::try_from(ctable::SLOTS - 1).unwrap_or(0), have);
    a.movi(R2, i32::try_from(ctable::NO_SLOT).unwrap_or(0));
    a.bind(have);
    a.stx(Size::DW, R10, S_STAT, R2);
    a.ld_map_fd(R1, MAP_CT_CNT);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(S_STAT));
    a.call(MAP_LOOKUP_ELEM);
    a.jmpi(JEQ, R0, 0, done);
    a.ldx(Size::DW, R1, R0, at);
    a.alui(ADD, R1, 1);
    a.stx(Size::DW, R0, at, R1);
    a.bind(done);
}

/// The way out of a frame of `kind` (r7 the IP length, r8 the kind byte):
/// the headers onto the stack (`load`: they are not yet), the compressed
/// header put together, the packet shrunk, both headers stored; on to
/// `next` (compressed, or as it was where the helpers fail before it
/// changed), or to `failed`.
fn squeeze(
    a: &mut Asm,
    access: Access,
    kind: Kind,
    off: i32,
    load: bool,
    next: Label,
    failed: Label,
) {
    // (The helper variant loaded them in its checks.)
    if access == Access::Direct && load {
        load_bytes(a, off, HDRS, S, next);
    }
    // The source port where VXLAN's reserved bytes were, then the kind in
    // the byte after the VNI: the start of the compressed header.
    a.ldx(Size::H, R2, R10, S + 20);
    a.stx(Size::H, R10, S_C, R2);
    a.stx(Size::B, R10, S + 35, R8);
    // The MACs follow (in place); then the TCI over the TPID, and another
    // EtherType after it (the start of the 8-byte slot last).
    if kind.tagged {
        a.ldx(Size::H, R2, R10, S + 50);
        if kind.other {
            a.ldx(Size::H, R3, R10, S + 52);
            a.stx(Size::H, R10, S + 50, R3);
        }
        a.stx(Size::H, R10, S + 48, R2);
    }
    shrink(a, kind.saved(), PROTO, next);
    store(a, off, S, 20, failed);
    store(a, off + 20, S_C, kind.len(), failed);
    a.ja(next);
}

/// The block that decodes the compressed packets (r6 the skb): on to
/// `next` with the packet as it was before it was compressed (or one that
/// is none, untouched), to `drop` with one that does not decode (counted
/// with `count`). Nothing is left in the registers. The packets of the
/// table ([`ctable::PROTO`]) too ([`table_decode`]).
pub(super) fn emit_decode(
    a: &mut Asm,
    access: Access,
    c: &Compress,
    count: bool,
    next: Label,
    drop: Label,
) {
    let off = offset(c);
    let bad = a.label();
    let tagged = a.label();
    let compressed = a.label();
    let tab = a.label();
    a.ldx(Size::W, R2, R6, SKB_PROTOCOL);
    a.jmpi(JNE, R2, be16(0x0800), next);
    let h = read(a, access, (off, 20), S, R5, next);
    h.ldx(a, Size::B, R2, 9);
    a.jmpi(JEQ, R2, i32::from(PROTO), compressed);
    a.jmpi(JNE, R2, i32::from(ctable::PROTO), next);
    a.bind(compressed);
    // From here on a compressed packet: decoded, or dropped.
    h.ldx(a, Size::B, R2, 0);
    a.jmpi(JNE, R2, 0x45, bad);
    h.ldx(a, Size::H, R2, 6);
    a.alui(AND, R2, 0xff3f);
    a.jmpi(JNE, R2, 0, bad);
    // r7: the IP length, that of the skb.
    h.ldx(a, Size::H, R7, 2);
    a.swap16(R7);
    a.ldx(Size::W, R2, R6, SKB_LEN);
    if off != 0 {
        a.alui(SUB, R2, off);
    }
    a.jmp(JNE, R2, R7, bad);
    // The IP header onto the stack; a packet of the table goes its way.
    if access == Access::Direct {
        load_bytes(a, off, 20, S, bad);
    }
    a.ldx(Size::B, R2, R10, S + 9);
    a.jmpi(JEQ, R2, i32::from(ctable::PROTO), tab);
    // The compressed header without a tag onto the stack.
    load_bytes(a, off + 20, SHORT, S_C, bad);
    // r8: the kind, of this version.
    a.ldx(Size::B, R8, R10, S + 35);
    a.mov(R2, R8);
    a.alui(AND, R2, KIND_FIXED);
    a.jmpi(JNE, R2, i32::from(VERSION), bad);
    let way = |a: &mut Asm, tag: bool| {
        let other = a.label();
        a.mov(R2, R8);
        a.alui(AND, R2, 3);
        a.jmpi(JEQ, R2, 0, other);
        let kind = Kind {
            tagged: tag,
            other: false,
        };
        // The EtherType of the code into r9 (read before the helpers).
        a.movi(R9, be16(CODES[0].1));
        for (code, ether_type) in &CODES[1..] {
            let not = a.label();
            a.jmpi(JNE, R2, i32::from(*code), not);
            a.movi(R9, be16(*ether_type));
            a.bind(not);
        }
        if tag {
            // The TCI behind the MACs; it moves behind the TPID, the
            // EtherType behind it (the start of the slot last).
            load_bytes(a, off + 20 + SHORT, 2, S + 48, bad);
            a.ldx(Size::H, R2, R10, S + 48);
            a.stx(Size::H, R10, S + 50, R2);
            a.stx(Size::H, R10, S + 52, R9);
            a.sti(Size::H, R10, S + 48, be16(0x8100));
        } else {
            a.stx(Size::H, R10, S + 48, R9);
        }
        unsqueeze(a, kind, off, c.port, next, bad);
        // Another EtherType, carried.
        a.bind(other);
        let kind = Kind {
            tagged: tag,
            other: true,
        };
        if tag {
            load_bytes(a, off + 20 + SHORT, 4, S + 48, bad);
            a.ldx(Size::H, R2, R10, S + 48);
            a.ldx(Size::H, R3, R10, S + 50);
            a.stx(Size::H, R10, S + 52, R3);
            a.stx(Size::H, R10, S + 50, R2);
            a.sti(Size::H, R10, S + 48, be16(0x8100));
        } else {
            load_bytes(a, off + 20 + SHORT, 2, S + 48, bad);
        }
        unsqueeze(a, kind, off, c.port, next, bad);
    };
    a.mov(R2, R8);
    a.alui(AND, R2, i32::from(TAGGED));
    a.jmpi(JNE, R2, 0, tagged);
    way(a, false);
    a.bind(tagged);
    way(a, true);
    a.bind(tab);
    let missed = a.label();
    table_decode(a, c, off, next, bad, missed);
    a.bind(bad);
    if count {
        super::hookgen::count(a, Count::Undecodable);
    }
    a.ja(drop);
    a.bind(missed);
    if count {
        super::hookgen::count(a, Count::TableMiss);
    }
    a.ja(drop);
}

/// The EtherType of the code of the kind byte at [`S_T0`] into `dst`
/// (r2 used).
fn ether_type_of_code(a: &mut Asm, dst: u8) {
    a.ldx(Size::B, R2, R10, S_T0);
    a.alui(AND, R2, 3);
    a.movi(dst, be16(CODES[0].1));
    for (code, ether_type) in &CODES[1..] {
        let not = a.label();
        a.jmpi(JNE, R2, i32::from(*code), not);
        a.movi(dst, be16(*ether_type));
        a.bind(not);
    }
}

/// The table's way in of a packet of the table (r7 the IP length, the IP
/// header on the stack): a definition decodes by itself and writes its
/// entry where its source has a slot here ([`install`]); a short packet
/// decodes from the entry of its index, valid, whole and of its
/// generation, else it goes to `missed` (dropped), never guessed. On to
/// `next` decoded, or to `bad`.
fn table_decode(a: &mut Asm, c: &Compress, off: i32, next: Label, bad: Label, missed: Label) {
    let table = !c.table.is_empty();
    let def = a.label();
    // The kind, the index (of a definition the first byte of the VNI).
    load_bytes(a, off + 20, 2, S_T0, bad);
    a.ldx(Size::B, R8, R10, S_T0);
    a.mov(R2, R8);
    a.alui(
        AND,
        R2,
        i32::from(ctable::KIND_VERSION | ctable::KIND_RESERVED),
    );
    a.jmpi(JNE, R2, 0, bad);
    // r9: the slot + 1 of the source, 0 for one without.
    a.movi(R9, 0);
    if table {
        let found = a.label();
        a.ldx(Size::W, R2, R10, S + 12);
        for (addr, slot) in &c.table {
            let other = a.label();
            a.jmp32i(JNE, R2, u32::from_ne_bytes(addr.octets()), other);
            a.movi(R9, i32::from(*slot) + 1);
            a.ja(found);
            a.bind(other);
        }
        a.bind(found);
    }
    a.mov(R2, R8);
    a.alui(AND, R2, i32::from(ctable::KIND_DEF));
    a.jmpi(JNE, R2, 0, def);

    // Short: never with the tag bit; from a source with a slot.
    a.mov(R2, R8);
    a.alui(AND, R2, i32::from(ctable::KIND_TAGGED));
    a.jmpi(JNE, R2, 0, bad);
    if table {
        let unknown = a.label();
        let other = a.label();
        let no_entry = a.label();
        a.jmpi(JEQ, R9, 0, unknown);
        a.mov(R2, R8);
        a.alui(AND, R2, 3);
        a.jmpi(JEQ, R2, 0, other);
        short_in(a, c, off, false, next, bad, no_entry);
        a.bind(other);
        short_in(a, c, off, true, next, bad, no_entry);
        // Missed: the time into the entry (for the daemon, once in a
        // while), counted.
        a.bind(no_entry);
        let stamped = a.label();
        a.call(KTIME_GET_NS);
        a.alui(RSH, R0, 20);
        a.mov(R8, R0);
        a.ld_map_fd(R1, MAP_CT_RX);
        a.mov(R2, R10);
        a.alui(ADD, R2, i32::from(S_KEY));
        a.call(MAP_LOOKUP_ELEM);
        a.jmpi(JEQ, R0, 0, stamped);
        let at = i16::try_from(ctable::RX_MISSED).unwrap_or(28);
        a.ldx(Size::W, R3, R0, at);
        a.mov(R4, R8);
        a.alu32(SUB, R4, R3);
        a.jmp32i(JLT, R4, ctable::RX_STAMP_EVERY.unsigned_abs(), stamped);
        a.stx(Size::W, R0, at, R8);
        a.bind(stamped);
        a.bind(unknown);
        stat(a, Stat::RxDropped);
    }
    a.ja(missed);

    // A definition, by the tag bit and the code.
    a.bind(def);
    load_bytes(a, off + 20, 17, S + 31, bad);
    let tagged = a.label();
    a.mov(R2, R8);
    a.alui(AND, R2, i32::from(ctable::KIND_TAGGED));
    a.jmpi(JNE, R2, 0, tagged);
    for tag in [false, true] {
        if tag {
            a.bind(tagged);
        }
        let other = a.label();
        a.mov(R2, R8);
        a.alui(AND, R2, 3);
        a.jmpi(JEQ, R2, 0, other);
        def_in(
            a,
            c,
            off,
            Kind {
                tagged: tag,
                other: false,
            },
            next,
            bad,
        );
        a.bind(other);
        def_in(
            a,
            c,
            off,
            Kind {
                tagged: tag,
                other: true,
            },
            next,
            bad,
        );
    }
}

/// A short packet of the table (r9 the slot + 1 of its source, not 0; its
/// kind and index at [`S_T0`]), its EtherType carried (`other`) or by its
/// code: the headers rebuilt from its entry where that is valid, whole (the
/// same version in its three words) and of the packet's generation; else to
/// `missed` (the key of the entry at [`S_KEY`]).
fn short_in(
    a: &mut Asm,
    c: &Compress,
    off: i32,
    other: bool,
    next: Label,
    bad: Label,
    missed: Label,
) {
    // r8: the EtherType (before the helpers).
    if other {
        load_bytes(a, off + 22, 2, S_T0 + 2, bad);
        a.ldx(Size::H, R8, R10, S_T0 + 2);
    } else {
        ether_type_of_code(a, R8);
    }
    a.mov(R2, R9);
    a.alui(ADD, R2, -1);
    a.alui(LSH, R2, 8);
    a.ldx(Size::B, R3, R10, S_T0 + 1);
    a.alu(OR, R2, R3);
    a.stx(Size::DW, R10, S_KEY, R2);
    a.ld_map_fd(R1, MAP_CT_RX);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(S_KEY));
    a.call(MAP_LOOKUP_ELEM);
    a.jmpi(JEQ, R0, 0, missed);
    // Each word in one load (a write of the daemon or of another CPU
    // changes each whole); the three of one version.
    a.ldx(Size::DW, R2, R0, 0);
    a.ldx(Size::DW, R3, R0, 8);
    a.ldx(Size::DW, R4, R0, 16);
    a.mov(R5, R2);
    a.alu(XOR, R5, R3);
    a.alui(AND, R5, 0xff);
    a.jmpi(JNE, R5, 0, missed);
    a.mov(R5, R2);
    a.alu(XOR, R5, R4);
    a.alui(AND, R5, 0xff);
    a.jmpi(JNE, R5, 0, missed);
    // Valid, of the packet's generation.
    a.ldx(Size::B, R1, R10, S_T0);
    a.alui(AND, R1, i32::from(ctable::KIND_GEN));
    a.alui(RSH, R1, 3);
    a.alui(OR, R1, i32::from(ctable::RX_VALID));
    a.mov(R5, R2);
    a.alui(RSH, R5, 8);
    a.alui(AND, R5, i32::from(ctable::RX_VALID | ctable::RX_GEN));
    a.jmp(JNE, R5, R1, missed);
    // The VNI and VXLAN's reserved byte, the MACs.
    a.mov(R5, R2);
    a.alui(RSH, R5, 16);
    a.alui(AND, R5, 0x00ff_ffff);
    a.mov(R1, R3);
    a.alui(RSH, R1, 8);
    a.alui(LSH, R1, 32);
    a.alu(OR, R5, R1);
    a.stx(Size::DW, R10, S + 32, R5);
    a.mov(R5, R3);
    a.alui(RSH, R5, 40);
    a.alui(AND, R5, 0xffff);
    a.mov(R1, R4);
    a.alui(RSH, R1, 8);
    a.alui(LSH, R1, 16);
    a.alu(OR, R5, R1);
    a.stx(Size::DW, R10, S + 40, R5);
    // The tag and the EtherType, or the EtherType.
    let tagged = a.label();
    a.mov(R5, R2);
    a.alui(AND, R5, i32::from(ctable::RX_TAGGED) << 8);
    a.jmpi(JNE, R5, 0, tagged);
    a.stx(Size::DW, R10, S + 48, R8);
    let len = 2 + if other { 2 } else { 0 };
    grow(
        a,
        (30 - len, 30),
        off,
        c.port,
        ctable::PROTO,
        true,
        false,
        bad,
    );
    stat(a, Stat::RxShort);
    a.ja(next);
    a.bind(tagged);
    a.mov(R5, R2);
    a.alui(RSH, R5, 40);
    a.alui(AND, R5, 0xffff);
    a.alui(LSH, R5, 16);
    a.alui(OR, R5, 0x0081);
    a.mov(R1, R8);
    a.alui(LSH, R1, 32);
    a.alu(OR, R5, R1);
    a.stx(Size::DW, R10, S + 48, R5);
    grow(
        a,
        (34 - len, 34),
        off,
        c.port,
        ctable::PROTO,
        true,
        false,
        bad,
    );
    stat(a, Stat::RxShort);
    a.ja(next);
}

/// A definition of `kind` (its first 17 bytes at S + 31, r9 the slot + 1
/// of its source or 0): its entry written ([`install`]) where the source
/// has a slot, the headers rebuilt from the packet.
fn def_in(a: &mut Asm, c: &Compress, off: i32, kind: Kind, next: Label, bad: Label) {
    let table = !c.table.is_empty();
    // The TCI behind the MACs, another EtherType behind it (where it
    // goes).
    if kind.tagged {
        load_bytes(a, off + 20 + 17, 2, S + 48, bad);
        if kind.other {
            load_bytes(a, off + 20 + 19, 2, S + 52, bad);
        }
    } else if kind.other {
        load_bytes(a, off + 20 + 17, 2, S + 48, bad);
    }
    if table {
        let done = a.label();
        a.jmpi(JEQ, R9, 0, done);
        install(a, kind.tagged, done);
        a.bind(done);
    }
    // The EtherType of the code, the TCI behind the TPID (the start of the
    // slot last).
    if !kind.other {
        ether_type_of_code(a, R8);
    }
    if kind.tagged {
        a.ldx(Size::H, R2, R10, S + 48);
        a.stx(Size::H, R10, S + 50, R2);
        if !kind.other {
            a.stx(Size::H, R10, S + 52, R8);
        }
        a.sti(Size::H, R10, S + 48, be16(0x8100));
    } else if !kind.other {
        a.stx(Size::H, R10, S + 48, R8);
    }
    let len = table_len(kind, true);
    grow(
        a,
        (kind.original() - len, kind.original()),
        off,
        c.port,
        ctable::PROTO,
        true,
        true,
        bad,
    );
    if table {
        stat(a, Stat::RxDef);
    }
    a.ja(next);
}

/// Writes the entry of a definition (r9 the slot + 1 of its source, not 0;
/// the definition at S + 31, with a tag its TCI at S + 48) where it
/// differs: its three words, each with one store, with the next version
/// (an entry read meanwhile on another CPU has words of two versions and
/// decodes nothing); and the time a definition came (once in a while, or
/// with every write). On to `done`.
fn install(a: &mut Asm, tagged: bool, done: Label) {
    a.call(KTIME_GET_NS);
    a.alui(RSH, R0, 20);
    a.mov(R8, R0);
    a.mov(R2, R9);
    a.alui(ADD, R2, -1);
    a.alui(LSH, R2, 8);
    a.ldx(Size::B, R3, R10, S + 35);
    a.alu(OR, R2, R3);
    a.stx(Size::DW, R10, S_KEY, R2);
    a.ld_map_fd(R1, MAP_CT_RX);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(S_KEY));
    a.call(MAP_LOOKUP_ELEM);
    a.jmpi(JEQ, R0, 0, done);
    // The words without the version: r2, r4, r5.
    a.ldx(Size::DW, R2, R10, S + 32);
    a.ldx(Size::DW, R3, R10, S + 40);
    a.mov(R4, R2);
    a.alui(RSH, R4, 32);
    a.alui(LSH, R4, 8);
    a.mov(R5, R3);
    a.alui(AND, R5, 0xffff);
    a.alui(LSH, R5, 40);
    a.alu(OR, R4, R5);
    a.mov(R5, R3);
    a.alui(RSH, R5, 16);
    a.alui(LSH, R5, 8);
    a.alui(LSH, R2, 40);
    a.alui(RSH, R2, 24);
    a.ldx(Size::B, R3, R10, S + 31);
    a.alui(AND, R3, i32::from(ctable::KIND_GEN));
    a.alui(RSH, R3, 3);
    let flags = ctable::RX_VALID | if tagged { ctable::RX_TAGGED } else { 0 };
    a.alui(OR, R3, i32::from(flags));
    a.alui(LSH, R3, 8);
    a.alu(OR, R2, R3);
    if tagged {
        a.ldx(Size::H, R3, R10, S + 48);
        a.alui(LSH, R3, 40);
        a.alu(OR, R2, R3);
    }
    // With the version of the entry: the same, nothing written.
    let write = a.label();
    let same = a.label();
    a.ldx(Size::DW, R1, R0, 0);
    a.alui(AND, R1, 0xff);
    a.alu(OR, R2, R1);
    a.alu(OR, R4, R1);
    a.alu(OR, R5, R1);
    a.ldx(Size::DW, R3, R0, 0);
    a.jmp(JNE, R3, R2, write);
    a.ldx(Size::DW, R3, R0, 8);
    a.jmp(JNE, R3, R4, write);
    a.ldx(Size::DW, R3, R0, 16);
    a.jmp(JNE, R3, R5, write);
    a.ja(same);
    a.bind(write);
    a.mov(R3, R1);
    a.alui(ADD, R3, 1);
    a.alui(AND, R3, 0xff);
    a.alu(XOR, R3, R1);
    a.alu(XOR, R2, R3);
    a.alu(XOR, R4, R3);
    a.alu(XOR, R5, R3);
    a.stx(Size::DW, R0, 0, R2);
    a.stx(Size::DW, R0, 8, R4);
    a.stx(Size::DW, R0, 16, R5);
    let at = i16::try_from(ctable::RX_DSEEN).unwrap_or(24);
    a.stx(Size::W, R0, at, R8);
    stat(a, Stat::RxWritten);
    a.ja(done);
    a.bind(same);
    a.ldx(Size::W, R3, R0, at);
    a.mov(R4, R8);
    a.alu32(SUB, R4, R3);
    a.jmp32i(JLT, R4, ctable::RX_STAMP_EVERY.unsigned_abs(), done);
    a.stx(Size::W, R0, at, R8);
}

/// The way in of a packet of `kind` (r7 the IP length; the Ethernet header
/// put together on the stack from 36 on): UDP and VXLAN written back
/// around the source port and the VNI, the packet grown, the headers
/// stored; on to `next`, or to `bad`.
fn unsqueeze(a: &mut Asm, kind: Kind, off: i32, port: u16, next: Label, bad: Label) {
    // The source port as it came.
    a.ldx(Size::H, R2, R10, S_C);
    a.stx(Size::H, R10, S + 20, R2);
    grow(
        a,
        (kind.saved(), kind.original()),
        off,
        port,
        PROTO,
        false,
        true,
        bad,
    );
    a.ja(next);
}

/// The packet `saved` bytes longer, with `original` bytes of headers
/// after the IP header (r7 the IP length; the Ethernet header put together
/// on the stack from 36 on, the VNI at 32): UDP (with `own_port` this box's
/// port of the tunnels as its source port too, else the one at 20) and
/// VXLAN written (with `reserved` VXLAN's byte after the VNI 0 too), the IP
/// header back from protocol `from` to UDP, the packet grown, the headers
/// stored; on to `bad` where a helper fails.
#[allow(clippy::too_many_arguments)]
fn grow(
    a: &mut Asm,
    (saved, original): (i32, i32),
    off: i32,
    port: u16,
    from: u8,
    own_port: bool,
    reserved: bool,
    bad: Label,
) {
    // UDP: the port of the tunnels here, its length, no checksum (the
    // length last: the start of its 8-byte slot, with the checksum and
    // VXLAN's flags after it).
    if own_port {
        a.sti(Size::H, R10, S + 20, be16(port));
    }
    a.sti(Size::H, R10, S + 22, be16(port));
    a.sti(Size::H, R10, S + 26, 0);
    a.sti(Size::W, R10, S + 28, i32::from_ne_bytes([8, 0, 0, 0]));
    a.mov(R2, R7);
    a.alui(ADD, R2, saved - 20);
    a.swap16(R2);
    a.stx(Size::H, R10, S + 24, R2);
    // VXLAN's reserved byte after the VNI (the kind of v1, the index of a
    // definition).
    if reserved {
        a.sti(Size::B, R10, S + 35, 0);
    }
    ip_header(a, saved, from, 17);
    a.mov(R1, R6);
    a.movi(R2, saved);
    a.movi(R3, BPF_ADJ_ROOM_NET);
    a.movi(R4, BPF_F_ADJ_ROOM_NO_CSUM_RESET);
    a.call(SKB_ADJUST_ROOM);
    a.jmpi(JNE, R0, 0, bad);
    store(a, off, S, 20 + original, bad);
}

/// The IP header on the stack at [`S`] gets `delta` bytes more length and
/// the protocol `to` instead of `from`, its checksum updated for both
/// (RFC 1624: `~(~HC + ~m + m')` over the words as the header holds them;
/// a wrong checksum stays wrong, the stack drops the packet). r2 to r5
/// used.
fn ip_header(a: &mut Asm, delta: i32, from: u8, to: u8) {
    let word = |proto: u8| i32::from(u16::from_ne_bytes([0, proto]));
    a.ldx(Size::H, R2, R10, S + 2);
    a.mov(R3, R2);
    a.swap16(R3);
    a.alui(ADD, R3, delta);
    a.swap16(R3);
    a.stx(Size::H, R10, S + 2, R3);
    a.ldx(Size::H, R4, R10, S + 10);
    a.alui(XOR, R4, 0xffff);
    a.alui(XOR, R2, 0xffff);
    a.alu(ADD, R4, R2);
    a.alu(ADD, R4, R3);
    a.alui(ADD, R4, word(from) ^ 0xffff);
    a.alui(ADD, R4, word(to));
    for _ in 0..2 {
        a.mov(R5, R4);
        a.alui(RSH, R5, 16);
        a.alui(AND, R4, 0xffff);
        a.alu(ADD, R4, R5);
    }
    a.alui(XOR, R4, 0xffff);
    a.stx(Size::H, R10, S + 10, R4);
    a.sti(Size::B, R10, S + 9, i32::from(to));
}

/// `bpf_skb_store_bytes` of `len` bytes from the stack at `from` into the
/// frame at `to`; on to `failed` where it fails.
fn store(a: &mut Asm, to: i32, from: i16, len: i32, failed: Label) {
    a.mov(R1, R6);
    a.movi(R2, to);
    a.mov(R3, R10);
    a.alui(ADD, R3, i32::from(from));
    a.movi(R4, len);
    a.movi(R5, 0);
    a.call(SKB_STORE_BYTES);
    a.jmpi(JNE, R0, 0, failed);
}

/// The bytes a frame of this shape saves inside WireGuard (before its
/// padding to 16): with a tag or not, an EtherType with a code or not.
pub fn saved(tagged: bool, coded: bool) -> u16 {
    u16::try_from(
        Kind {
            tagged,
            other: !coded,
        }
        .saved(),
    )
    .unwrap_or(0)
}

/// What the blocks do, in plain Rust, for the tests: the format as
/// [`emit_encode`] and [`emit_decode`] write and read it.
#[cfg(test)]
pub(crate) mod reference {
    use std::net::Ipv4Addr;

    use super::{CODES, PROTO, TAGGED, VERSION};

    /// The IPv4 header checksum over `h` (its field taken as 0).
    pub(crate) fn ip_checksum(h: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        for (i, c) in h[..20].chunks(2).enumerate() {
            if i != 5 {
                sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
            }
        }
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(u16::try_from(sum).unwrap_or(0))
    }

    fn set_len_proto(h: &mut [u8], len: usize, proto: u8) {
        h[2..4].copy_from_slice(&u16::try_from(len).unwrap_or(0).to_be_bytes());
        h[9] = proto;
        let c = ip_checksum(h);
        h[10..12].copy_from_slice(&c.to_be_bytes());
    }

    /// The packet `ip` (from its IP header on) compressed to one of
    /// `peers`, or `None`: it leaves as it is.
    pub(crate) fn encode(ip: &[u8], peers: &[(Ipv4Addr, u16)]) -> Option<Vec<u8>> {
        let be = |at: usize| u16::from_be_bytes([ip[at], ip[at + 1]]);
        if ip.len() < 64 || ip[0] != 0x45 || ip[9] != 17 || be(6) & 0x3fff != 0 {
            return None;
        }
        let dst = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]);
        if !peers.contains(&(dst, be(22))) {
            return None;
        }
        if be(26) != 0 || ip[28..32] != [8, 0, 0, 0] || ip[35] != 0 {
            return None;
        }
        let len = usize::from(be(2));
        if len != ip.len() || usize::from(be(24)) + 20 != len {
            return None;
        }
        let tagged = be(48) == 0x8100;
        let (ether_type, inner) = if tagged { (be(52), 54) } else { (be(48), 50) };
        let code = CODES
            .iter()
            .find(|(_, t)| *t == ether_type)
            .map(|(c, _)| *c);
        let tcp = match ether_type {
            0x0800 => ip[inner + 9] == 6,
            0x86dd => ip[inner + 6] == 6,
            _ => false,
        };
        if tcp {
            return None;
        }
        let mut out = ip[..20].to_vec();
        out.extend_from_slice(&ip[20..22]);
        out.extend_from_slice(&ip[32..35]);
        out.push(VERSION | if tagged { TAGGED } else { 0 } | code.unwrap_or(0));
        out.extend_from_slice(&ip[36..48]);
        if tagged {
            out.extend_from_slice(&ip[50..52]);
        }
        if code.is_none() {
            out.extend_from_slice(&ip[inner - 2..inner]);
        }
        out.extend_from_slice(&ip[inner..]);
        let n = out.len();
        set_len_proto(&mut out, n, PROTO);
        Some(out)
    }

    /// Why a compressed packet does not decode.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) struct Undecodable;

    /// The packet `ip` decoded with the tunnel port `port` of this box:
    /// `Ok(None)` for one that is not compressed (it passes as it is).
    pub(crate) fn decode(ip: &[u8], port: u16) -> Result<Option<Vec<u8>>, Undecodable> {
        if ip.len() < 20 || ip[9] != PROTO {
            return Ok(None);
        }
        let be = |at: usize| u16::from_be_bytes([ip[at], ip[at + 1]]);
        if ip[0] != 0x45 || be(6) & 0x3fff != 0 || usize::from(be(2)) != ip.len() {
            return Err(Undecodable);
        }
        if ip.len() < 38 || ip[25] & 0xf4 != VERSION {
            return Err(Undecodable);
        }
        let kind = ip[25];
        let tagged = kind & TAGGED != 0;
        let code = kind & 3;
        let need = 38 + usize::from(tagged) * 2 + usize::from(code == 0) * 2;
        if ip.len() < need {
            return Err(Undecodable);
        }
        let mut at = 38;
        let mut out = ip[..20].to_vec();
        out.extend_from_slice(&ip[20..22]);
        out.extend_from_slice(&port.to_be_bytes());
        // (The UDP length below.)
        out.extend_from_slice(&[0, 0, 0, 0, 8, 0, 0, 0]);
        out.extend_from_slice(&ip[22..25]);
        out.push(0);
        out.extend_from_slice(&ip[26..38]);
        if tagged {
            out.extend_from_slice(&[0x81, 0]);
            out.extend_from_slice(&ip[at..at + 2]);
            at += 2;
        }
        match CODES.iter().find(|(c, _)| *c == code) {
            Some((_, t)) => out.extend_from_slice(&t.to_be_bytes()),
            None => {
                out.extend_from_slice(&ip[at..at + 2]);
                at += 2;
            }
        }
        out.extend_from_slice(&ip[at..]);
        let n = out.len();
        out[24..26].copy_from_slice(&u16::try_from(n - 20).unwrap_or(0).to_be_bytes());
        set_len_proto(&mut out, n, 17);
        Ok(Some(out))
    }
}

#[cfg(test)]
pub(super) mod tests {
    use std::net::Ipv4Addr;

    use super::reference::{Undecodable, decode, encode, ip_checksum};
    use super::*;

    pub(in crate::sys) const PORT: u16 = 51824;
    pub(in crate::sys) const SRC: Ipv4Addr = Ipv4Addr::new(240, 1, 2, 3);
    pub(in crate::sys) const DST: Ipv4Addr = Ipv4Addr::new(240, 1, 2, 200);
    pub(in crate::sys) const VNIS: [u32; 4] = [1, 4244, 0x00ab_cdef, 0x00ff_ffff];

    /// What a frame carries: its EtherType and its payload (a whole packet
    /// of its kind; TCP and UDP behind IP).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(in crate::sys) enum Inner {
        Udp4,
        Tcp4,
        Icmp4,
        /// A part of a split frame (an IPv4 fragment of UDP, or of TCP),
        /// the first or a later one.
        Frag4 {
            tcp: bool,
            first: bool,
        },
        Udp6,
        Tcp6,
        Icmp6,
        Arp,
        /// Another EtherType (LLDP).
        Lldp,
        /// A second tag inside.
        Qinq,
    }

    impl Inner {
        pub(in crate::sys) const ALL: [Self; 13] = [
            Self::Udp4,
            Self::Tcp4,
            Self::Icmp4,
            Self::Frag4 {
                tcp: false,
                first: true,
            },
            Self::Frag4 {
                tcp: false,
                first: false,
            },
            Self::Frag4 {
                tcp: true,
                first: true,
            },
            Self::Frag4 {
                tcp: true,
                first: false,
            },
            Self::Udp6,
            Self::Tcp6,
            Self::Icmp6,
            Self::Arp,
            Self::Lldp,
            Self::Qinq,
        ];

        /// Whether its frames are compressed.
        pub(in crate::sys) fn compressed(self) -> bool {
            !matches!(
                self,
                Self::Tcp4 | Self::Tcp6 | Self::Frag4 { tcp: true, .. }
            )
        }

        fn ether_type(self) -> u16 {
            match self {
                Self::Udp4 | Self::Tcp4 | Self::Icmp4 | Self::Frag4 { .. } => 0x0800,
                Self::Udp6 | Self::Tcp6 | Self::Icmp6 => 0x86dd,
                Self::Arp => 0x0806,
                Self::Lldp => 0x88cc,
                Self::Qinq => 0x8100,
            }
        }

        /// Its payload behind the EtherType, `len` bytes or more (the
        /// smallest of its kind).
        fn payload(self, len: usize, seed: u8) -> Vec<u8> {
            let fill = |n: usize| -> Vec<u8> {
                (0..n)
                    .map(|i| u8::try_from((i * 7 + usize::from(seed)) & 0xff).unwrap_or(0))
                    .collect()
            };
            let v4 = |proto: u8, frag: u16, l4: usize| {
                let total = 20 + l4;
                let mut p = vec![0x45, 0x2e];
                p.extend_from_slice(&u16::try_from(total).unwrap().to_be_bytes());
                p.extend_from_slice(&[0x12, seed]);
                p.extend_from_slice(&frag.to_be_bytes());
                p.extend_from_slice(&[61, proto, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]);
                let c = ip_checksum(&p);
                p[10..12].copy_from_slice(&c.to_be_bytes());
                p.extend(fill(l4));
                p
            };
            let v6 = |next: u8, l4: usize| {
                let mut p = vec![0x60, 0, 0, seed];
                p.extend_from_slice(&u16::try_from(l4).unwrap().to_be_bytes());
                p.extend_from_slice(&[next, 64]);
                p.extend_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
                p.extend_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
                p.extend(fill(l4));
                p
            };
            match self {
                Self::Udp4 => v4(17, 0x4000, len.saturating_sub(20).max(8)),
                Self::Tcp4 => v4(6, 0x4000, len.saturating_sub(20).max(20)),
                Self::Icmp4 => v4(1, 0, len.saturating_sub(20).max(8)),
                Self::Frag4 { tcp, first } => {
                    let frag = if first { 0x2000 } else { 0x00b9 };
                    v4(
                        if tcp { 6 } else { 17 },
                        frag,
                        len.saturating_sub(20).max(8),
                    )
                }
                Self::Udp6 => v6(17, len.saturating_sub(40).max(8)),
                Self::Tcp6 => v6(6, len.saturating_sub(40).max(20)),
                Self::Icmp6 => v6(58, len.saturating_sub(40).max(8)),
                Self::Arp => {
                    let mut p = vec![0, 1, 8, 0, 6, 4, 0, 1];
                    p.extend(fill(len.max(28) - 8));
                    p
                }
                Self::Lldp => fill(len.max(14)),
                Self::Qinq => {
                    let mut p = vec![0x00, 0x2a, 0x08, 0x00];
                    p.extend(Self::Udp4.payload(len.saturating_sub(4), seed));
                    p
                }
            }
        }
    }

    /// The frame inside: its MACs (`dst` broadcast where asked), the tag
    /// (`tci`), the payload of `inner` of about `len` bytes.
    pub(in crate::sys) fn frame(
        inner: Inner,
        tci: Option<u16>,
        len: usize,
        broadcast: bool,
    ) -> Vec<u8> {
        let mut f = if broadcast {
            vec![0xff; 6]
        } else {
            vec![0x02, 0x11, 0x22, 0x33, 0x44, 0x55]
        };
        f.extend_from_slice(&[0x02, 0x66, 0x77, 0x88, 0x99, 0xaa]);
        if let Some(tci) = tci {
            f.extend_from_slice(&[0x81, 0x00]);
            f.extend_from_slice(&tci.to_be_bytes());
        }
        f.extend_from_slice(&inner.ether_type().to_be_bytes());
        f.extend(inner.payload(len, u8::try_from(len & 0xff).unwrap_or(0)));
        f
    }

    /// The VXLAN packet of a tunnel inside WireGuard around `frame`, as the
    /// kernel sends it: from `SRC` to `DST`, source port `sport`, to
    /// `PORT`, no UDP checksum, VNI `vni`.
    pub(in crate::sys) fn vxlan(frame: &[u8], vni: u32, sport: u16) -> Vec<u8> {
        let len = 20 + 8 + 8 + frame.len();
        let mut p = vec![0x45, 0x02];
        p.extend_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
        p.extend_from_slice(&[0xbe, 0xef, 0x40, 0x00, 64, 17, 0, 0]);
        p.extend_from_slice(&SRC.octets());
        p.extend_from_slice(&DST.octets());
        let c = ip_checksum(&p);
        p[10..12].copy_from_slice(&c.to_be_bytes());
        p.extend_from_slice(&sport.to_be_bytes());
        p.extend_from_slice(&PORT.to_be_bytes());
        p.extend_from_slice(&u16::try_from(len - 20).unwrap().to_be_bytes());
        p.extend_from_slice(&[0, 0, 8, 0, 0, 0]);
        p.extend_from_slice(&vni.to_be_bytes()[1..]);
        p.push(0);
        p.extend_from_slice(frame);
        p
    }

    /// Every frame of the tests: each kind with and without a tag, with
    /// each VNI, small and up to the split threshold (an inner packet of
    /// 1386 bytes), a broadcast; with what it is.
    pub(in crate::sys) fn frames() -> Vec<(String, Vec<u8>)> {
        let mut out = Vec::new();
        for inner in Inner::ALL {
            for tci in [None, Some(0x0014), Some(0xe7ff)] {
                for (i, len) in [0, 46, 200, 1000, 1386].into_iter().enumerate() {
                    let vni = VNIS[i % VNIS.len()];
                    let broadcast = i == 1;
                    let f = frame(inner, tci, len, broadcast);
                    let sport = 49152 + u16::try_from(i * 4099 % 16384).unwrap();
                    out.push((
                        format!("{inner:?} tag {tci:?} len {len} vni {vni}"),
                        vxlan(&f, vni, sport),
                    ));
                }
            }
        }
        out
    }

    /// Every frame comes back byte for byte; compressed are all but TCP,
    /// and those lose what the format says.
    #[test]
    fn every_frame_comes_back_as_it_was() {
        let peers = [(DST, PORT)];
        for (what, p) in frames() {
            let squeezed = encode(&p, &peers);
            let tagged = p[48..50] == [0x81, 0];
            let ether_type = if tagged { &p[52..54] } else { &p[48..50] };
            let inner = Inner::ALL
                .into_iter()
                .find(|i| what.starts_with(&format!("{i:?}")))
                .unwrap();
            assert_eq!(squeezed.is_some(), inner.compressed(), "{what}");
            let Some(s) = squeezed else {
                assert_eq!(decode(&p, PORT), Ok(None), "{what}: passes the decoder");
                continue;
            };
            let coded = [[8, 0], [0x86, 0xdd], [8, 6]].contains(&[ether_type[0], ether_type[1]]);
            assert_eq!(
                p.len() - s.len(),
                usize::from(saved(tagged, coded)),
                "{what}"
            );
            assert_eq!(s[9], PROTO, "{what}");
            assert_eq!(ip_checksum(&s), u16::from_be_bytes([s[10], s[11]]));
            assert_eq!(
                s[..9],
                {
                    let mut h = p[..9].to_vec();
                    h[2..4].copy_from_slice(&u16::try_from(s.len()).unwrap().to_be_bytes());
                    h
                }[..]
            );
            assert_eq!(s[12..20], p[12..20], "{what}: the addresses");
            assert_eq!(decode(&s, PORT), Ok(Some(p.clone())), "{what}");
        }
    }

    /// Only to the peers that decode, at their port; only what WireGuard
    /// carries of the tunnels; a packet that is not a compressed one passes
    /// the decoder, one that is and does not decode is dropped.
    #[test]
    fn only_tunnel_packets_to_decoding_peers_are_compressed() {
        let p = vxlan(&frame(Inner::Udp4, Some(20), 300, false), 4244, 50000);
        assert!(encode(&p, &[(DST, PORT)]).is_some());
        assert!(encode(&p, &[(SRC, PORT)]).is_none(), "another peer");
        assert!(encode(&p, &[(DST, PORT + 1)]).is_none(), "another port");
        assert!(encode(&p, &[]).is_none(), "no peer decodes");
        let changed = |at: usize, v: u8| {
            let mut q = p.clone();
            q[at] = v;
            q
        };
        assert!(
            encode(&changed(27, 1), &[(DST, PORT)]).is_none(),
            "UDP checksum"
        );
        assert!(
            encode(&changed(28, 0x0c), &[(DST, PORT)]).is_none(),
            "VXLAN flags"
        );
        assert!(
            encode(&changed(31, 1), &[(DST, PORT)]).is_none(),
            "reserved"
        );
        assert!(
            encode(&changed(35, 1), &[(DST, PORT)]).is_none(),
            "reserved after the VNI"
        );
        assert!(encode(&changed(6, 0x60), &[(DST, PORT)]).is_none(), "MF");
        let mut short = p.clone();
        short.pop();
        assert!(encode(&short, &[(DST, PORT)]).is_none(), "length");
        let s = encode(&p, &[(DST, PORT)]).unwrap();
        let mut bad = s.clone();
        bad[25] = 0x20 | (s[25] & 0x0f);
        assert_eq!(decode(&bad, PORT), Err(Undecodable), "another version");
        let mut bad = s.clone();
        bad[25] |= 0x04;
        assert_eq!(decode(&bad, PORT), Err(Undecodable), "a reserved bit");
        let mut bad = s.clone();
        bad.truncate(30);
        bad[2..4].copy_from_slice(&30u16.to_be_bytes());
        assert_eq!(decode(&bad, PORT), Err(Undecodable), "too short");
        let mut bad = s.clone();
        bad.push(0);
        assert_eq!(
            decode(&bad, PORT),
            Err(Undecodable),
            "longer than its IP length"
        );
        assert_eq!(decode(&p, PORT), Ok(None));
    }

    /// The bytes saved per frame: 14 with a tag, 12 without; 2 less for an
    /// EtherType without a code.
    #[test]
    fn the_savings_per_frame() {
        assert_eq!(saved(true, true), 14);
        assert_eq!(saved(false, true), 12);
        assert_eq!(saved(true, false), 12);
        assert_eq!(saved(false, false), 10);
    }

    /// The switch: on unless it says 0; a value that is neither says so.
    #[test]
    fn the_switch_turns_it_off_with_0_only() {
        assert_eq!(off_of(None), Ok(false));
        assert_eq!(off_of(Some("")), Ok(false));
        assert_eq!(off_of(Some("1")), Ok(false));
        assert_eq!(off_of(Some(" 0 ")), Ok(true));
        assert_eq!(
            off_of(Some("no")),
            Err("WANDERLAN_COMPRESS=no is neither 1 nor 0".to_string())
        );
    }

    /// The tests that need a real kernel (see the tests of
    /// [`crate::sys::frag`]): the blocks on every frame of [`frames`], in
    /// both variants, as the reference does it; the round trip byte for
    /// byte; what they leave alone and what they drop, counted; and what
    /// they cost per packet.
    mod in_kernel {
        use super::*;
        use crate::sys::bpf::{
            Map, TC_ACT_SHOT, TC_ACT_UNSPEC, TEST_RUN_HOST, restricted, test_run, test_run_repeat,
            test_run_skb,
        };
        use crate::sys::hook::{COUNT_MAP, COUNT_MAP_SIZE, HookSpec};
        use crate::sys::hookgen::{self, Maps};
        use crate::sys::tc::Direction;

        /// A line past the capture of the test's output.
        macro_rules! say {
            ($($arg:tt)*) => {{
                use std::io::Write as _;
                let _ = writeln!(std::io::stderr(), "compress: {}", format!($($arg)*));
            }};
        }

        fn spec(direction: Direction, access: Access) -> HookSpec {
            let mut spec = HookSpec::new(direction);
            spec.count = true;
            spec.access = access;
            spec.compress = Some(Compress {
                l3: false,
                port: PORT,
                peers: if direction == Direction::Egress {
                    vec![(SRC, PORT + 7), (DST, PORT)]
                } else {
                    Vec::new()
                },
                table: Vec::new(),
            });
            spec
        }

        fn eth(ip: &[u8]) -> Vec<u8> {
            let mut f = TEST_RUN_HOST.to_vec();
            f.extend_from_slice(&[2, 0, 0, 0, 0, 1, 8, 0]);
            f.extend_from_slice(ip);
            f
        }

        fn counted(map: &Map, what: Count) -> u64 {
            map.keys()
                .unwrap()
                .into_iter()
                .filter(|k| u32::from_ne_bytes([k[4], k[5], k[6], k[7]]) == what.code())
                .flat_map(|k| map.per_cpu(&k).unwrap())
                .map(|v| u64::from_ne_bytes(v[..8].try_into().unwrap()))
                .sum()
        }

        /// Every frame through the encoder as the reference compresses it,
        /// back through the decoder as it was; on every kernel, in both
        /// variants, with only the capabilities of the service.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn every_frame_round_trips_byte_for_byte() {
            let unspec = u32::from_ne_bytes(TC_ACT_UNSPEC.to_ne_bytes());
            for access in [Access::Helper, Access::Direct] {
                let count = Map::percpu_hash(COUNT_MAP, 8, 8, COUNT_MAP_SIZE).unwrap();
                let maps = Maps {
                    count: Some(count.fd()),
                    ..Maps::default()
                };
                let (enc, dec) = restricted(|| {
                    let load = |d| hookgen::load(&spec(d, access), maps).map_err(|e| e.message);
                    (load(Direction::Egress), load(Direction::Ingress))
                });
                let (enc, dec) = match (enc, dec) {
                    (Ok(e), Ok(d)) => (e, d),
                    (Err(e), _) | (_, Err(e)) if access == Access::Direct => {
                        say!("direct variant refused here ({e}); the helper one ran");
                        continue;
                    }
                    (Err(e), _) | (_, Err(e)) => panic!("{access:?}: {e}"),
                };
                let mut n = 0;
                for (what, p) in frames() {
                    let what = format!("{access:?} {what}");
                    let (ret, out) = test_run(&enc, &eth(&p)).unwrap();
                    assert_eq!(ret, unspec, "{what}");
                    let want = encode(&p, &[(DST, PORT)]).unwrap_or_else(|| p.clone());
                    assert_eq!(out, eth(&want), "{what}: compressed as the reference");
                    let (ret, back) = test_run(&dec, &out).unwrap();
                    assert_eq!(ret, unspec, "{what}");
                    assert_eq!(back, eth(&p), "{what}: back as it was");
                    n += 1;
                }
                assert_eq!(counted(&count, Count::Undecodable), 0);
                assert_eq!(counted(&count, Count::CompressFailed), 0);
                say!("{access:?}: {n} frames round trip byte for byte");
            }
        }

        /// A GSO packet passes the encoder as it is; a compressed packet
        /// that does not decode is dropped and counted, also one cut short.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn bad_packets_are_dropped_and_counted() {
            let unspec = u32::from_ne_bytes(TC_ACT_UNSPEC.to_ne_bytes());
            let shot = u32::from_ne_bytes(TC_ACT_SHOT.to_ne_bytes());
            for access in [Access::Helper, Access::Direct] {
                let count = Map::percpu_hash(COUNT_MAP, 8, 8, COUNT_MAP_SIZE).unwrap();
                let maps = Maps {
                    count: Some(count.fd()),
                    ..Maps::default()
                };
                let loaded = restricted(|| {
                    let load = |d| hookgen::load(&spec(d, access), maps).map_err(|e| e.message);
                    load(Direction::Egress).and_then(|e| Ok((e, load(Direction::Ingress)?)))
                });
                let Ok((enc, dec)) = loaded else {
                    assert_eq!(access, Access::Direct, "{loaded:?}");
                    continue;
                };
                let p = vxlan(&frame(Inner::Udp4, Some(20), 600, false), 4244, 50001);
                // GSO (by its size, as the split does it).
                let mut skb = [0u8; crate::sys::bpf::SKB_SIZE];
                let at = usize::try_from(crate::sys::bpf::SKB_GSO_SIZE).unwrap();
                skb[at..at + 4].copy_from_slice(&1400u32.to_ne_bytes());
                let at = usize::try_from(crate::sys::bpf::SKB_GSO_SEGS).unwrap();
                skb[at..at + 4].copy_from_slice(&2u32.to_ne_bytes());
                if let Ok((run, _)) = test_run_skb(&enc, &eth(&p), &skb, 1) {
                    assert_eq!((run.ret, run.out), (unspec, eth(&p)), "{access:?}: GSO");
                }
                let s = encode(&p, &[(DST, PORT)]).unwrap();
                let mut bad = Vec::new();
                let mut b = s.clone();
                b[25] = 0x20 | (b[25] & 0x0f);
                bad.push(("another version", b));
                let mut b = s.clone();
                b[25] |= 4;
                bad.push(("a reserved bit", b));
                let mut b = s[..30].to_vec();
                b[2..4].copy_from_slice(&30u16.to_be_bytes());
                bad.push(("too short", b));
                let mut b = s.clone();
                b.extend_from_slice(&[0; 4]);
                bad.push(("longer than its length", b));
                let mut b = s.clone();
                b[6] |= 0x20;
                bad.push(("a fragment", b));
                let mut b = s.clone();
                b[0] = 0x46;
                bad.push(("options", b));
                for (what, b) in &bad {
                    let (ret, _) = test_run(&dec, &eth(b)).unwrap();
                    assert_eq!(ret, shot, "{access:?}: {what}");
                }
                assert_eq!(
                    counted(&count, Count::Undecodable),
                    u64::try_from(bad.len()).unwrap()
                );
                // Not compressed: untouched.
                for (what, q) in [
                    ("a tunnel packet", p.clone()),
                    (
                        "TCP",
                        vxlan(&frame(Inner::Tcp4, Some(20), 600, false), 1, 1),
                    ),
                ] {
                    assert_eq!(
                        test_run(&dec, &eth(&q)).unwrap(),
                        (unspec, eth(&q)),
                        "{access:?}: {what}"
                    );
                }
            }
        }

        /// The slot of the peer `DST` on the sending box, of the source
        /// `SRC` on the receiving one (different: each box numbers its own).
        const TX_SLOT: u8 = 5;
        const RX_SLOT: u8 = 9;

        /// The programs of both ends with the table: the encoder to `DST`
        /// (slot [`TX_SLOT`]; `SRC` decodes v1 only), the decoder of the
        /// packets from `from` (slot [`RX_SLOT`]).
        fn table_programs(
            access: Access,
            count: &Map,
            table: &ctable::TableMaps,
            from: std::net::Ipv4Addr,
        ) -> Result<(std::os::fd::OwnedFd, std::os::fd::OwnedFd), String> {
            let maps = Maps {
                count: Some(count.fd()),
                table: Some(table.fds()),
                ..Maps::default()
            };
            let mut enc = spec(Direction::Egress, access);
            if let Some(c) = &mut enc.compress {
                c.table = vec![(DST, TX_SLOT)];
            }
            let mut dec = spec(Direction::Ingress, access);
            if let Some(c) = &mut dec.compress {
                c.table = vec![(from, RX_SLOT)];
            }
            restricted(|| {
                let load = |s: &HookSpec| hookgen::load(s, maps).map_err(|e| e.message);
                Ok((load(&enc)?, load(&dec)?))
            })
        }

        /// The packet as the decoder gives it back: as it was, but for the
        /// UDP source port (this box's port of the tunnels).
        fn with_own_port(p: &[u8]) -> Vec<u8> {
            let mut q = p.to_vec();
            q[20..22].copy_from_slice(&PORT.to_be_bytes());
            q
        }

        /// Every frame through the encoder with the table, in each state of
        /// its conversation's entry, as the reference does it: no entry v1
        /// (the conversation noted), defining a definition, confirmed a
        /// short packet; both back through the decoder as they were (the
        /// source port aside), the definition writing the receiver's entry
        /// as the reference says, byte for byte; in both variants.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn every_frame_round_trips_through_the_table() {
            use crate::sys::ctable::reference::{self as tr, Out, SendTable};
            use crate::sys::ctable::{Key, Op, RxEntry, Stat, handle};
            let unspec = u32::from_ne_bytes(TC_ACT_UNSPEC.to_ne_bytes());
            for access in [Access::Helper, Access::Direct] {
                let count = Map::percpu_hash(COUNT_MAP, 8, 8, COUNT_MAP_SIZE).unwrap();
                let table = ctable::TableMaps::create().unwrap();
                let (enc, dec) = match table_programs(access, &count, &table, SRC) {
                    Ok(p) => p,
                    Err(e) if access == Access::Direct => {
                        say!("direct variant refused here ({e}); the helper one ran");
                        continue;
                    }
                    Err(e) => panic!("{access:?}: {e}"),
                };
                let mut st = SendTable::default();
                st.slots.insert(DST, TX_SLOT);
                let rx_slots: std::collections::HashMap<_, _> = [(SRC, RX_SLOT)].into();
                let mut rx: std::collections::HashMap<u32, RxEntry> = Default::default();
                let mut index: std::collections::HashMap<ctable::Conv, u8> = Default::default();
                // (Sent: also those of the first run, of a conversation
                // with an entry from a frame before.)
                let (mut shorts, mut defs, mut sent) = (0, 0, [0u64; 2]);
                for (n, (what, p)) in frames().into_iter().enumerate() {
                    let what = format!("{access:?} {what}");
                    let run = |prog, q: &[u8]| {
                        let (ret, out) = test_run(prog, &eth(q)).unwrap();
                        assert_eq!(ret, unspec, "{what}");
                        out
                    };
                    let peers = [(DST, PORT)];
                    let first = tr::encode(&p, &peers, &st);
                    let out = run(&enc, &p);
                    assert_eq!(out, eth(first.bytes(&p)), "{what}: as the reference");
                    match &first {
                        Out::Short(_) => sent[0] += 1,
                        Out::Def(_) => sent[1] += 1,
                        _ => {}
                    }
                    let key = match &first {
                        Out::Plain => {
                            assert_eq!(run(&dec, &p), eth(&p), "{what}: passes");
                            continue;
                        }
                        Out::Wanted(_, key) => *key,
                        // (A conversation of a frame before.)
                        Out::Def(_) | Out::Short(_) => {
                            let (conv, ..) = tr::conv_of(&p);
                            Key {
                                slot: TX_SLOT,
                                conv,
                            }
                        }
                        Out::V1(_) => panic!("{what}: v1 to a peer of the table"),
                    };
                    if let Out::Wanted(b, _) = &first {
                        assert_eq!(run(&dec, b), eth(&p), "{what}: v1 back");
                        let wants = table.take_wants().unwrap();
                        assert!(
                            wants.iter().any(|(k, n)| *k == key && *n >= 1),
                            "{what}: noted"
                        );
                    }
                    // An entry: defining (the generation by the frame), then
                    // confirmed.
                    let next = u8::try_from(index.len()).unwrap();
                    let i = *index.entry(key.conv).or_insert(next);
                    let generation = n % 2 == 1;
                    let state = ctable::ST_DEFINING | u8::from(generation);
                    st.keys.insert(key, (i, state));
                    let h = handle(TX_SLOT, i);
                    table
                        .apply(&[
                            Op::Delete { key },
                            Op::State { handle: h, state },
                            Op::Insert { key, handle: h },
                        ])
                        .unwrap();
                    let def = tr::encode(&p, &peers, &st);
                    let Out::Def(d) = &def else {
                        panic!("{what}: {def:?}")
                    };
                    assert_eq!(run(&enc, &p), eth(d), "{what}: a definition");
                    let (back, install) = tr::decode(d, PORT, &rx_slots, &rx).unwrap();
                    assert_eq!(back, with_own_port(&p), "{what}: the reference");
                    assert_eq!(run(&dec, d), eth(&back), "{what}: a definition back");
                    let (rh, conv, g) = install.unwrap();
                    assert_eq!(rh, handle(RX_SLOT, i));
                    let got = table.received(RX_SLOT).unwrap()[usize::from(i)];
                    assert_eq!(got.conv(), Some((conv, g)), "{what}: the entry written");
                    assert!(got.whole());
                    rx.insert(rh, got);
                    defs += 1;
                    let state = ctable::ST_CONFIRMED | u8::from(generation);
                    st.keys.insert(key, (i, state));
                    table.apply(&[Op::State { handle: h, state }]).unwrap();
                    let short = tr::encode(&p, &peers, &st);
                    let Out::Short(s) = &short else {
                        panic!("{what}: {short:?}")
                    };
                    assert_eq!(run(&enc, &p), eth(s), "{what}: short");
                    let (back, none) = tr::decode(s, PORT, &rx_slots, &rx).unwrap();
                    assert_eq!(none, None);
                    assert_eq!(back, with_own_port(&p), "{what}: the reference");
                    assert_eq!(run(&dec, s), eth(&back), "{what}: short back");
                    shorts += 1;
                }
                let tx = table.counters(u32::from(TX_SLOT)).unwrap();
                let rxc = table.counters(u32::from(RX_SLOT)).unwrap();
                assert_eq!(tx[Stat::TxShort as usize], shorts + sent[0]);
                assert_eq!(tx[Stat::TxDef as usize], defs + sent[1]);
                assert_eq!(rxc[Stat::RxShort as usize], shorts);
                assert_eq!(rxc[Stat::RxDef as usize], defs);
                assert_eq!(rxc[Stat::RxDropped as usize], 0);
                assert_eq!(counted(&count, Count::Undecodable), 0);
                assert_eq!(counted(&count, Count::CompressFailed), 0);
                assert_eq!(counted(&count, Count::TableMiss), 0);
                say!("{access:?}: {defs} definitions and {shorts} short packets round trip");
            }
        }

        /// A short packet decodes only from an entry that is valid, whole
        /// and of its generation, from a source with a slot: else it is
        /// dropped and counted (and the time it missed noted in the
        /// entry); a definition from a source without a slot decodes
        /// without an entry; malformed packets of the table are dropped as
        /// undecodable.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn short_packets_without_their_entry_are_dropped() {
            use crate::sys::ctable::reference::{self as tr, Out, SendTable};
            use crate::sys::ctable::{Key, Op, RxEntry, Stat, handle};
            let unspec = u32::from_ne_bytes(TC_ACT_UNSPEC.to_ne_bytes());
            let shot = u32::from_ne_bytes(TC_ACT_SHOT.to_ne_bytes());
            for access in [Access::Helper, Access::Direct] {
                let count = Map::percpu_hash(COUNT_MAP, 8, 8, COUNT_MAP_SIZE).unwrap();
                let table = ctable::TableMaps::create().unwrap();
                let Ok((enc, dec)) = table_programs(access, &count, &table, SRC) else {
                    assert_eq!(access, Access::Direct);
                    continue;
                };
                let p = vxlan(&frame(Inner::Udp4, Some(20), 300, false), 4244, 50000);
                let (conv, ..) = tr::conv_of(&p);
                let key = Key {
                    slot: TX_SLOT,
                    conv,
                };
                let mut st = SendTable::default();
                st.slots.insert(DST, TX_SLOT);
                let peers = [(DST, PORT)];
                let h = handle(TX_SLOT, 7);
                let encoded = |st: &mut SendTable, state: u8| {
                    st.keys.insert(key, (7, state));
                    table
                        .apply(&[
                            Op::Delete { key },
                            Op::State { handle: h, state },
                            Op::Insert { key, handle: h },
                        ])
                        .unwrap();
                    let (_, out) = test_run(&enc, &eth(&p)).unwrap();
                    let want = tr::encode(&p, &peers, st);
                    assert_eq!(out, eth(want.bytes(&p)));
                    out
                };
                let run = |q: &[u8]| test_run(&dec, q).unwrap();
                // No entry yet: dropped.
                let short0 = encoded(&mut st, ctable::ST_CONFIRMED);
                assert_eq!(run(&short0).0, shot, "{access:?}: no entry");
                // Defined with generation 0: decodes.
                let def0 = encoded(&mut st, ctable::ST_DEFINING);
                assert_eq!(run(&def0), (unspec, eth(&with_own_port(&p))));
                assert_eq!(run(&short0), (unspec, eth(&with_own_port(&p))));
                // The other generation: dropped.
                let short1 = encoded(&mut st, ctable::ST_CONFIRMED | 1);
                assert_eq!(run(&short1).0, shot, "{access:?}: another generation");
                // A definition of the same again writes nothing.
                let before = table.received(RX_SLOT).unwrap()[7];
                assert_eq!(run(&def0).0, unspec);
                let after = table.received(RX_SLOT).unwrap()[7];
                assert_eq!(after.words, before.words, "the same: not written");
                // Not whole (a word of another version): dropped.
                let mut torn = after;
                torn.words[1][0] = torn.words[1][0].wrapping_add(1);
                table.set_received(handle(RX_SLOT, 7), &torn).unwrap();
                assert_eq!(run(&short0).0, shot, "{access:?}: not whole");
                // Its definition writes it whole again, with a new version.
                assert_eq!(run(&def0).0, unspec);
                let healed = table.received(RX_SLOT).unwrap()[7];
                assert!(healed.whole());
                assert_ne!(healed.words[0][0], after.words[0][0]);
                assert_eq!(healed.conv(), after.conv());
                assert_eq!(run(&short0), (unspec, eth(&with_own_port(&p))));
                // Invalid: dropped.
                table
                    .set_received(handle(RX_SLOT, 7), &RxEntry::from_bytes(&[0; 32]).unwrap())
                    .unwrap();
                assert_eq!(run(&short0).0, shot, "{access:?}: invalid");
                let missed = table.received(RX_SLOT).unwrap()[7].missed;
                assert_ne!(missed, 0, "the time it missed");
                let rxc = table.counters(u32::from(RX_SLOT)).unwrap();
                assert_eq!(rxc[Stat::RxDropped as usize], 4);
                assert_eq!(counted(&count, Count::TableMiss), 4);
                // From a source without a slot: short dropped, a
                // definition decodes (no entry written).
                let Ok((_, other)) = table_programs(access, &count, &table, DST) else {
                    panic!("{access:?}")
                };
                let before = table.received(RX_SLOT).unwrap()[7];
                assert_eq!(
                    test_run(&other, &def0).unwrap(),
                    (unspec, eth(&with_own_port(&p)))
                );
                assert_eq!(table.received(RX_SLOT).unwrap()[7].words, before.words);
                assert_eq!(test_run(&other, &short0).unwrap().0, shot);
                let none = table.counters(ctable::NO_SLOT).unwrap();
                assert_eq!(none[Stat::RxDropped as usize], 1);
                // Malformed: undecodable.
                let ip = &short0[ETH as usize..];
                let mut bad = Vec::new();
                let mut b = ip.to_vec();
                b[20] |= ctable::KIND_RESERVED;
                bad.push(("a reserved bit", b));
                let mut b = ip.to_vec();
                b[20] |= 0x40;
                bad.push(("another version", b));
                let mut b = ip.to_vec();
                b[20] |= ctable::KIND_TAGGED;
                bad.push(("short with the tag bit", b));
                let mut b = ip[..21].to_vec();
                b[2..4].copy_from_slice(&21u16.to_be_bytes());
                bad.push(("too short", b));
                let d = &def0[ETH as usize..];
                let mut b = d[..30].to_vec();
                b[2..4].copy_from_slice(&30u16.to_be_bytes());
                bad.push(("a definition cut short", b));
                let undecodable = counted(&count, Count::Undecodable);
                for (what, b) in &bad {
                    assert_eq!(run(&eth(b)).0, shot, "{access:?}: {what}");
                }
                assert_eq!(
                    counted(&count, Count::Undecodable) - undecodable,
                    u64::try_from(bad.len()).unwrap()
                );
                // TCP passes the encoder as it is, also with an entry.
                let tcp = vxlan(&frame(Inner::Tcp4, Some(20), 300, false), 4244, 50000);
                assert_eq!(test_run(&enc, &eth(&tcp)).unwrap(), (unspec, eth(&tcp)));
                assert!(matches!(tr::encode(&tcp, &peers, &st), Out::Plain));
            }
        }

        /// What the blocks cost per packet (ns, the mean of 10^6 runs of
        /// the test run): a frame they leave alone (TCP), and one
        /// compressed and decoded again (one program with both, so that
        /// every run does both).
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn cost() {
            for access in [Access::Helper, Access::Direct] {
                let count = Map::percpu_hash(COUNT_MAP, 8, 8, COUNT_MAP_SIZE).unwrap();
                let maps = Maps {
                    count: Some(count.fd()),
                    ..Maps::default()
                };
                let both = |a: &mut Asm| {
                    let drop = a.label();
                    let next = a.label();
                    let end = a.label();
                    a.mov(R6, R1);
                    let e = spec(Direction::Egress, access).compress.unwrap();
                    emit_encode(a, access, &e, false, next, drop);
                    a.bind(next);
                    let next = a.label();
                    emit_decode(a, access, &e, false, next, drop);
                    a.bind(next);
                    a.ja(end);
                    a.bind(drop);
                    a.bind(end);
                    a.movi(R0, TC_ACT_UNSPEC);
                    a.exit();
                };
                let mut a = Asm::default();
                both(&mut a);
                let mut empty = Asm::default();
                empty.movi(R0, TC_ACT_UNSPEC);
                empty.exit();
                let loaded = restricted(|| {
                    Ok::<_, String>((
                        crate::sys::bpf::load(&a.finish()?, "test_comp")?,
                        crate::sys::bpf::load(&empty.finish()?, "test_empty")?,
                        hookgen::load(&spec(Direction::Ingress, access), maps)
                            .map_err(|e| e.message)?,
                    ))
                });
                let Ok((both, empty, dec)) = loaded else {
                    assert_eq!(access, Access::Direct, "{loaded:?}");
                    continue;
                };
                let run = |prog: &std::os::fd::OwnedFd, p: &[u8]| {
                    test_run_repeat(prog, &eth(p), 0, 1_000_000).unwrap().ns
                };
                for (what, len) in [("small", 100), ("large", 1386)] {
                    let p = vxlan(&frame(Inner::Udp4, Some(20), len, false), 4244, 50002);
                    let tcp = vxlan(&frame(Inner::Tcp4, Some(20), len, false), 4244, 50002);
                    let base = run(&empty, &p);
                    say!(
                        "{access:?}, {what} frame: empty program {base} ns; compressed and decoded {} ns; TCP through both {} ns; decoder on an uncompressed packet {} ns",
                        run(&both, &p),
                        run(&both, &tcp),
                        run(&dec, &p),
                    );
                }
            }
        }

        /// What the table costs per packet, as [`cost`] measures it: one
        /// program that compresses and decodes again, the frame short by
        /// the table (its entry confirmed at the sender, whole at the
        /// receiver) against the same program without the table (v1).
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn table_cost() {
            use crate::sys::ctable::{Key, Op, handle, reference as tr};
            use std::os::fd::AsRawFd as _;
            for access in [Access::Helper, Access::Direct] {
                let count = Map::percpu_hash(COUNT_MAP, 8, 8, COUNT_MAP_SIZE).unwrap();
                let table = ctable::TableMaps::create().unwrap();
                let Ok((enc, dec)) = table_programs(access, &count, &table, SRC) else {
                    assert_eq!(access, Access::Direct);
                    continue;
                };
                let both = |with: bool| {
                    let mut a = Asm::default();
                    let drop = a.label();
                    let next = a.label();
                    let end = a.label();
                    a.mov(R6, R1);
                    let mut e = spec(Direction::Egress, access).compress.unwrap();
                    let mut d = spec(Direction::Ingress, access).compress.unwrap();
                    if with {
                        e.table = vec![(DST, TX_SLOT)];
                        d.table = vec![(SRC, RX_SLOT)];
                    }
                    emit_encode(&mut a, access, &e, false, next, drop);
                    a.bind(next);
                    let next = a.label();
                    emit_decode(&mut a, access, &d, false, next, drop);
                    a.bind(next);
                    a.ja(end);
                    a.bind(drop);
                    a.bind(end);
                    a.movi(R0, TC_ACT_UNSPEC);
                    a.exit();
                    let mut insns = a.finish().unwrap();
                    let t = table.fds();
                    crate::sys::bpf::set_maps(
                        &mut insns,
                        &[
                            (MAP_CT_TX, t.tx.as_raw_fd()),
                            (MAP_CT_ST, t.st.as_raw_fd()),
                            (MAP_CT_WANT, t.want.as_raw_fd()),
                            (MAP_CT_RX, t.rx.as_raw_fd()),
                            (MAP_CT_CNT, t.cnt.as_raw_fd()),
                        ],
                    )
                    .unwrap();
                    restricted(|| crate::sys::bpf::load(&insns, "test_tab"))
                };
                // Only this test has both blocks in one program, on the same
                // slots of the stack: 6.6 before its later stable
                // releases refuses that (see `st8` in `frag`), so there is nothing to measure there. The two as
                // the daemon loads them are above.
                let (v1, short) = match (both(false), both(true)) {
                    (Ok(v1), Ok(short)) => (v1, short),
                    (Err(e), _) | (_, Err(e)) => {
                        assert!(e.contains("corrupt spilled pointer"), "{access:?}: {e}");
                        say!("{access:?}: not measured, both blocks in one program: {e}");
                        continue;
                    }
                };
                let run = |prog: &std::os::fd::OwnedFd, p: &[u8]| {
                    test_run_repeat(prog, &eth(p), 0, 1_000_000).unwrap().ns
                };
                for (what, len) in [("small", 100), ("large", 1386)] {
                    let p = vxlan(&frame(Inner::Udp4, Some(20), len, false), 4244, 50002);
                    // Its entry: defined (the receiver writes it), then
                    // confirmed.
                    let (conv, ..) = tr::conv_of(&p);
                    let key = Key {
                        slot: TX_SLOT,
                        conv,
                    };
                    let h = handle(TX_SLOT, 0);
                    table
                        .apply(&[
                            Op::Delete { key },
                            Op::State {
                                handle: h,
                                state: ctable::ST_DEFINING,
                            },
                            Op::Insert { key, handle: h },
                        ])
                        .unwrap();
                    let (_, d) = test_run(&enc, &eth(&p)).unwrap();
                    test_run(&dec, &d).unwrap();
                    table
                        .apply(&[Op::State {
                            handle: h,
                            state: ctable::ST_CONFIRMED,
                        }])
                        .unwrap();
                    let (_, out) = test_run(&short, &eth(&p)).unwrap();
                    assert_eq!(out, eth(&with_own_port(&p)), "{access:?} {what}: back");
                    let before =
                        table.counters(u32::from(RX_SLOT)).unwrap()[ctable::Stat::RxShort as usize];
                    let ns = run(&short, &p);
                    let after =
                        table.counters(u32::from(RX_SLOT)).unwrap()[ctable::Stat::RxShort as usize];
                    assert_eq!(after - before, 1_000_000, "{access:?} {what}: all short");
                    say!(
                        "{access:?}, {what} frame: compressed and decoded {} ns by v1, {ns} ns short by the table",
                        run(&v1, &p),
                    );
                }
            }
        }
    }
}
