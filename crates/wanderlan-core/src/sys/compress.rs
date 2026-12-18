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
//! is written in an order that the verifiers of 5.15 and 6.1 take (see
//! [`super::hookgen`]): no narrow store at the start of an 8-byte slot
//! before another one into that slot.

use super::bpf::*;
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
/// `BPF_F_ADJ_ROOM_NO_CSUM_RESET` (5.12 on).
const BPF_F_ADJ_ROOM_NO_CSUM_RESET: i32 = 1 << 5;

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
/// left in the registers. No code without peers.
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
    // To a peer that decodes, at the port of its tunnels.
    h.ldx(a, Size::W, R2, 16);
    h.ldx(a, Size::H, R3, 22);
    for (addr, port) in &c.peers {
        let other = a.label();
        a.jmp32i(JNE, R2, u32::from_ne_bytes(addr.octets()), other);
        a.jmpi(JEQ, R3, be16(*port), peer);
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
    let ways: [(Kind, Label); 4] = [
        (
            Kind {
                tagged: false,
                other: false,
            },
            a.label(),
        ),
        (
            Kind {
                tagged: false,
                other: true,
            },
            a.label(),
        ),
        (
            Kind {
                tagged: true,
                other: false,
            },
            a.label(),
        ),
        (
            Kind {
                tagged: true,
                other: true,
            },
            a.label(),
        ),
    ];
    let way = |tagged: bool, other: bool| {
        ways.iter()
            .find(|(k, _)| k.tagged == tagged && k.other == other)
            .map(|(_, l)| *l)
            .unwrap_or(next)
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
            a.ja(way(tag, false));
            a.bind(not);
        }
        a.movi(R8, base);
        a.ja(way(tag, true));
    }

    for (kind, label) in ways {
        a.bind(label);
        squeeze(a, access, kind, off, next, failed);
    }
    a.bind(failed);
    if count {
        super::hookgen::count(a, Count::CompressFailed);
    }
    a.ja(drop);
}

/// The way out of a frame of `kind` (r7 the IP length, r8 the kind byte):
/// the headers onto the stack, the compressed header put together, the
/// packet shrunk, both headers stored; on to `next` (compressed, or as it
/// was where the helpers fail before it changed), or to `failed`.
fn squeeze(a: &mut Asm, access: Access, kind: Kind, off: i32, next: Label, failed: Label) {
    // (The helper variant loaded them in its checks.)
    if access == Access::Direct {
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
    let saved = kind.saved();
    ip_header(a, -saved, 17, PROTO);
    a.mov(R1, R6);
    a.movi(R2, -saved);
    a.movi(R3, BPF_ADJ_ROOM_NET);
    a.movi(R4, BPF_F_ADJ_ROOM_NO_CSUM_RESET);
    a.call(SKB_ADJUST_ROOM);
    a.jmpi(JNE, R0, 0, next);
    store(a, off, S, 20, failed);
    store(a, off + 20, S_C, kind.len(), failed);
    a.ja(next);
}

/// The block that decodes the compressed packets (r6 the skb): on to
/// `next` with the packet as it was before it was compressed (or one that
/// is none, untouched), to `drop` with one that does not decode (counted
/// with `count`). Nothing is left in the registers.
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
    a.ldx(Size::W, R2, R6, SKB_PROTOCOL);
    a.jmpi(JNE, R2, be16(0x0800), next);
    let h = read(a, access, (off, 20), S, R5, next);
    h.ldx(a, Size::B, R2, 9);
    a.jmpi(JNE, R2, i32::from(PROTO), next);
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
    // The IP header and the compressed one without a tag onto the stack.
    if access == Access::Direct {
        load_bytes(a, off, 20, S, bad);
    }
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
    a.bind(bad);
    if count {
        super::hookgen::count(a, Count::Undecodable);
    }
    a.ja(drop);
}

/// The way in of a packet of `kind` (r7 the IP length; the Ethernet header
/// put together on the stack from 36 on): UDP and VXLAN written back
/// around the source port and the VNI, the packet grown, the headers
/// stored; on to `next`, or to `bad`.
fn unsqueeze(a: &mut Asm, kind: Kind, off: i32, port: u16, next: Label, bad: Label) {
    let saved = kind.saved();
    // UDP: the source port, the port of the tunnels here, its length, no
    // checksum (the length last: the start of its 8-byte slot, with the
    // checksum and VXLAN's flags after it).
    a.ldx(Size::H, R2, R10, S_C);
    a.stx(Size::H, R10, S + 20, R2);
    a.sti(Size::H, R10, S + 22, be16(port));
    a.sti(Size::H, R10, S + 26, 0);
    a.sti(Size::W, R10, S + 28, i32::from_ne_bytes([8, 0, 0, 0]));
    a.mov(R2, R7);
    a.alui(ADD, R2, saved - 20);
    a.swap16(R2);
    a.stx(Size::H, R10, S + 24, R2);
    // VXLAN's reserved byte after the VNI (the kind).
    a.sti(Size::B, R10, S + 35, 0);
    ip_header(a, saved, PROTO, 17);
    a.mov(R1, R6);
    a.movi(R2, saved);
    a.movi(R3, BPF_ADJ_ROOM_NET);
    a.movi(R4, BPF_F_ADJ_ROOM_NO_CSUM_RESET);
    a.call(SKB_ADJUST_ROOM);
    a.jmpi(JNE, R0, 0, bad);
    store(a, off, S, 20 + kind.original(), bad);
    a.ja(next);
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
mod tests {
    use std::net::Ipv4Addr;

    use super::reference::{Undecodable, decode, encode, ip_checksum};
    use super::*;

    pub(super) const PORT: u16 = 51824;
    pub(super) const SRC: Ipv4Addr = Ipv4Addr::new(240, 1, 2, 3);
    pub(super) const DST: Ipv4Addr = Ipv4Addr::new(240, 1, 2, 200);
    pub(super) const VNIS: [u32; 4] = [1, 4244, 0x00ab_cdef, 0x00ff_ffff];

    /// What a frame carries: its EtherType and its payload (a whole packet
    /// of its kind; TCP and UDP behind IP).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) enum Inner {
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
        pub(super) const ALL: [Self; 13] = [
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
        pub(super) fn compressed(self) -> bool {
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
    pub(super) fn frame(inner: Inner, tci: Option<u16>, len: usize, broadcast: bool) -> Vec<u8> {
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
    pub(super) fn vxlan(frame: &[u8], vni: u32, sport: u16) -> Vec<u8> {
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
    pub(super) fn frames() -> Vec<(String, Vec<u8>)> {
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
                        crate::sys::bpf::load(&a.finish(), "test_comp")?,
                        crate::sys::bpf::load(&empty.finish(), "test_empty")?,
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
    }
}
