//! TCP MSS clamping on the tunnels, in eBPF.
//!
//! A TCP SYN (also a SYN-ACK) whose MSS is larger than what fits the tunnel
//! leaves with the MSS of the tunnel instead (per IP version), its checksum
//! updated: a block ([`emit`]) of the program of the tunnel interface in
//! each direction ([`super::hook`]), right after splitting packets (whose
//! copies are fragments: they pass here once, never clamped).
//!
//! It does what the nftables rules of older versions did (bridge family,
//! forward hook, per tunnel port P and IP version: `meta protocol ip iifname
//! P tcp flags syn tcp option maxseg size > N tcp option maxseg size set N`,
//! and with `oifname` for outgoing frames), as the kernel evaluates them
//! (`nft_set_pktinfo_ipv4_validate`, `nft_set_pktinfo_ipv6_validate`,
//! `nft_payload`, `nft_exthdr`):
//!
//! * the protocol of the frame (`__sk_buff.protocol`) is IPv4 or IPv6, its
//!   header right after the Ethernet header (the VLAN tag is in the
//!   metadata here; a tag in the frame, QinQ, is no IP);
//! * IPv4: version 4, a header of at least 20 bytes, the length of the
//!   packet not below it and within the frame, TCP, fragment offset 0 (the
//!   first fragment counts). The header checksum is not checked;
//! * IPv6: version 6, the payload within the frame; the extension headers
//!   as `ipv6_find_hdr` walks them for nftables: hop-by-hop, routing,
//!   destination options and a fragment header of offset 0 are skipped (a
//!   later fragment never matches); anything else ends the walk, also an
//!   authentication header, and must be TCP;
//! * the SYN flag; the TCP header (20 to 60 bytes) within the frame;
//! * the options walked as nftables walks them: from byte 20 while below
//!   the end of the header less one, EOL and NOP one byte, an option of
//!   length 0 one byte too; EOL does not end the walk. The first MSS option
//!   (kind 2) decides: shorter than 4 bytes or past the header, nothing;
//!   an MSS larger than N becomes N (`bpf_skb_store_bytes`) and the TCP
//!   checksum follows (`bpf_l4_csum_replace` without the pseudo header, as
//!   nftables does: right whether the checksum is computed, to be computed
//!   by the card or to be checked by the receiver).
//!
//! Outgoing, only frames the bridge forwards are clamped (they came in on
//! an interface: `ingress_ifindex` is set): the forward hook never saw the
//! frames of the box itself, such as the keepalives and probes it sends
//! with AF_PACKET. Those leave after the first two instructions.
//!
//! Where it differs, all harmless (the MSS fits the path of the tunnel):
//!
//! * incoming, also the SYNs to the box itself are clamped;
//! * outgoing, also the packets the box routes into the bridge are clamped
//!   (they keep the interface they came in on);
//! * IPv6 with more than 8 extension headers before TCP is left as it is;
//! * an MSS at an odd offset (behind a single NOP; no stack sends that)
//!   gets a right checksum: nftables updates it as if the offset were even.
//!
//! A frame that is no SYN costs one `bpf_skb_load_bytes` of its headers and
//! a few comparisons (one that is no IP three instructions; outgoing two
//! more, for where it came in). Only a SYN, a
//! frame with IPv4 options or IPv6 extension headers is looked at further
//! (the options read one at a time onto the same place of the stack: no
//! loops, no variable offsets on the stack). The variant that gets at the
//! frame directly ([`Access::Direct`]) reads the headers in the frame
//! instead of loading them (r9 points to them until the slow ways take
//! it); behind IPv4 options and IPv6 extension headers, and the TCP
//! options, the offsets vary: those stay with the helper in both variants,
//! as does writing the MSS (without `CAP_PERFMON` the verifier takes no
//! variable offset added to a packet pointer), and the checksum is updated
//! by `bpf_l4_csum_replace`.

use super::bpf::*;
use super::hook::Mss;
use super::tc::Direction;

/// The Ethernet header (the VLAN tag is not in the frame here).
const ETH: i16 = 14;
/// The IPv4 header without options, the IPv6 header.
const IP: i16 = 20;
const IP6: i16 = 40;
/// The TCP header without options; where its data offset, flags and
/// checksum are.
const TCP_HDR: i16 = 20;
const TCP_DOFF: i16 = 12;
const TCP_FLAGS: i16 = 13;
const TCP_CHECK: i32 = 16;
const SYN: i32 = 0x02;
const PROTO_TCP: i32 = 6;
/// The kind of the MSS option.
const OPT_MSS: i32 = 2;
/// The IPv6 extension headers the walk skips.
const HOP: i32 = 0;
const ROUTING: i32 = 43;
const FRAGMENT: i32 = 44;
const DEST: i32 = 60;
/// At most this many extension headers before TCP.
const EXT_MAX: usize = 8;
/// The steps of the walk over the options: from byte 20 while below 59 (a
/// header of 60 bytes), at least one byte each.
const OPT_STEPS: usize = 39;

// The stack (every field aligned to its size).
/// An option, or an IPv6 extension header: its first 4 bytes.
const S_OPT: i16 = -8;
/// The MSS of the IP version (N), network order.
const S_MSS: i16 = -16;
/// The TCP header without options.
const S_TCP: i16 = -40;
/// The IP header (IPv4 without options) and 20 bytes after it.
const S_HDR: i16 = -104;

/// An EtherType or a 16-bit value as `__sk_buff` and the frame hold it.
fn be16(v: u16) -> i32 {
    i32::from(v.to_be())
}

/// Loads `len` bytes of the frame, at the offset in register `at`, onto the
/// stack at `to`; jumps to `failed` where the frame is shorter.
fn load(a: &mut Asm, at: u8, to: i16, len: i32, failed: Label) {
    a.mov(R1, R6);
    if at != R2 {
        a.mov(R2, at);
    }
    a.mov(R3, R10);
    a.alui(ADD, R3, i32::from(to));
    a.movi(R4, len);
    a.call(SKB_LOAD_BYTES);
    a.jmpi(JNE, R0, 0, failed);
}

/// Outgoing, a frame the bridge did not forward (of the box itself: it
/// came in on no interface) goes on to `next`.
fn gate(a: &mut Asm, direction: Direction, next: Label) {
    if direction == Direction::Egress {
        a.ldx(Size::W, R2, R6, SKB_INGRESS_IFINDEX);
        a.jmpi(JEQ, R2, 0, next);
    }
}

/// The block that clamps the MSS of TCP SYNs in `direction` to `mss`, r6
/// the skb: on to `next` with the frame (clamped or as it was); to `drop`
/// where the MSS was written and the checksum could not follow. Nothing is
/// left in the registers.
pub(super) fn emit(
    a: &mut Asm,
    access: Access,
    mss: Mss,
    direction: Direction,
    next: Label,
    drop: Label,
) {
    let v4 = a.label();
    let tcp6 = a.label();
    let slow4 = a.label();
    let slow6 = a.label();
    let tcp = a.label();
    let found = a.label();

    // Outgoing, a frame of the box itself goes on at once (it went on
    // unchanged anyway, only later: no write comes before the checks of
    // a SYN).
    gate(a, direction, next);
    a.ldx(Size::W, R2, R6, SKB_PROTOCOL);
    a.jmpi(JEQ, R2, be16(0x0800), v4);
    a.jmpi(JNE, R2, be16(0x86dd), next);

    // IPv6: its header and as much as a TCP header after it onto the stack
    // (a frame shorter than that has no TCP header for nftables either). On
    // unless a SYN or behind extension headers.
    let h6 = read(
        a,
        access,
        (i32::from(ETH), i32::from(IP6 + TCP_HDR)),
        S_HDR,
        R9,
        next,
    );
    h6.ldx(a, Size::B, R2, 6);
    a.jmpi(JEQ, R2, PROTO_TCP, tcp6);
    for ext in [HOP, ROUTING, FRAGMENT, DEST] {
        a.jmpi(JEQ, R2, ext, slow6);
    }
    a.ja(next);
    a.bind(tcp6);
    h6.ldx(a, Size::B, R2, IP6 + TCP_FLAGS);
    a.alui(AND, R2, SYN);
    a.jmpi(JEQ, R2, 0, next);
    a.ja(slow6);

    // IPv4 likewise: on unless a SYN or with options.
    a.bind(v4);
    let h4 = read(
        a,
        access,
        (i32::from(ETH), i32::from(IP + TCP_HDR)),
        S_HDR,
        R9,
        next,
    );
    h4.ldx(a, Size::B, R2, 9);
    a.jmpi(JNE, R2, PROTO_TCP, next);
    h4.ldx(a, Size::B, R2, 0);
    a.jmpi(JNE, R2, 0x45, slow4);
    h4.ldx(a, Size::B, R2, IP + TCP_FLAGS);
    a.alui(AND, R2, SYN);
    a.jmpi(JEQ, R2, 0, next);

    // From here on (SYNs, IPv4 options, IPv6 extension headers) every check
    // of nftables. IPv4 (TCP), its header on the stack: r9 the TCP header.
    a.bind(slow4);
    h4.ldx(a, Size::B, R2, 0);
    a.mov(R3, R2);
    a.alui(RSH, R3, 4);
    a.jmpi(JNE, R3, 4, next);
    // r2: the length of the header.
    a.alui(AND, R2, 0x0f);
    a.jmpi(JLT, R2, 5, next);
    a.alui(LSH, R2, 2);
    // The length of the packet: not below its header, within the frame.
    h4.ldx(a, Size::H, R3, 2);
    a.swap16(R3);
    a.jmp(JLT, R3, R2, next);
    a.alui(ADD, R3, i32::from(ETH));
    a.ldx(Size::W, R4, R6, SKB_LEN);
    a.jmp(JGT, R3, R4, next);
    h4.ldx(a, Size::H, R3, 6);
    a.swap16(R3);
    a.alui(AND, R3, 0x1fff);
    a.jmpi(JNE, R3, 0, next);
    a.sti(Size::H, R10, S_MSS, be16(mss.v4));
    a.mov(R9, R2);
    a.alui(ADD, R9, i32::from(ETH));
    a.ja(tcp);

    // IPv6, its header on the stack: r7 the next header, r9 where it
    // starts.
    a.bind(slow6);
    h6.ldx(a, Size::B, R2, 0);
    a.alui(RSH, R2, 4);
    a.jmpi(JNE, R2, 6, next);
    h6.ldx(a, Size::H, R3, 4);
    a.swap16(R3);
    a.alui(ADD, R3, i32::from(ETH + IP6));
    a.ldx(Size::W, R4, R6, SKB_LEN);
    a.jmp(JGT, R3, R4, next);
    a.sti(Size::H, R10, S_MSS, be16(mss.v6));
    h6.ldx(a, Size::B, R7, 6);
    a.movi(R9, i32::from(ETH + IP6));
    // Every extension header is 8 bytes at least: where 4 cannot be read,
    // nftables finds no TCP header within the frame either.
    for _ in 0..EXT_MAX {
        let ext = a.label();
        let skip = a.label();
        a.jmpi(JEQ, R7, PROTO_TCP, tcp);
        a.jmpi(JEQ, R7, HOP, ext);
        a.jmpi(JEQ, R7, ROUTING, ext);
        a.jmpi(JEQ, R7, FRAGMENT, ext);
        a.jmpi(JNE, R7, DEST, next);
        a.bind(ext);
        load(a, R9, S_OPT, 4, next);
        a.ldx(Size::B, R2, R10, S_OPT + 1);
        a.alui(ADD, R2, 1);
        a.alui(LSH, R2, 3);
        a.jmpi(JNE, R7, FRAGMENT, skip);
        a.ldx(Size::H, R2, R10, S_OPT + 2);
        a.swap16(R2);
        a.alui(AND, R2, 0xfff8);
        a.jmpi(JNE, R2, 0, next);
        a.movi(R2, 8);
        a.bind(skip);
        a.alu(ADD, R9, R2);
        a.ldx(Size::B, R7, R10, S_OPT);
    }
    a.jmpi(JNE, R7, PROTO_TCP, next);

    // TCP at r9: a SYN, its header within the frame (r8: its end less one).
    a.bind(tcp);
    load(a, R9, S_TCP, i32::from(TCP_HDR), next);
    a.ldx(Size::B, R2, R10, S_TCP + TCP_FLAGS);
    a.alui(AND, R2, SYN);
    a.jmpi(JEQ, R2, 0, next);
    a.ldx(Size::B, R8, R10, S_TCP + TCP_DOFF);
    a.alui(RSH, R8, 4);
    a.alui(LSH, R8, 2);
    a.jmpi(JLT, R8, i32::from(TCP_HDR), next);
    a.alu(ADD, R8, R9);
    a.ldx(Size::W, R2, R6, SKB_LEN);
    a.jmp(JGT, R8, R2, next);
    a.alui(ADD, R8, -1);
    // The options, r7 where the next one starts. 4 bytes of each: where
    // they cannot be read, the header ends less than 4 bytes after it, and
    // no MSS option fits there or after it.
    a.mov(R7, R9);
    a.alui(ADD, R7, i32::from(TCP_HDR));
    for _ in 0..OPT_STEPS {
        let step = a.label();
        a.jmp(JGE, R7, R8, next);
        load(a, R7, S_OPT, 4, next);
        a.ldx(Size::B, R2, R10, S_OPT);
        a.jmpi(JEQ, R2, OPT_MSS, found);
        // r4: its length; EOL, NOP and a length 0: 1.
        a.movi(R4, 1);
        a.jmpi(JLE, R2, 1, step);
        a.ldx(Size::B, R3, R10, S_OPT + 1);
        a.jmpi(JEQ, R3, 0, step);
        a.mov(R4, R3);
        a.bind(step);
        a.alu(ADD, R7, R4);
    }
    // (Past byte 58 every header has ended.)
    a.ja(next);

    // The first MSS option, at r7: 4 bytes at least, within the header.
    a.bind(found);
    a.ldx(Size::B, R3, R10, S_OPT + 1);
    a.jmpi(JLT, R3, 4, next);
    a.mov(R2, R7);
    a.alu(ADD, R2, R3);
    a.alui(ADD, R2, -1);
    a.jmp(JGT, R2, R8, next);
    // r8: its MSS (network order); not above N: as it is.
    a.ldx(Size::H, R8, R10, S_OPT + 2);
    a.mov(R2, R8);
    a.swap16(R2);
    a.ldx(Size::H, R3, R10, S_MSS);
    a.swap16(R3);
    a.jmp(JLE, R2, R3, next);
    a.mov(R1, R6);
    a.mov(R2, R7);
    a.alui(ADD, R2, 2);
    a.mov(R3, R10);
    a.alui(ADD, R3, i32::from(S_MSS));
    a.movi(R4, 2);
    a.movi(R5, 0);
    a.call(SKB_STORE_BYTES);
    a.jmpi(JNE, R0, 0, next);
    // The checksum, the old and the new value given as 32-bit words (flags
    // 4; at an even offset the same as 16-bit ones): at an odd offset in
    // the header (the TCP header starts at an even one) a 16-bit value
    // counts with its bytes swapped, that is times 256 (the sum is modulo
    // 0xffff).
    a.mov(R1, R6);
    a.mov(R2, R9);
    a.alui(ADD, R2, TCP_CHECK);
    a.mov(R3, R8);
    a.ldx(Size::H, R4, R10, S_MSS);
    a.mov(R5, R7);
    a.alui(AND, R5, 1);
    a.alui(LSH, R5, 3);
    a.alu(LSH, R3, R5);
    a.alu(LSH, R4, R5);
    a.movi(R5, 4);
    a.call(L4_CSUM_REPLACE);
    // A frame with the wrong checksum is worth nothing.
    a.jmpi(JNE, R0, 0, drop);
    a.ja(next);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::hook::HookSpec;
    use crate::sys::hookgen;

    const MSS: Mss = Mss { v4: 1406, v6: 1386 };
    const SRC: [u8; 4] = [10, 97, 0, 1];
    const DST: [u8; 4] = [10, 97, 0, 2];
    const SRC6: [u8; 16] = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x97, 1];
    const DST6: [u8; 16] = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x97, 2];
    const FLAG_SYN: u8 = 0x02;
    const FLAG_ACK: u8 = 0x10;

    fn spec(direction: Direction) -> HookSpec {
        HookSpec {
            mss: Some(MSS),
            ..HookSpec::new(direction)
        }
    }

    /// The MSS option.
    fn mss_opt(mss: u16) -> [u8; 4] {
        let [high, low] = mss.to_be_bytes();
        [2, 4, high, low]
    }

    /// A TCP header from port `port` with `flags` and `options` (a multiple
    /// of 4 bytes), then `payload` bytes.
    fn tcp(port: u16, flags: u8, options: &[u8], payload: usize) -> Vec<u8> {
        let mut t = vec![0u8; 20];
        t[0..2].copy_from_slice(&port.to_be_bytes());
        t[2..4].copy_from_slice(&443u16.to_be_bytes());
        t[4..8].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        t[12] = u8::try_from((20 + options.len()) / 4).unwrap() << 4;
        t[13] = flags;
        t[14..16].copy_from_slice(&64240u16.to_be_bytes());
        t.extend_from_slice(options);
        t.extend((0..payload).map(|i| (i % 251) as u8));
        t
    }

    /// The ones' complement of the ones' complement sum.
    fn checksum(data: &[u8]) -> u16 {
        let mut sum: u32 = data
            .chunks(2)
            .map(|c| u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)])))
            .sum();
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    /// The pseudo header of `len` bytes of TCP.
    fn pseudo(v6: bool, len: usize) -> Vec<u8> {
        let mut p = Vec::new();
        if v6 {
            p.extend_from_slice(&SRC6);
            p.extend_from_slice(&DST6);
            p.extend_from_slice(&u32::try_from(len).unwrap().to_be_bytes());
            p.extend_from_slice(&[0, 0, 0, 6]);
        } else {
            p.extend_from_slice(&SRC);
            p.extend_from_slice(&DST);
            p.extend_from_slice(&[0, 6]);
            p.extend_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
        }
        p
    }

    /// True if the TCP checksum of the segment at `at` in `frame` is right.
    fn tcp_ok(frame: &[u8], at: usize) -> bool {
        let mut all = pseudo(frame[12..14] == [0x86, 0xdd], frame.len() - at);
        all.extend_from_slice(&frame[at..]);
        checksum(&all) == 0
    }

    /// Sets the TCP checksum of `l4` (if it is that long).
    fn with_checksum(v6: bool, mut l4: Vec<u8>) -> Vec<u8> {
        if l4.len() >= 18 {
            l4[16..18].copy_from_slice(&[0, 0]);
            let mut all = pseudo(v6, l4.len());
            all.extend_from_slice(&l4);
            l4[16..18].copy_from_slice(&checksum(&all).to_be_bytes());
        }
        l4
    }

    fn eth(ethertype: u16) -> Vec<u8> {
        let mut f = vec![2, 0, 0, 0, 0, 0x0b, 2, 0, 0, 0, 0, 0x0a];
        f.extend_from_slice(&ethertype.to_be_bytes());
        f
    }

    /// An Ethernet frame with IPv4: `options` in its header, `frag` its
    /// flags and fragment offset, then `l4` (TCP; its checksum and that of
    /// the header are set).
    fn frame4(options: &[u8], frag: u16, l4: Vec<u8>) -> Vec<u8> {
        let header = 20 + options.len();
        let mut ip = vec![0x40 | u8::try_from(header / 4).unwrap(), 0];
        ip.extend_from_slice(&u16::try_from(header + l4.len()).unwrap().to_be_bytes());
        ip.extend_from_slice(&[0x12, 0x34]);
        ip.extend_from_slice(&frag.to_be_bytes());
        ip.extend_from_slice(&[64, 6, 0, 0]);
        ip.extend_from_slice(&SRC);
        ip.extend_from_slice(&DST);
        ip.extend_from_slice(options);
        let sum = checksum(&ip);
        ip[10..12].copy_from_slice(&sum.to_be_bytes());
        let mut f = eth(0x0800);
        f.extend(ip);
        f.extend(with_checksum(false, l4));
        f
    }

    /// An Ethernet frame with IPv6: the extension headers `ext` (type and
    /// header; its first byte becomes the type of the next), then `l4`
    /// (TCP; its checksum is set).
    fn frame6(ext: &[(u8, Vec<u8>)], l4: Vec<u8>) -> Vec<u8> {
        let mut rest = Vec::new();
        for (k, (_, header)) in ext.iter().enumerate() {
            rest.push(ext.get(k + 1).map_or(6, |e| e.0));
            rest.extend_from_slice(&header[1..]);
        }
        rest.extend(with_checksum(true, l4));
        let mut f = eth(0x86dd);
        f.extend_from_slice(&[0x60, 0, 0, 0]);
        f.extend_from_slice(&u16::try_from(rest.len()).unwrap().to_be_bytes());
        f.extend_from_slice(&[ext.first().map_or(6, |e| e.0), 64]);
        f.extend_from_slice(&SRC6);
        f.extend_from_slice(&DST6);
        f.extend(rest);
        f
    }

    /// What a run of [`run`] took: instructions, calls of
    /// `bpf_skb_load_bytes`; and what it returned.
    #[derive(Debug, PartialEq, Eq)]
    struct Ran {
        insns: usize,
        loads: usize,
        ret: i32,
    }

    /// Runs the program `insns` on `frame` (that came in on `came_in_on`)
    /// as far as it goes without a helper that writes: what it took; `None`
    /// where it calls one. Only `bpf_skb_load_bytes` is run; the frame
    /// cannot be read directly.
    fn run(insns: &[Insn], frame: &[u8], came_in_on: u32) -> Option<Ran> {
        const CTX: u64 = 1 << 40;
        const STACK: u64 = 3 << 40;
        let len = u64::try_from(frame.len()).unwrap();
        let mut loads = 0;
        let mut stack = [0u8; 512];
        let mut r = [0u64; 11];
        r[1] = CTX;
        r[10] = STACK;
        let size = |code: u8| match code & 0x18 {
            0x10 => 1,
            0x08 => 2,
            0x00 => 4,
            _ => 8,
        };
        let (mut pc, mut n) = (0usize, 0usize);
        loop {
            let i = insns[pc];
            pc += 1;
            n += 1;
            let (dst, src) = (usize::from(i.regs & 0x0f), usize::from(i.regs >> 4));
            let imm = i64::from(i.imm) as u64;
            let at = |base: u64| base.wrapping_add(i64::from(i.off) as u64);
            match i.code & 0x07 {
                ALU | ALU64 if i.code & 0xf0 == END => {
                    r[dst] = u64::from((r[dst] as u16).swap_bytes());
                }
                class @ (ALU | ALU64) => {
                    let v = if i.code & X != 0 { r[src] } else { imm };
                    let out = match i.code & 0xf0 {
                        ADD => r[dst].wrapping_add(v),
                        SUB => r[dst].wrapping_sub(v),
                        AND => r[dst] & v,
                        OR => r[dst] | v,
                        XOR => r[dst] ^ v,
                        LSH => r[dst] << (v & 63),
                        RSH => r[dst] >> (v & 63),
                        MOV => v,
                        op => panic!("ALU {op:#x} at {}", pc - 1),
                    };
                    r[dst] = if class == ALU { out & 0xffff_ffff } else { out };
                }
                LDX => {
                    let a = at(r[src]);
                    let bytes = size(i.code);
                    r[dst] = if (STACK - 512..STACK).contains(&a) {
                        let k = usize::try_from(a - (STACK - 512)).unwrap();
                        let mut v = [0u8; 8];
                        v[..bytes].copy_from_slice(&stack[k..k + bytes]);
                        u64::from_le_bytes(v)
                    } else {
                        // (Not `data`, `data_end`: see the module doc.)
                        match i16::try_from(a - CTX).unwrap() {
                            SKB_LEN => len,
                            SKB_PROTOCOL => u64::from(u16::from_ne_bytes([frame[12], frame[13]])),
                            SKB_INGRESS_IFINDEX => u64::from(came_in_on),
                            off => panic!("__sk_buff field {off} at {}", pc - 1),
                        }
                    };
                }
                class @ (ST | STX) => {
                    let a = at(r[dst]);
                    assert!((STACK - 512..STACK).contains(&a), "store not to the stack");
                    let k = usize::try_from(a - (STACK - 512)).unwrap();
                    let v = if class == ST { imm } else { r[src] };
                    let bytes = size(i.code);
                    stack[k..k + bytes].copy_from_slice(&v.to_le_bytes()[..bytes]);
                }
                class if class != JMP => panic!("class {class:#x} at {}", pc - 1),
                _ => {
                    let v = if i.code & X != 0 { r[src] } else { imm };
                    let taken = match i.code & 0xf0 {
                        CALL if i.imm == SKB_LOAD_BYTES => {
                            // (skb, offset, to, len): the bytes, or zeros and
                            // an error where the frame is shorter.
                            loads += 1;
                            let (from, n) = (r[2], usize::try_from(r[4]).unwrap());
                            let to = usize::try_from(r[3] - (STACK - 512)).unwrap();
                            let got = usize::try_from(from)
                                .ok()
                                .and_then(|from| frame.get(from..from + n));
                            stack[to..to + n].copy_from_slice(got.unwrap_or(&vec![0; n]));
                            r[0] = if got.is_some() { 0 } else { (-14i64) as u64 };
                            // The registers a call does not keep.
                            r[1..=5].fill(0xdead);
                            false
                        }
                        CALL => return None,
                        EXIT => {
                            return Some(Ran {
                                insns: n,
                                loads,
                                ret: r[0] as i32,
                            });
                        }
                        JA => true,
                        JEQ => r[dst] == v,
                        JNE => r[dst] != v,
                        JGT => r[dst] > v,
                        JGE => r[dst] >= v,
                        JLT => r[dst] < v,
                        JLE => r[dst] <= v,
                        op => panic!("jump {op:#x} at {}", pc - 1),
                    };
                    if taken {
                        pc =
                            usize::try_from(i64::try_from(pc).unwrap() + i64::from(i.off)).unwrap();
                    }
                }
            }
        }
    }

    /// A frame that is no SYN leaves after one load of its headers and a few
    /// instructions (one that is no IP after three; outgoing two more); a
    /// SYN goes on to the option and is clamped, IPv4 options and IPv6
    /// extension headers are looked at. Outgoing, a frame of the box itself
    /// leaves after two, a SYN too.
    #[test]
    fn frames_that_are_no_syn_leave_at_once() {
        let ack = tcp(1, FLAG_ACK, &mss_opt(1460), 0);
        let syn = tcp(1, FLAG_SYN, &mss_opt(1460), 0);
        let mut arp = eth(0x0806);
        arp.extend_from_slice(&[0; 28]);
        let mut udp4 = frame4(&[], 0, vec![0; 64]);
        udp4[23] = 17;
        let mut udp6 = frame6(&[], vec![0; 64]);
        udp6[20] = 17;
        let dest = [(60, vec![0, 0, 1, 4, 0, 0, 0, 0])];
        let passed = |insns: usize, loads: usize| {
            Some(Ran {
                insns,
                loads,
                ret: TC_ACT_UNSPEC,
            })
        };
        for direction in [Direction::Ingress, Direction::Egress] {
            let insns = hookgen::program(&spec(direction));
            // The instructions of the block and 3 of the program (r6, the
            // return value, exit); outgoing 2 for the gate.
            let gate = if direction == Direction::Egress { 2 } else { 0 };
            let run = |frame: &[u8]| run(&insns, frame, 7);
            assert_eq!(run(&arp), passed(gate + 3 + 3, 0), "no IP");
            assert_eq!(run(&udp4), passed(gate + 11 + 3, 1), "IPv4, UDP");
            assert_eq!(
                run(&frame4(&[], 0, ack.clone())),
                passed(gate + 16 + 3, 1),
                "IPv4, TCP"
            );
            assert_eq!(run(&udp6), passed(gate + 17 + 3, 1), "IPv6, UDP");
            assert_eq!(
                run(&frame6(&[], ack.clone())),
                passed(gate + 15 + 3, 1),
                "IPv6, TCP"
            );
            // A frame too short for a TCP header: no more either.
            assert_eq!(
                run(&frame4(&[], 0, ack[..19].to_vec())).map(|r| r.loads),
                Some(1)
            );
            // SYNs to the MSS option, the store.
            assert_eq!(run(&frame4(&[], 0, syn.clone())), None, "IPv4 SYN");
            assert_eq!(run(&frame6(&[], syn.clone())), None, "IPv6 SYN");
            // The rest: the TCP header too, an extension header.
            assert_eq!(
                run(&frame4(&[1, 1, 1, 1], 0, ack.clone())).map(|r| r.loads),
                Some(2)
            );
            assert_eq!(run(&frame6(&dest, ack.clone())).map(|r| r.loads), Some(3));
        }
        let egress = hookgen::program(&spec(Direction::Egress));
        for own in [frame4(&[], 0, syn.clone()), frame6(&dest, syn), arp] {
            assert_eq!(run(&egress, &own, 0), passed(2 + 3, 0));
        }
    }

    /// The block writes the frame through two helpers only and never reads
    /// it directly, has the MSS of each IP version, and looks where a frame
    /// came in on only outgoing.
    #[test]
    fn the_block_has_what_it_needs() {
        for direction in [Direction::Ingress, Direction::Egress] {
            let insns = hookgen::program(&spec(direction));
            assert!(
                insns.iter().all(|i| i.code & 0x07 != LDX
                    || ![SKB_DATA, SKB_DATA_END].contains(&i.off)
                    || i.regs >> 4 != R6),
                "no direct packet access"
            );
            let calls: std::collections::BTreeSet<i32> = insns
                .iter()
                .filter(|i| i.code == JMP | CALL)
                .map(|i| i.imm)
                .collect();
            assert_eq!(
                calls,
                [SKB_STORE_BYTES, L4_CSUM_REPLACE, SKB_LOAD_BYTES].into()
            );
            for n in [MSS.v4, MSS.v6] {
                assert!(
                    insns.iter().any(|i| i.code == ST | MEM | Size::H as u8
                        && i.regs & 0x0f == R10
                        && i.imm == be16(n)),
                    "MSS {n}"
                );
            }
            let gates = insns
                .iter()
                .filter(|i| i.code == LDX | MEM | Size::W as u8 && i.off == SKB_INGRESS_IFINDEX)
                .count();
            assert_eq!(gates > 0, direction == Direction::Egress);
            assert!(insns.len() < 1000, "{} instructions", insns.len());
        }
    }

    /// The tests that need a real kernel (see the tests of
    /// [`crate::sys::frag`]).
    #[allow(unsafe_code)]
    mod in_kernel {
        use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};

        use rtnetlink::LinkBridge;

        use super::*;
        use crate::sys::bpf::{restricted, test_run};
        use crate::sys::netlink::Netlink;
        use crate::sys::tc::TcOps as _;
        use crate::sys::{LinkUpdate, NetOps as _};

        /// A frame, and where TCP starts, its MSS ends up and as what
        /// (`None`: it is left as it is).
        struct Case {
            what: &'static str,
            frame: Vec<u8>,
            clamped: Option<(usize, usize, u16)>,
        }

        fn case(what: &'static str, frame: Vec<u8>, clamped: Option<(usize, usize, u16)>) -> Case {
            Case {
                what,
                frame,
                clamped,
            }
        }

        fn cases() -> Vec<Case> {
            let n4 = MSS.v4;
            let n6 = MSS.v6;
            let [h, l] = 1460u16.to_be_bytes();
            let v4 = |options: &[u8], flags: u8| frame4(&[], 0, tcp(1, flags, options, 0));
            let mss_first = [&mss_opt(1460)[..], &[1, 1, 4, 2]].concat();
            // The packet one byte longer than the frame.
            let mut truncated = v4(&mss_first, FLAG_SYN);
            let longer = u16::try_from(truncated.len() - 14 + 1).unwrap();
            truncated[16..18].copy_from_slice(&longer.to_be_bytes());
            let mut tagged = eth(0x8100);
            tagged.extend_from_slice(&[0, 30, 8, 0]);
            tagged.extend_from_slice(&v4(&mss_first, FLAG_SYN)[14..]);
            let syn6 = tcp(
                1,
                FLAG_SYN,
                &[&mss_opt(1440)[..], &[1, 1, 4, 2]].concat(),
                0,
            );
            let dest = (60u8, vec![0, 0, 1, 4, 0, 0, 0, 0]);
            let hop = (0u8, vec![0, 0, 1, 4, 0, 0, 0, 0]);
            let fragment = |offset: u16| {
                (
                    44u8,
                    [&[0, 0][..], &(offset | 1).to_be_bytes(), &[0, 0, 0, 1]].concat(),
                )
            };
            let auth = (51u8, vec![0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1]);
            vec![
                case(
                    "IPv4, MSS above",
                    v4(&mss_first, FLAG_SYN),
                    Some((34, 56, n4)),
                ),
                case("MSS the limit", v4(&mss_opt(n4), FLAG_SYN), None),
                case("MSS below", v4(&mss_opt(1300), FLAG_SYN), None),
                case("no options", v4(&[], FLAG_SYN), None),
                case("no MSS option", v4(&[1, 1, 4, 2], FLAG_SYN), None),
                case(
                    "after a NOP (odd offset)",
                    v4(&[1, 2, 4, h, l, 1, 1, 1], FLAG_SYN),
                    Some((34, 57, n4)),
                ),
                case(
                    "after two NOPs",
                    v4(&[1, 1, 2, 4, h, l, 1, 1], FLAG_SYN),
                    Some((34, 58, n4)),
                ),
                case(
                    "after EOL",
                    v4(&[0, 2, 4, h, l, 0, 0, 0], FLAG_SYN),
                    Some((34, 57, n4)),
                ),
                case(
                    "after an option of length 0",
                    v4(&[30, 0, 2, 4, h, l, 0, 0], FLAG_SYN),
                    Some((34, 58, n4)),
                ),
                case(
                    "length 3: the first MSS option decides",
                    v4(&[2, 3, 0, 2, 4, h, l, 0], FLAG_SYN),
                    None,
                ),
                case(
                    "past the header, at the end",
                    v4(&[1, 1, 1, 1, 1, 1, 2, 4], FLAG_SYN),
                    None,
                ),
                case(
                    "past the header, data after it",
                    frame4(&[], 0, tcp(1, FLAG_SYN, &[1, 1, 1, 1, 1, 1, 2, 4], 8)),
                    None,
                ),
                case(
                    "SYN-ACK",
                    v4(&mss_first, FLAG_SYN | FLAG_ACK),
                    Some((34, 56, n4)),
                ),
                case("ACK", v4(&mss_first, FLAG_ACK), None),
                case(
                    "IPv4 options",
                    frame4(&[1, 1, 1, 1], 0, tcp(1, FLAG_SYN, &mss_first, 0)),
                    Some((38, 60, n4)),
                ),
                case(
                    "first fragment",
                    frame4(&[], 0x2000, tcp(1, FLAG_SYN, &mss_first, 0)),
                    Some((34, 56, n4)),
                ),
                case(
                    "later fragment",
                    frame4(&[], 185, tcp(1, FLAG_SYN, &mss_first, 0)),
                    None,
                ),
                case("truncated", truncated, None),
                case("VLAN tag in the frame", tagged, None),
                case("IPv6", frame6(&[], syn6.clone()), Some((54, 76, n6))),
                case(
                    "hop-by-hop, destination options",
                    frame6(&[hop.clone(), dest.clone()], syn6.clone()),
                    Some((70, 92, n6)),
                ),
                case(
                    "fragment header, offset 0",
                    frame6(&[fragment(0)], syn6.clone()),
                    Some((62, 84, n6)),
                ),
                case(
                    "fragment header, offset 8",
                    frame6(&[fragment(8)], syn6.clone()),
                    None,
                ),
                case("authentication header", frame6(&[auth], syn6.clone()), None),
                case(
                    "8 extension headers",
                    frame6(&vec![dest.clone(); 8], syn6.clone()),
                    Some((118, 140, n6)),
                ),
                case(
                    "9 extension headers",
                    frame6(&vec![dest.clone(); 9], syn6.clone()),
                    None,
                ),
            ]
        }

        /// SYNs through the program (`BPF_PROG_TEST_RUN`, incoming): their
        /// MSS clamped exactly where the rules of nftables did, the TCP
        /// checksum right; the program never ends the classification.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn syns_are_clamped_as_nftables_did() {
            let (ingress, egress) = restricted(|| {
                (
                    hookgen::load(&spec(Direction::Ingress), hookgen::Maps::default()),
                    hookgen::load(&spec(Direction::Egress), hookgen::Maps::default()),
                )
            });
            let ingress = ingress.unwrap_or_else(|e| panic!("incoming: {e}"));
            let egress = egress.unwrap_or_else(|e| panic!("outgoing: {e}"));
            let unspec = TC_ACT_UNSPEC as u32;
            for Case {
                what,
                frame,
                clamped,
            } in cases()
            {
                let (ret, out) = test_run(&ingress, &frame).unwrap();
                assert_eq!(ret, unspec, "{what}");
                let Some((tcp_at, at, mss)) = clamped else {
                    assert_eq!(out, frame, "{what}: as it was");
                    continue;
                };
                assert!(tcp_ok(&frame, tcp_at), "{what}: the checksum of the test");
                assert_eq!(out[at..at + 2], mss.to_be_bytes(), "{what}: MSS");
                assert!(tcp_ok(&out, tcp_at), "{what}: TCP checksum");
                let rest = |f: &[u8]| -> Vec<u8> {
                    f.iter()
                        .enumerate()
                        .filter(|(k, _)| {
                            !(at..at + 2).contains(k) && !(tcp_at + 16..tcp_at + 18).contains(k)
                        })
                        .map(|(_, b)| *b)
                        .collect()
                };
                assert_eq!(rest(&out), rest(&frame), "{what}: nothing else");
            }
            // Outgoing, a frame that came in on no interface (as a test run's)
            // is the box's own: as it is.
            let syn = &cases()[0].frame;
            assert_eq!(test_run(&egress, syn).unwrap(), (unspec, syn.clone()));
        }

        fn socket(index: u32) -> OwnedFd {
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
            let n = unsafe { libc::send(fd.as_raw_fd(), frame.as_ptr().cast(), frame.len(), 0) };
            assert_eq!(usize::try_from(n).ok(), Some(frame.len()), "send");
        }

        /// The IPv4 TCP frames from SRC and port `port` that arrive within
        /// the timeout.
        fn receive(fd: &OwnedFd, port: u16) -> Vec<Vec<u8>> {
            let mut out = Vec::new();
            loop {
                let mut buf = vec![0u8; 2048];
                // SAFETY: `buf` lives for the call, with its length.
                let n =
                    unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
                let Ok(n) = usize::try_from(n) else { break };
                buf.truncate(n);
                if n >= 54
                    && buf[12..14] == [8, 0]
                    && buf[23] == 6
                    && buf[26..30] == SRC
                    && buf[34..36] == port.to_be_bytes()
                {
                    out.push(buf);
                }
            }
            out
        }

        async fn index(net: &Netlink, name: &str) -> u32 {
            net.links()
                .await
                .unwrap()
                .into_iter()
                .find(|l| l.name == name)
                .unwrap()
                .index
        }

        async fn up(net: &Netlink, index: u32) {
            let update = LinkUpdate {
                up: Some(true),
                ..LinkUpdate::default()
            };
            net.update_link(index, &update).await.unwrap();
        }

        /// A veth pair `<a>`/`<b>` (`<a>` with the MAC address ending in
        /// `mac`), both ends up: their indexes.
        async fn pair(net: &Netlink, a: &str, b: &str, mac: u8) -> (u32, u32) {
            net.create_veth(a, b, [2, 0, 0, 0, 1, mac]).await.unwrap();
            let (a, b) = (index(net, a).await, index(net, b).await);
            up(net, a).await;
            up(net, b).await;
            (a, b)
        }

        /// Outgoing, a SYN the bridge forwards is clamped, one the box sends
        /// itself on the port (AF_PACKET, as its keepalives) is not; all
        /// with only the capabilities of the service.
        #[test]
        #[ignore = "needs CAP_NET_ADMIN, CAP_NET_RAW and CAP_BPF"]
        fn outgoing_only_forwarded_syns_are_clamped() {
            restricted(|| {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                runtime.block_on(async {
                    let net = Netlink::connect().unwrap();
                    // wlxa -> wlxb, a port of wlxbr -> wlxc, a port with the
                    // program -> wlxd.
                    let (a, b) = pair(&net, "wlxa", "wlxb", 1).await;
                    let (c, d) = pair(&net, "wlxc", "wlxd", 2).await;
                    // A plain bridge (no VLAN filtering: the kernels of
                    // Raspberry Pi OS 11 have none).
                    net.handle()
                        .link()
                        .add(LinkBridge::new("wlxbr").build())
                        .execute()
                        .await
                        .unwrap();
                    let bridge = index(&net, "wlxbr").await;
                    for port in [b, c] {
                        let update = LinkUpdate {
                            master: Some(Some(bridge)),
                            ..LinkUpdate::default()
                        };
                        net.update_link(port, &update).await.unwrap();
                    }
                    up(&net, bridge).await;
                    net.add_clsact(c).await.unwrap();
                    net.set_hook(c, &spec(Direction::Egress)).await.unwrap();
                    let (outside, port, rx) = (socket(a), socket(c), socket(d));

                    // Forwarded (as soon as the ports forward).
                    let syn = frame4(&[], 0, tcp(1, FLAG_SYN, &mss_opt(1460), 0));
                    let mut got = Vec::new();
                    for _ in 0..10 {
                        send(&outside, &syn);
                        got = receive(&rx, 1);
                        if !got.is_empty() {
                            break;
                        }
                    }
                    assert_eq!(got.len(), 1, "forwarded once");
                    assert_eq!(got[0][56..58], MSS.v4.to_be_bytes(), "clamped");
                    assert!(tcp_ok(&got[0], 34));

                    // The box's own: as it is.
                    let own = frame4(&[], 0, tcp(2, FLAG_SYN, &mss_opt(1460), 0));
                    send(&port, &own);
                    assert_eq!(receive(&rx, 2), vec![own]);

                    for link in [a, c, bridge] {
                        net.delete_link(link).await.unwrap();
                    }
                });
            });
        }
    }
}
