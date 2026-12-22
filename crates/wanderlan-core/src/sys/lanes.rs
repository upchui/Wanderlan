//! The data path of the WireGuard lanes ([`crate::lanes`]): the blocks that
//! steer the flows of a tunnel to its lanes, bring what a lane decrypts back
//! to the network's device, and mark, unmark, mux and unmux the lanes'
//! packets on the uplinks, so that every lane reaches the lane server on its
//! one WireGuard port; and the maps they use.
//!
//! | Block | Hook | Does |
//! |---|---|---|
//! | [`emit_steer`] | egress of `wlg<t>` | pins each new flow (the VXLAN packets to a peer's inner address, by their flow hash) to a live lane, by the weights the daemon writes ([`WEIGHTS_MAP`]: room per lane, less a step per new flow), and redirects it to that lane's device; where the weights stripe the flows ([`Weights::stripe`], an experiment, [`STRIPE_ENV`]; before there are weights, the program's own stripe, [`SteerPeer::stripe`]) the later packets of a pinned flow go round the live lanes instead, `stripe` skbs on each |
//! | [`emit_to_base`] | ingress of `wlg<t>L`, only under strict reverse path filtering ([`rp_strict`]) | redirects everything to the ingress of `wlg<t>`, where the source address of the peer has its route |
//! | [`reseq::emit_receive`] | ingress of `wlg<t>` and of each `wlg<t>L` without [`emit_to_base`], only with the resequencing (an experiment, [`reseq::RESEQ_ENV`]) | a VXLAN packet the steering of the other side stamped ([`reseq::emit_stamp`], with the striping) loses its stamp and waits in the device of the hold until the time it left plus `D` on this box's clock, so that the striped flows come out in the order they were sent |
//! | [`emit_ingress`] (mux, trials, pings) | ingress of every uplink, lane server | a marked WireGuard message to its WireGuard port: the mark cleared, the packet handed to the socket of its lane's device (`bpf_sk_assign`; it keeps its ports, so the host's firewall sees only the WireGuard port; a first fragment gets the port of that device instead); a trial packet counted ([`TRIAL_MAP`]) and dropped; a ping with an armed token reflected as a pong |
//! | [`emit_ingress`] (unmark) | ingress of every uplink, lane client | a reply from the server's WireGuard port to a lane's port on the wire: its ports back to what the lane device's peer expects (the server's lane device, the lane's own port) |
//! | [`emit_egress`] (mark) | egress of every uplink, lane client | a packet of a lane device to the server: source port the lane's port on the wire, destination the server's WireGuard port, the lane in reserved byte 1 of the WireGuard header |
//! | [`emit_egress`] (unmux) | egress of every uplink, lane server | a packet from a lane device's port: source port the WireGuard port |
//!
//! None of them buffers or holds a packet (but the experiment of the
//! resequencing, [`reseq`]); none writes a value all CPUs
//! write per packet: the steering writes per new flow (two map updates:
//! the count of new flows racy by design, a lost one only weighs the next
//! choice a little less; the pin only where there is none, so that two
//! CPUs that see a new flow at once send it the same way, the one that
//! loses taking the other's lane) and, where it stripes a flow, per packet
//! into that flow's pin only (the count of its skbs: a plain store, racy by
//! design too, and the packets of a flow mostly come from one CPU, its
//! sender's; a count two CPUs lose sends a packet to the lane before or
//! after), the trial counts go to this CPU's copy of a per-CPU map, the
//! others write nothing but the packet. The steering costs per packet one
//! hash read and one lookup (the pin), striped or not: the weights are
//! read per new flow only, and a pin keeps the stripe its flow was pinned
//! with (that of the weights, or before there are any the program's own).
//!
//! ARP is an exception to the pins. If one direction of a lane fails,
//! packets still come back through it and it can stay live. Losing every
//! reply to the same ARP request can then stop even the TCP connections
//! on the other lanes: the server needs the device's MAC to send its ACKs
//! to the local relay. See [`arp`].
//!
//! The mark: WireGuard compares the first four bytes of a message (type and
//! three reserved bytes) as one little-endian number with its types, so a
//! non-zero reserved byte makes it drop the message. The lane client puts
//! `0xA0 | L` into byte 1 of every message of lane L (handshakes, cookies,
//! data) as it leaves; the lane server clears it before WireGuard sees it,
//! so its MACs (computed with zero bytes) verify. A reserved byte with
//! another high nibble passes untouched (WireGuard drops it, as before).
//!
//! The checksums: on the way out WireGuard's packets are
//! `CHECKSUM_PARTIAL` (only the pseudo header is in the field; ports and
//! payload are summed later, after tc), and `bpf_l4_csum_replace` without
//! the pseudo header leaves such a field alone; on a packet with the full
//! sum (a first fragment, a box without offload) it updates the field. On
//! the way in (`CHECKSUM_COMPLETE`) a change of the data and the opposite
//! change of the field keep the sum over the packet, and with it
//! `skb->csum`, as it was (the bytes are stored without
//! `BPF_F_RECOMPUTE_CSUM`). `BPF_F_MARK_MANGLED_0` keeps a zero (no sum)
//! zero. The reflection of a ping swaps addresses and ports, which changes
//! no sum, and only the type through the helper.
//!
//! Fragments: a tunnel with lanes makes its WireGuard packets small enough
//! for the path as the boxes measured it ([`crate::desired`]), whether the
//! path carries fragments or not; fragments come where it got smaller
//! since, from a lane client of 1.3.30 or older, and of the frames a box
//! cannot split. A fragment with an offset has no UDP header, so the blocks
//! of the uplinks pass it untouched, and do their work on the first one:
//! the kernel puts the packet together by the addresses and the ID, which
//! none of them changes. For the mux that means another way to the lane's
//! device ([`mux_fragment`]: a socket chosen before the reassembly does not
//! survive it): the port of the device as the destination. (Up to 1.3.30 it
//! passed a first fragment as it was: the packet stayed marked, and lane
//! 0's WireGuard dropped it without a count.) IPv4 with options and IPv6
//! with extension headers (its fragments too) pass untouched (WireGuard
//! sends neither).
//!
//! Each block ends the program where it acts (the other blocks of an uplink
//! look at tunnel ports, never at a WireGuard port) and touches nothing of
//! a packet it lets pass on: it only loads what it compares (onto the
//! stack where the helper reads, [`read`]), so no spill of it meets a later
//! block's stores.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, OnceLock};

use super::bpf::*;
use super::hook::{Count, LanePeer, LaneServe, Steer, SteerPeer, UplinkLanes};

/// The pins of the flows and the counts of new flows per lane (LRU hash,
/// one for all tunnels of the box): key [`PinKey`] (12 bytes), value 8
/// bytes: of a pin the lane (u32) and its stripe word (u32: 0, or where
/// the lanes stripe the flow the word of [`stripe_word`]); of the cursor
/// of a tunnel (the key with hash 0) the generation of the weights it
/// counts in (u32) and the new flows per lane since (4 bytes).
pub const PINS_MAP: &str = "wl_lanes";
/// Its entries: flows through the lanes of the box (a flow idle long
/// enough for the LRU to drop its pin is pinned anew, maybe elsewhere).
pub const PINS_MAP_SIZE: u32 = 65536;
/// The size of a key and a value of it.
pub const PIN_KEY_SIZE: u32 = 12;
pub const PIN_VALUE_SIZE: u32 = 8;
/// The weights of the lanes of each tunnel (hash): key the network's
/// device (ifindex, u32) and the peer's inner address (4 bytes as on the
/// wire); value [`Weights`]. Written by the daemon (the whole value), read
/// by the programs per new flow only. A program that reads half of an old
/// value and half of a new one only chooses less well: which lanes it may
/// choose is a constant of its code (the stripe never changes while the
/// daemon runs).
pub const WEIGHTS_MAP: &str = "wl_lane_w";
/// Its entries: tunnels with lanes.
pub const WEIGHTS_MAP_SIZE: u32 = 1024;
/// The counts of the port trials (a hash with a value per CPU): key
/// [`TrialKey`], value [`TrialCount`]. The daemon makes an entry for each
/// candidate of a trial (armed) and deletes it after; the program adds to
/// its CPU's copy of an armed entry, without atomics, and reflects the
/// pings of an armed one.
pub const TRIAL_MAP: &str = "wl_lane_trial";
/// Its entries: candidates of the trials that run at once.
pub const TRIAL_MAP_SIZE: u32 = 64;

/// The tag of the mark in byte 1 of a WireGuard message (its high
/// nibble); the low nibble is the lane.
pub const MARK: u8 = 0xa0;
/// Byte 0 of a trial packet (no WireGuard type), counted.
pub const TRIAL: u8 = 0x57;
/// Byte 0 of a trial packet of the warm-up: dropped, not counted.
pub const WARMUP: u8 = 0x56;
/// Byte 0 of a ping of a candidate port: reflected as [`PONG`].
pub const PING: u8 = 0x58;
/// Byte 0 of a reflected ping.
pub const PONG: u8 = 0x59;

/// The environment variable of an experiment: the lanes of each tunnel
/// stripe its flows, every flow's skbs going round the live lanes, this
/// many (1 to 255) on one before the next takes over (at the egress of
/// `wlg<t>` an skb is often a GSO packet of up to 64 KB: 1 is about a
/// burst). 0, unset or anything else: each flow stays on its lane. A flow
/// spread over lanes arrives out of order wherever the lanes' paths
/// differ; the experiment measures whether the lanes' shares of a
/// bottleneck that limits each UDP flow outweigh that.
pub const STRIPE_ENV: &str = "WANDERLAN_LANE_STRIPE";

/// The stripe of this process, once set ([`start_stripe`]).
static STRIPE: OnceLock<u8> = OnceLock::new();

/// At the start of the daemon: the stripe of its lanes from `value`, the
/// value of [`STRIPE_ENV`] ([`stripe_of`]). Once per process.
pub fn start_stripe(value: Option<&str>) -> u8 {
    *STRIPE.get_or_init(|| stripe_of(value))
}

/// The stripe of this process: 0 (off) where [`start_stripe`] did not set
/// one (tests, other processes).
pub fn stripe() -> u8 {
    STRIPE.get().copied().unwrap_or(0)
}

/// The stripe a value of [`STRIPE_ENV`] asks for: a number of 1 to 255;
/// 0 for nothing, 0 and anything else.
pub fn stripe_of(value: Option<&str>) -> u8 {
    value.and_then(|v| v.trim().parse().ok()).unwrap_or(0)
}

/// The stripe word of the pin of a new flow ([`PINS_MAP`]) that the lanes
/// stripe by `stripe` (0: none, the word 0) among `live` (sorted, lane 0
/// first), pinned to `lane`: the stripe in its low byte, above it (24
/// bits, wrapping) the count of the flow's next skb, which starts where
/// its lane is among the live ones: its first skb left on its lane, and
/// so do the rest of its first `stripe` (a short flow stays on the lane
/// the weights chose). As the program writes it.
pub fn stripe_word(live: &[u8], lane: u8, stripe: u8) -> u32 {
    if stripe == 0 {
        return 0;
    }
    let place = live.iter().position(|l| *l == lane).unwrap_or(0);
    let place = u32::try_from(place).unwrap_or(0);
    ((place * u32::from(stripe) + 1) << 8) | u32::from(stripe)
}

/// The lane among `live` of the next skb of a flow whose pin has the
/// stripe word `word`, and the word after it: the `count / stripe`th live
/// lane, round. `None`: the flow is not striped (or there is one lane), it
/// goes where its pin says. As the program does it.
pub fn striped(live: &[u8], word: u32) -> Option<(u8, u32)> {
    let stripe = word & 0xff;
    if stripe == 0 || live.len() < 2 {
        return None;
    }
    let n = u32::try_from(live.len()).ok()?;
    let at = usize::try_from((word >> 8) / stripe % n).ok()?;
    Some((live[at], word.wrapping_add(1 << 8)))
}

/// `bpf_sk_lookup_udp(ctx, tuple, size, netns, flags)`.
pub(super) const SK_LOOKUP_UDP: i32 = 85;
/// `bpf_sk_release(sk)`.
pub(super) const SK_RELEASE: i32 = 86;
/// `bpf_sk_assign(skb, sk, flags)` (5.7 on, tc ingress only).
pub(super) const SK_ASSIGN: i32 = 124;
/// `bpf_l4_csum_replace`: a computed 0 becomes `0xffff`, a 0 in the field
/// (no checksum) stays.
const BPF_F_MARK_MANGLED_0: i32 = 0x20;
/// The network namespace of the packet (`BPF_F_CURRENT_NETNS`, -1).
const CURRENT_NETNS: i32 = -1;
/// `bpf_redirect` to the egress of the interface.
const TO_EGRESS: i32 = 0;

/// The key of a pin ([`PINS_MAP`]): the network's device, the peer's inner
/// address (as on the wire) and the flow hash (1 or more; 0 is the cursor
/// of the tunnel).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PinKey {
    pub ifindex: u32,
    pub peer: Ipv4Addr,
    pub hash: u32,
}

impl PinKey {
    /// Its bytes in the map.
    pub fn to_bytes(self) -> [u8; PIN_KEY_SIZE as usize] {
        let mut out = [0u8; PIN_KEY_SIZE as usize];
        out[..4].copy_from_slice(&self.ifindex.to_ne_bytes());
        out[4..8].copy_from_slice(&self.peer.octets());
        out[8..].copy_from_slice(&self.hash.to_ne_bytes());
        out
    }

    /// It from the bytes of a key of the map.
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        let b: [u8; PIN_KEY_SIZE as usize] = b.try_into().ok()?;
        Some(Self {
            ifindex: u32::from_ne_bytes([b[0], b[1], b[2], b[3]]),
            peer: Ipv4Addr::new(b[4], b[5], b[6], b[7]),
            hash: u32::from_ne_bytes([b[8], b[9], b[10], b[11]]),
        })
    }
}

/// The weights of the lanes of a tunnel ([`WEIGHTS_MAP`]), by lane: a new
/// flow goes to the live lane with the most `score − new × step`, `new`
/// the new flows the lane got in this generation; ties to the lower lane.
/// Generation 0: no weights (the program takes its static lane and its
/// own stripe, [`SteerPeer::stripe`]). In the map: the generation at byte
/// 0, the stripe at 4, the scores at 8, the steps at 24 (each a u32 in the
/// host's order).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Weights {
    pub generation: u32,
    /// The skbs of a flow pinned in this generation that go on one lane
    /// before the next live lane takes over (an experiment, [`STRIPE_ENV`];
    /// the program takes the low byte, 1 to 255); 0: every packet of a flow
    /// on its pin's lane.
    pub stripe: u32,
    /// Room per lane (any unit; the daemon's: KiB/s).
    pub score: [u32; 4],
    /// What each new flow takes off its lane's score.
    pub step: [u32; 4],
}

impl Weights {
    /// The size of a value of the map.
    pub const SIZE: usize = 40;

    /// Its bytes in the map.
    pub fn to_bytes(self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[..4].copy_from_slice(&self.generation.to_ne_bytes());
        out[4..8].copy_from_slice(&self.stripe.to_ne_bytes());
        for l in 0..4 {
            out[8 + 4 * l..12 + 4 * l].copy_from_slice(&self.score[l].to_ne_bytes());
            out[24 + 4 * l..28 + 4 * l].copy_from_slice(&self.step[l].to_ne_bytes());
        }
        out
    }

    /// The lane the program gives a new flow among `live` (sorted, lane 0
    /// first) after `new` new flows per lane: the same choice, for the
    /// tests and the daemon's own reckoning.
    pub fn choose(&self, live: &[u8], new: [u8; 4]) -> u8 {
        let mut best: Option<(i64, u8)> = None;
        for &l in live {
            let i = usize::from(l.min(3));
            let s = i64::from(self.score[i]) - i64::from(new[i]) * i64::from(self.step[i]);
            if best.is_none_or(|(b, _)| s > b) {
                best = Some((s, l));
            }
        }
        best.map_or(0, |(_, l)| l)
    }
}

/// The key of an armed candidate of a trial ([`TRIAL_MAP`]): the trial's
/// token and the candidate's index, as the trial packets carry them
/// (bytes 4 to 10 of their payload, as on the wire).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TrialKey {
    pub token: u32,
    pub index: u16,
}

impl TrialKey {
    /// The size of a key of the map.
    pub const SIZE: usize = 8;

    /// Its bytes in the map: the token and the index as on the wire (big
    /// endian), two zero bytes.
    pub fn to_bytes(self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[..4].copy_from_slice(&self.token.to_be_bytes());
        out[4..6].copy_from_slice(&self.index.to_be_bytes());
        out
    }
}

/// What arrived of a candidate of a trial, summed over the CPUs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TrialCount {
    /// Trial packets counted (after the warm-up).
    pub pkts: u64,
    /// Their bytes (`skb->len` at the uplink).
    pub bytes: u64,
    /// When the first and the last came (ns, `CLOCK_MONOTONIC`).
    pub first_ns: u64,
    pub last_ns: u64,
    /// The source port the server saw (after the client's NAT), as on the
    /// wire turned to host order; 0: none came.
    pub sport: u16,
}

impl TrialCount {
    /// The size of a value of the map.
    pub const SIZE: usize = 40;

    /// The count of one CPU's copy.
    fn from_bytes(b: &[u8]) -> Self {
        let u64_at = |at: usize| {
            let mut x = [0u8; 8];
            x.copy_from_slice(&b[at..at + 8]);
            u64::from_ne_bytes(x)
        };
        Self {
            pkts: u64_at(0),
            bytes: u64_at(8),
            first_ns: u64_at(16),
            last_ns: u64_at(24),
            sport: u16::from_be_bytes([b[32], b[33]]),
        }
    }

    /// The counts of the CPUs as one: sums, the first of the first, the
    /// last of the last, a port seen.
    fn merged(copies: impl IntoIterator<Item = Self>) -> Self {
        copies.into_iter().fold(Self::default(), |a, c| Self {
            pkts: a.pkts + c.pkts,
            bytes: a.bytes + c.bytes,
            first_ns: match (a.first_ns, c.first_ns) {
                (0, x) | (x, 0) => x,
                (x, y) => x.min(y),
            },
            last_ns: a.last_ns.max(c.last_ns),
            sport: if c.sport != 0 { c.sport } else { a.sport },
        })
    }
}

// Fields of a weights value.
const W_GEN: i16 = 0;
const W_STRIPE: i16 = 4;
const W_SCORE: i16 = 8;
const W_STEP: i16 = 24;
// Fields of a trial count.
const T_PKTS: i16 = 0;
const T_BYTES: i16 = 8;
const T_FIRST: i16 = 16;
const T_LAST: i16 = 24;
const T_SPORT: i16 = 32;

// The stack. The lane blocks run first in the program of an uplink and
// end it where they act; where they do not, only the header they loaded
// (with the helper, like the blocks after them) is on the stack.
/// The headers: IP, UDP and the first 12 bytes of the payload.
const S_HDR: i16 = -480;
/// The socket tuple of the mux (36 bytes over IPv6).
const S_TUP: i16 = -416;
/// The key of a pin, of the weights, of a trial (16 bytes).
const S_KEY: i16 = -376;
/// The flow hash of a new flow, while the cursor is written.
const S_HASH: i16 = -360;
/// The steering: the flags of the write of a new flow's pin.
const S_FLAGS: i16 = S_TUP;
/// The steering: the stripe word of a new flow's pin.
const S_STRIPE: i16 = S_TUP + 8;
/// Where a pin's stripe word is in its value.
const PIN_STRIPE: i16 = 4;
/// `BPF_NOEXIST`.
const BPF_NOEXIST: i32 = 1;
/// A value to write (into the frame or a map).
const S_VAL: i16 = -352;
/// The swapped addresses of a pong (32 bytes over IPv6).
const S_ADDR: i16 = -344;
/// The Ethernet addresses of a pong (12 bytes).
const S_MAC: i16 = -312;

/// The headers a block reads, per IP version.
#[derive(Debug, Clone, Copy)]
struct Fam {
    v6: bool,
}

impl Fam {
    /// Where the UDP header starts in what [`read`] loaded.
    const fn udp(self) -> i16 {
        if self.v6 { 40 } else { 20 }
    }
    /// The payload of UDP.
    const fn pay(self) -> i16 {
        self.udp() + 8
    }
    /// What is read: the headers and 12 bytes of payload.
    const fn len(self) -> i32 {
        self.pay() as i32 + 12
    }
    const fn proto(self) -> i16 {
        if self.v6 { 6 } else { 9 }
    }
    const fn saddr(self) -> i16 {
        if self.v6 { 8 } else { 12 }
    }
    const fn daddr(self) -> i16 {
        if self.v6 { 24 } else { 16 }
    }
    /// The bytes of an address.
    const fn alen(self) -> i16 {
        if self.v6 { 16 } else { 4 }
    }
}

/// A port as a 16-bit load of the frame gives it.
fn port16(p: u16) -> i32 {
    be16(p)
}

/// Two ports (source, destination) as a 32-bit load of the frame gives
/// them.
fn ports32(sport: u16, dport: u16) -> u64 {
    let mut b = [0u8; 4];
    b[..2].copy_from_slice(&sport.to_be_bytes());
    b[2..].copy_from_slice(&dport.to_be_bytes());
    u64::from(u32::from_ne_bytes(b))
}

/// On to `miss` unless the address at `at` of `h` is `addr` (of the family
/// of `f`; one of the other family never matches). r2, r3 used.
fn addr_is(a: &mut Asm, h: Bytes, at: i16, f: Fam, addr: IpAddr, miss: Label) {
    match (addr, f.v6) {
        (IpAddr::V4(v4), false) => {
            h.ldx(a, Size::W, R2, at);
            a.jmp32i(JNE, R2, u32::from_ne_bytes(v4.octets()), miss);
        }
        (IpAddr::V6(v6), true) => {
            let o = v6.octets();
            for half in 0..2 {
                let mut b = [0u8; 8];
                b.copy_from_slice(&o[8 * half..8 * half + 8]);
                h.ldx(a, Size::DW, R2, at + 8 * i16::from(half == 1));
                a.jmp64(JNE, R2, u64::from_ne_bytes(b), R3, miss);
            }
        }
        _ => a.ja(miss),
    }
}

/// The IP header of `f` that a lane block takes: UDP, no fragment with an
/// offset (`first_too`: none at all), IPv4 without options; else on to
/// `next`. r2 used.
fn plain_udp(a: &mut Asm, h: Bytes, f: Fam, first_too: bool, next: Label) {
    ip_udp(a, h, f, if first_too { 0x3fff } else { 0x1fff }, next, next);
}

/// [`plain_udp`], a first fragment too, where one with an offset goes on to
/// `later`.
fn plain_udp_or(a: &mut Asm, h: Bytes, f: Fam, later: Label, next: Label) {
    ip_udp(a, h, f, 0x1fff, later, next);
}

/// An IP header of `f` with UDP behind it, IPv4 without options; else on to
/// `next`. Where its fragment field has any bit of `mask`: on to `fragment`.
/// r2 used.
fn ip_udp(a: &mut Asm, h: Bytes, f: Fam, mask: u16, fragment: Label, next: Label) {
    h.ldx(a, Size::B, R2, f.proto());
    a.jmpi(JNE, R2, PROTO_UDP, next);
    if !f.v6 {
        h.ldx(a, Size::B, R2, 0);
        a.jmpi(JNE, R2, 0x45, next);
        h.ldx(a, Size::H, R2, 6);
        a.alui(AND, R2, be16(mask));
        a.jmpi(JNE, R2, 0, fragment);
    }
}

/// `bpf_l4_csum_replace` of the UDP checksum (at `check`, from the start of
/// the frame) for a field of `size` bytes from r3 to r4; on to `drop` where
/// it fails. r0 to r5 used.
fn csum(a: &mut Asm, check: i32, size: i32, drop: Label) {
    a.mov(R1, R6);
    a.movi(R2, check);
    a.movi(R5, BPF_F_MARK_MANGLED_0 | size);
    a.call(L4_CSUM_REPLACE);
    a.jmpi(JNE, R0, 0, drop);
}

/// `bpf_skb_store_bytes` of `len` bytes from the stack at `from` to `at`
/// of the frame (flags 0: `skb->csum` stays, see the module doc); on to
/// `drop` where it fails. r0 to r5 used.
fn store(a: &mut Asm, at: i32, from: i16, len: i32, drop: Label) {
    a.mov(R1, R6);
    a.movi(R2, at);
    a.mov(R3, R10);
    a.alui(ADD, R3, i32::from(from));
    a.movi(R4, len);
    a.movi(R5, 0);
    a.call(SKB_STORE_BYTES);
    a.jmpi(JNE, R0, 0, drop);
}

/// Rewrites the field of `size` bytes (2 or 4) at `at` of the frame from
/// the value in r7 to that in r8 (both as a load of the frame gives
/// them), the UDP checksum at `check` with it. r0 to r5 used.
fn rewrite(a: &mut Asm, at: i32, check: i32, size: i32, drop: Label) {
    a.mov(R3, R7);
    a.mov(R4, R8);
    csum(a, check, size, drop);
    a.stx(Size::DW, R10, S_VAL, R8);
    store(a, at, S_VAL, size, drop);
}

/// The mark of a lane's packet: its ports (4 bytes at `udp` of the frame)
/// from the value in r7 to that in r8, the first two bytes of its message
/// (at `udp + 8`) from r9 to r9 with the mark of `lane`, both as a load of
/// the frame gives them, with one change of the UDP checksum for the two:
/// their one's complement difference (`~old + new` of each, as the kernel
/// takes a field of 4 or 2 bytes), folded into 32 bits, which
/// `bpf_l4_csum_replace` takes as it is (size 0). r0 to r5 used.
fn mark(a: &mut Asm, udp: i32, lane: u8, drop: Label) {
    a.mov(R4, R7);
    a.alu32i(XOR, R4, u32::MAX);
    a.alu(ADD, R4, R8);
    a.mov(R2, R9);
    a.alu32i(XOR, R2, u32::MAX);
    a.alu(ADD, R4, R2);
    a.mov(R2, R9);
    a.alui(OR, R2, i32::from(MARK | lane) << 8);
    a.alu(ADD, R4, R2);
    // The carries back in, twice (the first may carry once more).
    for _ in 0..2 {
        a.mov(R2, R4);
        a.alui(RSH, R2, 32);
        a.zext32(R4);
        a.alu(ADD, R4, R2);
    }
    a.mov(R1, R6);
    a.movi(R2, udp + 6);
    a.movi(R3, 0);
    a.movi(R5, BPF_F_MARK_MANGLED_0);
    a.call(L4_CSUM_REPLACE);
    a.jmpi(JNE, R0, 0, drop);
    a.stx(Size::DW, R10, S_VAL, R8);
    store(a, udp, S_VAL, 4, drop);
    a.mov(R8, R9);
    a.alui(OR, R8, i32::from(MARK | lane) << 8);
    a.stx(Size::DW, R10, S_VAL, R8);
    store(a, udp + 8, S_VAL, 2, drop);
}

/// The program goes on with the frame as it is now (nothing else of the
/// program looks at it).
fn pass(a: &mut Asm) {
    a.movi(R0, TC_ACT_UNSPEC);
    a.exit();
}

// --- The steering ------------------------------------------------------------

/// The block of the egress of a network's WireGuard device: each new flow
/// to a peer with lanes (UDP of IPv4 to the inner port of VXLAN) is pinned
/// to one of its live lanes ([`Steer`]), every later packet goes where its
/// pin says (one hash read and one lookup), or, where its pin has a stripe
/// ([`stripe_word`]), to the live lane its count says ([`striped`]); a lane
/// other than 0 by a redirect to its device. Everything else, and a packet
/// for lane 0, on to `next`.
///
/// A VXLAN packet the kernel split for the route to the peer (the split
/// between the boxes, [`crate::desired::Desired::whole`]) comes as its
/// fragments: each keeps the hash of the packet (`ip_copy_metadata`, since
/// Linux 4.18), so all of them take the lane of the flow's whole packets,
/// and the flow keeps its order. A later one has no port to tell it by: it
/// is taken for one of VXLAN (nothing else of the box sends the peer's
/// inner address UDP of that size). With the stamps of the resequencing (an
/// experiment) fragments stay on lane 0, unstamped.
pub(super) fn emit_steer(a: &mut Asm, access: Access, steer: &Steer, next: Label) {
    if steer.peers.is_empty() {
        return;
    }
    a.ldx(Size::W, R2, R6, SKB_PROTOCOL);
    a.jmpi(JNE, R2, be16(0x0800), next);
    // (With the stamps of the resequencing, the VXLAN header too.)
    let len = if steer.stamp { reseq::HDR_LEN } else { 28 };
    let h = read(a, access, (0, len), S_HDR, R5, next);
    let later = a.label();
    if steer.stamp {
        plain_udp(a, h, Fam { v6: false }, true, next);
    } else {
        plain_udp_or(a, h, Fam { v6: false }, later, next);
    }
    h.ldx(a, Size::H, R2, 22);
    a.jmpi(JNE, R2, port16(steer.port), next);
    if steer.stamp {
        reseq::emit_check(a, h);
    }
    a.bind(later);
    h.ldx(a, Size::W, R9, 16);
    arp(a, h);
    let labels: Vec<Label> = steer.peers.iter().map(|_| a.label()).collect();
    for (p, l) in steer.peers.iter().zip(&labels) {
        a.jmp32i(JEQ, R9, u32::from_ne_bytes(p.inner.octets()), *l);
    }
    a.ja(next);
    for (p, l) in steer.peers.iter().zip(labels) {
        a.bind(l);
        steer_peer(a, p, steer.stamp, next);
    }
}

/// r8 = 1 for an ordinary ARP packet (tagged or untagged), else 0.
/// The steering sees the VXLAN packet before compression. Only look at
/// the inner EtherType of a whole packet of the right size: IPv4, UDP
/// and VXLAN (36), Ethernet and ARP (42), with a possible tag and padding
/// (up to 64). In particular, never split the fragments of one packet
/// between lanes. r9 already holds the peer.
fn arp(a: &mut Asm, h: Bytes) {
    let done = a.label();
    let found = a.label();
    a.movi(R8, 0);
    a.ldx(Size::W, R2, R6, SKB_LEN);
    a.jmpi(JGT, R2, 36 + 64, done);
    a.jmpi(JLT, R2, 36 + 42, done);
    h.ldx(a, Size::H, R2, 6);
    a.alui(AND, R2, be16(0x3fff));
    a.jmpi(JNE, R2, 0, done);
    load_bytes(a, 36 + 12, 6, S_HDR, done);
    a.ldx(Size::H, R2, R10, S_HDR);
    a.jmpi(JEQ, R2, be16(0x0806), found);
    a.jmpi(JNE, R2, be16(0x8100), done);
    a.ldx(Size::H, R2, R10, S_HDR + 4);
    a.jmpi(JNE, R2, be16(0x0806), done);
    a.bind(found);
    a.movi(R8, 1);
    a.bind(done);
}

/// Rotate about once a second (2^30 ns). A neighbour asking three
/// times a second apart reaches at least two lanes, regardless of the
/// starting time. No copies, nor a pin shared with an unrelated flow.
const ARP_SHIFT: i32 = 30;

/// The lanes a new flow of `p` may take, lane 0 first.
fn live(p: &SteerPeer) -> Vec<u8> {
    let mut out = vec![0u8];
    out.extend(
        p.lanes
            .iter()
            .map(|(l, _)| *l)
            .filter(|l| (1..4).contains(l)),
    );
    out.sort_unstable();
    out.dedup();
    out
}

/// The steering of one peer, r8 as in [`arp`], r9 its inner address; with
/// `stamp` the packets of a striped flow that [`reseq::emit_check`] took
/// are stamped, the others go on its lane.
fn steer_peer(a: &mut Asm, p: &SteerPeer, stamp: bool, next: Label) {
    let live = live(p);
    let stamp = stamp && live.len() > 1;
    let first = if live.contains(&p.first) { p.first } else { 0 };
    let send: Vec<(u8, Label)> = live.iter().map(|l| (*l, a.label())).collect();
    let fresh = a.label();
    if live.len() > 1 {
        let flow = a.label();
        a.jmpi(JEQ, R8, 0, flow);
        a.call(KTIME_GET_NS);
        a.alui(RSH, R0, ARP_SHIFT);
        a.alu32i(MOD, R0, u32::try_from(live.len()).unwrap_or(1));
        for (i, (_, label)) in send.iter().enumerate().skip(1) {
            a.jmpi(JEQ, R0, i32::try_from(i).unwrap_or(0), *label);
        }
        a.ja(next);
        a.bind(flow);
    }
    // The key: the device, the peer, the flow hash (never 0: that is the
    // cursor).
    a.mov(R1, R6);
    a.call(GET_HASH_RECALC);
    let hashed = a.label();
    a.jmpi(JNE, R0, 0, hashed);
    a.alui(ADD, R0, 1);
    a.bind(hashed);
    a.zext32(R0);
    a.stx(Size::DW, R10, S_KEY + 8, R0);
    a.ldx(Size::W, R2, R6, SKB_IFINDEX);
    a.mov(R3, R9);
    a.alui(LSH, R3, 32);
    a.alu(OR, R2, R3);
    a.stx(Size::DW, R10, S_KEY, R2);
    // r8: how the pin is written: only where there is none (another CPU
    // may pin the same new flow at once: the first pin holds), or over one
    // whose lane is no longer live.
    a.movi(R8, BPF_NOEXIST);
    lookup(a, MAP_LANES, S_KEY);
    a.jmpi(JEQ, R0, 0, fresh);
    a.ldx(Size::W, R7, R0, 0);
    a.movi(R8, 0);
    if live.len() > 1 {
        to_striped_lane(a, &send, stamp);
    }
    to_lane(a, &send, fresh);

    // A new flow (or one whose lane is no longer live).
    a.bind(fresh);
    let pin = a.label();
    let counted = a.label();
    let write = a.label();
    a.stx(Size::DW, R10, S_FLAGS, R8);
    a.ldx(Size::DW, R2, R10, S_KEY + 8);
    a.stx(Size::DW, R10, S_HASH, R2);
    a.sti(Size::DW, R10, S_KEY + 8, 0);
    a.movi(R7, i32::from(first));
    // Without weights (before the daemon writes the first ones after the
    // lanes go live, or after a start), the stripe of the code from the
    // static lane, so that a flow pinned then stripes as later ones do.
    let unweighed = stripe_word(&live, first, p.stripe);
    if live.len() > 1 {
        a.sti(
            Size::DW,
            R10,
            S_STRIPE,
            i32::try_from(unweighed).unwrap_or(0),
        );
        lookup(a, MAP_LANE_W, S_KEY);
        a.jmpi(JEQ, R0, 0, pin);
        a.mov(R8, R0);
        a.ldx(Size::W, R2, R8, W_GEN);
        a.jmpi(JEQ, R2, 0, pin);
        // The new flows of this generation (from the cursor).
        lookup(a, MAP_LANES, S_KEY);
        a.movi(R9, 0);
        a.jmpi(JEQ, R0, 0, counted);
        a.ldx(Size::DW, R2, R0, 0);
        a.ldx(Size::W, R3, R8, W_GEN);
        a.mov(R4, R2);
        a.zext32(R4);
        a.jmp(JNE, R4, R3, counted);
        a.mov(R9, R2);
        a.alui(RSH, R9, 32);
        a.bind(counted);
        // The lane with the most score less its steps (ties: the lower).
        for (i, l) in live.iter().enumerate() {
            let at = i16::from(*l) * 4;
            a.ldx(Size::W, R2, R8, W_SCORE + at);
            a.mov(R3, R9);
            if *l > 0 {
                a.alui(RSH, R3, i32::from(*l) * 8);
            }
            a.alui(AND, R3, 0xff);
            a.ldx(Size::W, R4, R8, W_STEP + at);
            a.alu(MUL, R3, R4);
            a.alu(SUB, R2, R3);
            if i == 0 {
                a.mov(R5, R2);
                a.movi(R7, i32::from(*l));
            } else {
                let worse = a.label();
                a.jmp(JSLE, R2, R5, worse);
                a.mov(R5, R2);
                a.movi(R7, i32::from(*l));
                a.bind(worse);
            }
        }
        // One more new flow on it (at most 255).
        for l in &live {
            let other = a.label();
            a.jmpi(JNE, R7, i32::from(*l), other);
            a.mov(R2, R9);
            if *l > 0 {
                a.alui(RSH, R2, i32::from(*l) * 8);
            }
            a.alui(AND, R2, 0xff);
            a.jmpi(JEQ, R2, 0xff, write);
            a.alui(ADD, R9, 1 << (8 * i32::from(*l)));
            a.ja(write);
            a.bind(other);
        }
        a.bind(write);
        a.ldx(Size::W, R2, R8, W_GEN);
        a.alui(LSH, R9, 32);
        a.alu(OR, R2, R9);
        a.stx(Size::DW, R10, S_VAL, R2);
        update(a, MAP_LANES, S_KEY, S_VAL);
        // The stripe of the weights (an experiment), not that of the code:
        // the pin's stripe word, the count from the place of its lane
        // among the live ones ([`stripe_word`]).
        if unweighed != 0 {
            a.sti(Size::DW, R10, S_STRIPE, 0);
        }
        a.ldx(Size::W, R2, R8, W_STRIPE);
        a.alui(AND, R2, 0xff);
        a.jmpi(JEQ, R2, 0, pin);
        a.movi(R3, 0);
        for (i, l) in live.iter().enumerate().skip(1) {
            let other = a.label();
            a.jmpi(JNE, R7, i32::from(*l), other);
            a.movi(R3, i32::try_from(i).unwrap_or(0));
            a.bind(other);
        }
        a.alu(MUL, R3, R2);
        a.alui(ADD, R3, 1);
        a.alui(LSH, R3, 8);
        a.alu(OR, R3, R2);
        a.stx(Size::DW, R10, S_STRIPE, R3);
    }
    // The pin: its lane (and its stripe word).
    a.bind(pin);
    a.ldx(Size::DW, R2, R10, S_HASH);
    a.stx(Size::DW, R10, S_KEY + 8, R2);
    if live.len() > 1 {
        a.ldx(Size::DW, R2, R10, S_STRIPE);
        a.alui(LSH, R2, 32);
        a.alu(OR, R2, R7);
        a.stx(Size::DW, R10, S_VAL, R2);
    } else {
        a.stx(Size::DW, R10, S_VAL, R7);
    }
    a.ldx(Size::DW, R4, R10, S_FLAGS);
    update_with(a, MAP_LANES, S_KEY, S_VAL);
    let pinned = a.label();
    a.jmpi(JEQ, R0, 0, pinned);
    // Another CPU pinned the flow first: its lane.
    lookup(a, MAP_LANES, S_KEY);
    a.jmpi(JEQ, R0, 0, pinned);
    a.ldx(Size::W, R7, R0, 0);
    a.bind(pinned);
    if stamp {
        // The first packet of a striped flow (r7 its lane stays).
        let plain = a.label();
        a.ldx(Size::DW, R2, R10, S_STRIPE);
        a.jmpi(JEQ, R2, 0, plain);
        reseq::emit_stamp(a);
        a.bind(plain);
    }
    let lost = a.label();
    to_lane(a, &send, lost);
    a.bind(lost);
    a.ja(next);
    // Out through its lane.
    for (l, label) in send {
        a.bind(label);
        if l == 0 {
            a.ja(next);
        } else if let Some((_, ifindex)) = p.lanes.iter().find(|(x, _)| *x == l) {
            a.movi(R1, i32::try_from(*ifindex).unwrap_or(0));
            a.movi(R2, TO_EGRESS);
            a.call(REDIRECT);
            a.exit();
        }
    }
}

/// A packet of a pinned flow (r0 its pin, two or more live lanes in
/// `send`): where the pin has a stripe word ([`stripe_word`]), the word
/// with one skb more back into the pin and on to the label of the live
/// lane its count says ([`striped`]); else on after the block. The store
/// is a plain one, racy by design (as the counts of new flows): the
/// packets of a flow mostly come from one CPU, and a count two CPUs lose
/// only sends a packet to the lane before or after. r2 to r4 used, all of
/// 32 bits (no division of 64 bits for the JIT of a 32-bit box). With
/// `stamp` (the resequencing, [`reseq`]) only a packet [`reseq::emit_check`]
/// took goes round, stamped ([`reseq::emit_stamp`]: r0 to r5 and r7 used
/// then); any other packet of the flow stays on its lane, unstamped, and
/// leaves the count as it is.
fn to_striped_lane(a: &mut Asm, send: &[(u8, Label)], stamp: bool) {
    let Some(((_, last), rest)) = send.split_last() else {
        return;
    };
    let pinned = a.label();
    a.ldx(Size::W, R2, R0, PIN_STRIPE);
    a.mov(R3, R2);
    a.alu32i(AND, R3, 0xff);
    a.jmpi(JEQ, R3, 0, pinned);
    if stamp {
        a.ldx(Size::DW, R4, R10, reseq::S_VX);
        a.jmpi(JEQ, R4, 0, pinned);
    }
    a.mov(R4, R2);
    a.alu32i(ADD, R4, 1 << 8);
    a.stx(Size::W, R0, PIN_STRIPE, R4);
    // live[count / stripe % n]: the stripe is not 0 here (a divisor in a
    // register, which the verifier guards as well), n a constant of the
    // code.
    a.alu32i(RSH, R2, 8);
    a.alu32(DIV, R2, R3);
    a.alu32i(MOD, R2, u32::try_from(send.len()).unwrap_or(1));
    if stamp {
        // (The place among the live lanes past the calls of the stamp.)
        a.mov(R7, R2);
        reseq::emit_stamp(a);
        a.mov(R2, R7);
    }
    for (i, (_, label)) in rest.iter().enumerate() {
        a.jmpi(JEQ, R2, i32::try_from(i).unwrap_or(0), *label);
    }
    a.ja(*last);
    a.bind(pinned);
}

/// On to the label of the lane in r7 among `send`, else to `other`.
fn to_lane(a: &mut Asm, send: &[(u8, Label)], other: Label) {
    for (l, label) in send {
        a.jmpi(JEQ, R7, i32::from(*l), *label);
    }
    a.ja(other);
}

/// r0 = the value of `map` at the key on the stack at `key`. r0 to r5 used.
fn lookup(a: &mut Asm, map: i32, key: i16) {
    a.ld_map_fd(R1, map);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(key));
    a.call(MAP_LOOKUP_ELEM);
}

/// The value at `value` for the key at `key` into `map` (`BPF_ANY`). r0 to
/// r5 used.
fn update(a: &mut Asm, map: i32, key: i16, value: i16) {
    a.movi(R4, 0);
    update_with(a, map, key, value);
}

/// [`update`] with the flags in r4. r0 to r5 used.
fn update_with(a: &mut Asm, map: i32, key: i16, value: i16) {
    a.ld_map_fd(R1, map);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(key));
    a.mov(R3, R10);
    a.alui(ADD, R3, i32::from(value));
    a.call(MAP_UPDATE_ELEM);
}

/// The program of the ingress of a lane device: everything to the ingress
/// of the network's device (`base`, its ifindex). Only where strict
/// reverse path filtering would drop what the lane decrypts where it comes
/// in ([`rp_strict`]); elsewhere the lane device hands it on itself, in the
/// order WireGuard delivers it. The redirect puts each packet into the
/// backlog of the CPU at hand, and WireGuard's delivery of a peer moves
/// between CPUs: the segments of a connection overtake each other (on a
/// real line 20 to 110 late ones in 8 s).
///
/// `keep` (the lane relay, [`crate::relay::kept_ports`]): TCP of IPv4
/// without options and not a later fragment, from or to a port of this
/// range, stays: its reverse path is this lane (the relay's rules route its
/// ports by lane), so the lane hands it on itself. `counted`: this program
/// counted it ([`super::limit::emit_count`]), the one there shall not.
pub(super) fn emit_to_base(
    a: &mut Asm,
    access: Access,
    base: u32,
    keep: Option<(u16, u16)>,
    counted: bool,
) {
    if let Some((first, last)) = keep {
        let redirect = a.label();
        let stays = a.label();
        a.ldx(Size::W, R2, R6, SKB_PROTOCOL);
        a.jmpi(JNE, R2, be16(0x0800), redirect);
        // The IPv4 header and the TCP ports (from offset 0: a WireGuard
        // device has no MAC header).
        let h = read(a, access, (0, 24), S_HDR, R5, redirect);
        h.ldx(a, Size::B, R2, 0);
        a.jmpi(JNE, R2, 0x45, redirect);
        h.ldx(a, Size::B, R2, 9);
        a.jmpi(JNE, R2, 6, redirect);
        h.ldx(a, Size::H, R2, 6);
        a.alui(AND, R2, be16(0x1fff));
        a.jmpi(JNE, R2, 0, redirect);
        for at in [20, 22] {
            let next = a.label();
            h.ldx(a, Size::H, R2, at);
            a.swap16(R2);
            a.jmpi(JLT, R2, i32::from(first), next);
            a.jmpi(JLE, R2, i32::from(last), stays);
            a.bind(next);
        }
        a.ja(redirect);
        a.bind(stays);
        pass(a);
        a.bind(redirect);
    }
    if counted {
        super::limit::counted(a, true);
    }
    a.movi(R1, i32::try_from(base).unwrap_or(0));
    a.movi(R2, BPF_F_INGRESS);
    a.call(REDIRECT);
    a.exit();
}

// --- The uplinks ---------------------------------------------------------------

/// The blocks of the lanes on the ingress of an uplink: the mux of the
/// networks this box is the lane server of (with the trial counts and the
/// pings), the unmark of the tunnels it is the lane client of. On to
/// `next` with every packet they do not act on; a marked packet that no
/// lane here takes is dropped (and counted where `count`).
pub(super) fn emit_ingress(
    a: &mut Asm,
    access: Access,
    lanes: &UplinkLanes,
    count: bool,
    next: Label,
    drop: Label,
) {
    if lanes.serve.is_empty() && lanes.peers.is_empty() {
        return;
    }
    let off = if lanes.l3 { 0 } else { ETH };
    let v6 = lanes.v6.then(|| a.label());
    let shot = a.label();
    a.ldx(Size::W, R2, R6, SKB_PKT_TYPE);
    a.jmpi(JEQ, R2, PACKET_OTHERHOST, next);
    a.ldx(Size::W, R2, R6, SKB_PROTOCOL);
    a.jmpi(JNE, R2, be16(0x0800), v6.unwrap_or(next));
    ingress_of(a, access, lanes, Fam { v6: false }, off, (next, shot, drop));
    if let Some(v6) = v6 {
        a.bind(v6);
        a.jmpi(JNE, R2, be16(0x86dd), next);
        ingress_of(a, access, lanes, Fam { v6: true }, off, (next, shot, drop));
    }
    if a.is_used(shot) {
        a.bind(shot);
        if count {
            super::hookgen::count(a, Count::LaneDrop);
        }
        a.ja(drop);
    }
}

/// [`emit_ingress`] of one IP version; `(next, shot, drop)`: on with the
/// packet, drop it counted, drop it without a count.
fn ingress_of(
    a: &mut Asm,
    access: Access,
    lanes: &UplinkLanes,
    f: Fam,
    off: i32,
    (next, shot, drop): (Label, Label, Label),
) {
    let h = read(a, access, (off, f.len()), S_HDR, R5, next);
    plain_udp(a, h, f, false, next);
    let unmark = a.label();
    if !lanes.serve.is_empty() {
        let serve: Vec<(&LaneServe, Label)> = lanes.serve.iter().map(|s| (s, a.label())).collect();
        h.ldx(a, Size::H, R2, f.udp() + 2);
        for (s, l) in &serve {
            a.jmpi(JEQ, R2, port16(s.port), *l);
        }
        // From the wire to a lane device's own port: only the mux hands
        // packets to it. A lane client whose mark is not in place yet (its
        // first handshake, a program the kernel refused) would else shake
        // hands there directly, and both lane peers would learn endpoints
        // no packet of the lane takes later (the server's reply goes out
        // from the WireGuard port, which the client's unmark does not
        // take back).
        for s in &lanes.serve {
            for port in &s.lanes {
                a.jmpi(JEQ, R2, port16(*port), shot);
            }
        }
        a.ja(unmark);
        for (s, l) in serve {
            a.bind(l);
            mux(a, h, f, off, s, (next, shot, drop));
        }
    }
    a.bind(unmark);
    for p in lanes.peers.iter().filter(|p| p.server.is_ipv6() == f.v6) {
        let other = a.label();
        unmark_peer(a, h, f, off, p, other, shot);
        a.bind(other);
    }
    a.ja(next);
}

/// The mux of one network: a packet to its WireGuard port `s.port` (whole,
/// or a first fragment, [`mux_fragment`]).
fn mux(
    a: &mut Asm,
    h: Bytes,
    f: Fam,
    off: i32,
    s: &LaneServe,
    (next, shot, drop): (Label, Label, Label),
) {
    let trial = a.label();
    let ping = a.label();
    let fragment = a.label();
    if !f.v6 {
        // A first fragment (more fragments follow).
        h.ldx(a, Size::H, R2, 6);
        a.alui(AND, R2, be16(0x2000));
        a.jmpi(JNE, R2, 0, fragment);
    }
    h.ldx(a, Size::B, R3, f.pay() + 1);
    a.mov(R2, R3);
    a.alui(AND, R2, 0xf0);
    a.jmpi(JNE, R2, i32::from(MARK), next);
    // A packet of several (GRO of UDP on the way, e.g. a host's
    // forwarding before a VM): only its first message could be unmarked,
    // the socket would split the others off with their marks on.
    a.ldx(Size::W, R2, R6, SKB_GSO_SEGS);
    a.jmpi(JGT, R2, 1, shot);
    h.ldx(a, Size::B, R2, f.pay());
    a.jmpi(JEQ, R2, i32::from(TRIAL), trial);
    a.jmpi(JEQ, R2, i32::from(PING), ping);
    a.jmpi(JEQ, R2, i32::from(WARMUP), drop);
    a.alui(SUB, R2, 1);
    a.jmpi(JGT, R2, 3, next);
    a.alui(AND, R3, 0x0f);
    let lanes: Vec<(u16, Label)> = s.lanes.iter().map(|p| (*p, a.label())).collect();
    for (i, (_, l)) in lanes.iter().enumerate() {
        a.jmpi(JEQ, R3, i32::try_from(i + 1).unwrap_or(0), *l);
    }
    a.ja(shot);
    for (port, l) in lanes {
        a.bind(l);
        assign(a, h, f, off, port, shot);
    }
    a.bind(trial);
    count_trial(a, h, f);
    a.bind(ping);
    reflect(a, h, f, off, shot);
    if !f.v6 {
        a.bind(fragment);
        mux_fragment(a, h, f, off, s, (next, shot));
    }
}

/// A first fragment to the WireGuard port of `s`, over IPv4 (the others
/// have no header to tell the lane by, and need none: the kernel puts the
/// packet together by the addresses and the ID). A socket chosen here would
/// not survive the reassembly, so a marked message gets the port of its
/// lane's device as its destination, and its mark cleared: the packet, put
/// together, finds the socket by its port. A firewall of the box then sees
/// that port, and not the WireGuard port, for such a packet. On to `next`
/// with anything not marked, or no message of WireGuard.
fn mux_fragment(
    a: &mut Asm,
    h: Bytes,
    f: Fam,
    off: i32,
    s: &LaneServe,
    (next, shot): (Label, Label),
) {
    h.ldx(a, Size::B, R3, f.pay() + 1);
    a.mov(R2, R3);
    a.alui(AND, R2, 0xf0);
    a.jmpi(JNE, R2, i32::from(MARK), next);
    h.ldx(a, Size::B, R2, f.pay());
    a.alui(SUB, R2, 1);
    a.jmpi(JGT, R2, 3, next);
    a.alui(AND, R3, 0x0f);
    // (Read before the helpers change the frame: r9 the first two bytes of
    // the message.)
    h.ldx(a, Size::H, R9, f.pay());
    let write = a.label();
    for (i, port) in s.lanes.iter().enumerate() {
        let other = a.label();
        a.jmpi(JNE, R3, i32::try_from(i + 1).unwrap_or(0), other);
        a.movi(R8, port16(*port));
        a.ja(write);
        a.bind(other);
    }
    a.ja(shot);
    a.bind(write);
    let udp = off + i32::from(f.udp());
    a.movi(R7, port16(s.port));
    rewrite(a, udp + 2, udp + 6, 2, shot);
    a.mov(R7, R9);
    a.mov(R8, R9);
    a.alui(AND, R8, 0xff);
    rewrite(a, udp + 8, udp + 6, 2, shot);
    pass(a);
}

/// A marked message of the lane whose device listens on `port`: the mark
/// cleared, the packet to that device's socket.
fn assign(a: &mut Asm, h: Bytes, f: Fam, off: i32, port: u16, shot: Label) {
    // The tuple of the socket, from the packet's addresses and source port
    // (before any helper: the bytes may be in the frame).
    let alen = f.alen();
    if f.v6 {
        for at in (0..2 * alen).step_by(8) {
            h.ldx(a, Size::DW, R2, f.saddr() + at);
            a.stx(Size::DW, R10, S_TUP + at, R2);
        }
    } else {
        addr_pair(a, h, f.saddr(), f.daddr());
        a.stx(Size::DW, R10, S_TUP, R2);
    }
    h.ldx(a, Size::H, R2, f.udp());
    a.ld_imm64(R3, ports32(0, port) & 0xffff_0000);
    a.alu(OR, R2, R3);
    a.stx(Size::DW, R10, S_TUP + 2 * alen, R2);
    // The mark cleared: the checksum, then the bytes.
    h.ldx(a, Size::H, R7, f.pay());
    a.mov(R8, R7);
    a.alui(AND, R8, 0xff);
    let pay = off + i32::from(f.pay());
    rewrite(a, pay, off + i32::from(f.udp()) + 6, 2, shot);
    // The socket of the lane's device, then the packet to it.
    a.mov(R1, R6);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(S_TUP));
    a.movi(R3, i32::from(2 * alen + 4));
    a.movi(R4, CURRENT_NETNS);
    a.movi(R5, 0);
    a.call(SK_LOOKUP_UDP);
    a.jmpi(JEQ, R0, 0, shot);
    a.mov(R7, R0);
    a.mov(R1, R6);
    a.mov(R2, R7);
    a.movi(R3, 0);
    a.call(SK_ASSIGN);
    a.mov(R8, R0);
    a.mov(R1, R7);
    a.call(SK_RELEASE);
    a.jmpi(JNE, R8, 0, shot);
    pass(a);
}

/// The IPv4 addresses at `first` and `second` of `h` into r2 as 8 bytes
/// in that order (two loads of 4: the address of the source is not 8-byte
/// aligned in the copy on the stack, and the verifier refuses such a load
/// there). r3 used.
fn addr_pair(a: &mut Asm, h: Bytes, first: i16, second: i16) {
    h.ldx(a, Size::W, R2, first);
    h.ldx(a, Size::W, R3, second);
    a.alui(LSH, R3, 32);
    a.alu(OR, R2, R3);
}

/// The trial key of a trial packet or ping onto the stack at [`S_KEY`]:
/// token and index as on the wire, two zero bytes. r2, r3 used.
fn trial_key(a: &mut Asm, h: Bytes, f: Fam) {
    h.ldx(a, Size::W, R2, f.pay() + 4);
    h.ldx(a, Size::H, R3, f.pay() + 8);
    a.alui(LSH, R3, 32);
    a.alu(OR, R2, R3);
    a.stx(Size::DW, R10, S_KEY, R2);
}

/// A trial packet: counted into this CPU's copy of its armed entry, and
/// dropped either way.
fn count_trial(a: &mut Asm, h: Bytes, f: Fam) {
    let drop = a.label();
    trial_key(a, h, f);
    h.ldx(a, Size::H, R9, f.udp());
    a.ldx(Size::W, R8, R6, SKB_LEN);
    lookup(a, MAP_LANE_TRIAL, S_KEY);
    a.jmpi(JEQ, R0, 0, drop);
    a.mov(R7, R0);
    a.ldx(Size::DW, R2, R7, T_PKTS);
    a.alui(ADD, R2, 1);
    a.stx(Size::DW, R7, T_PKTS, R2);
    a.ldx(Size::DW, R2, R7, T_BYTES);
    a.alu(ADD, R2, R8);
    a.stx(Size::DW, R7, T_BYTES, R2);
    a.stx(Size::H, R7, T_SPORT, R9);
    a.call(KTIME_GET_NS);
    a.stx(Size::DW, R7, T_LAST, R0);
    a.ldx(Size::DW, R2, R7, T_FIRST);
    a.jmpi(JNE, R2, 0, drop);
    a.stx(Size::DW, R7, T_FIRST, R0);
    a.bind(drop);
    a.movi(R0, TC_ACT_SHOT);
    a.exit();
}

/// A ping of an armed candidate: sent back out of the same uplink as a
/// pong, addresses, ports (and Ethernet addresses) swapped. One of no
/// armed candidate is dropped.
fn reflect(a: &mut Asm, h: Bytes, f: Fam, off: i32, shot: Label) {
    trial_key(a, h, f);
    // Everything from the frame first: the addresses swapped onto the
    // stack, the ports swapped into r8, the type word into r7.
    let alen = f.alen();
    if f.v6 {
        for (from, to) in [(0, 16), (8, 24), (16, 0), (24, 8)] {
            h.ldx(a, Size::DW, R2, f.saddr() + from);
            a.stx(Size::DW, R10, S_ADDR + to, R2);
        }
    } else {
        addr_pair(a, h, f.daddr(), f.saddr());
        a.stx(Size::DW, R10, S_ADDR, R2);
    }
    h.ldx(a, Size::W, R8, f.udp());
    a.mov(R2, R8);
    a.alu32i(RSH, R2, 16);
    a.alu32i(LSH, R8, 16);
    a.alu32(OR, R8, R2);
    h.ldx(a, Size::H, R7, f.pay());
    lookup(a, MAP_LANE_TRIAL, S_KEY);
    a.jmpi(JEQ, R0, 0, shot);
    store(
        a,
        off + i32::from(f.saddr()),
        S_ADDR,
        i32::from(2 * alen),
        shot,
    );
    a.stx(Size::DW, R10, S_VAL, R8);
    store(a, off + i32::from(f.udp()), S_VAL, 4, shot);
    // The type: ping to pong.
    a.mov(R8, R7);
    a.alui(AND, R8, 0xff00);
    a.alui(OR, R8, i32::from(PONG));
    rewrite(
        a,
        off + i32::from(f.pay()),
        off + i32::from(f.udp()) + 6,
        2,
        shot,
    );
    if off != 0 {
        load_bytes(a, 0, 12, S_MAC, shot);
        store(a, 0, S_MAC + 6, 6, shot);
        store(a, 6, S_MAC, 6, shot);
    }
    a.ldx(Size::W, R1, R6, SKB_IFINDEX);
    a.movi(R2, TO_EGRESS);
    a.call(REDIRECT);
    a.exit();
}

/// The unmark of the tunnel to `p`: a reply from its WireGuard port to a
/// lane's port on the wire. On to `other` with anything else.
fn unmark_peer(a: &mut Asm, h: Bytes, f: Fam, off: i32, p: &LanePeer, other: Label, shot: Label) {
    addr_is(a, h, f.saddr(), f, p.server, other);
    h.ldx(a, Size::H, R2, f.udp());
    a.jmpi(JNE, R2, port16(p.port), other);
    h.ldx(a, Size::H, R2, f.udp() + 2);
    let mut hits = Vec::new();
    for w in &p.lanes {
        let l = a.label();
        a.jmpi(JEQ, R2, port16(w.wire), l);
        if let Some(old) = w.old {
            a.jmpi(JEQ, R2, port16(old), l);
        }
        hits.push((w, l));
    }
    a.ja(other);
    for (w, l) in hits {
        a.bind(l);
        h.ldx(a, Size::W, R7, f.udp());
        a.ld_imm64(R8, ports32(w.remote, w.local));
        rewrite(
            a,
            off + i32::from(f.udp()),
            off + i32::from(f.udp()) + 6,
            4,
            shot,
        );
        pass(a);
    }
}

/// The blocks of the lanes on the egress of an uplink: the mark of the
/// tunnels this box is the lane client of, then the unmux of the networks
/// it is the lane server of. On to `next` with everything else.
pub(super) fn emit_egress(
    a: &mut Asm,
    access: Access,
    lanes: &UplinkLanes,
    next: Label,
    drop: Label,
) {
    if lanes.serve.is_empty() && lanes.peers.is_empty() {
        return;
    }
    let off = if lanes.l3 { 0 } else { ETH };
    let v6 = lanes.v6.then(|| a.label());
    a.ldx(Size::W, R2, R6, SKB_PROTOCOL);
    a.jmpi(JNE, R2, be16(0x0800), v6.unwrap_or(next));
    egress_of(a, access, lanes, Fam { v6: false }, off, next, drop);
    if let Some(v6) = v6 {
        a.bind(v6);
        a.jmpi(JNE, R2, be16(0x86dd), next);
        egress_of(a, access, lanes, Fam { v6: true }, off, next, drop);
    }
}

/// [`emit_egress`] of one IP version.
fn egress_of(
    a: &mut Asm,
    access: Access,
    lanes: &UplinkLanes,
    f: Fam,
    off: i32,
    next: Label,
    drop: Label,
) {
    let h = read(a, access, (off, f.len()), S_HDR, R5, next);
    plain_udp(a, h, f, false, next);
    let udp = off + i32::from(f.udp());
    for p in lanes.peers.iter().filter(|p| p.server.is_ipv6() == f.v6) {
        let other = a.label();
        addr_is(a, h, f.daddr(), f, p.server, other);
        h.ldx(a, Size::H, R2, f.udp());
        let mut hits = Vec::new();
        for w in &p.lanes {
            let l = a.label();
            a.jmpi(JEQ, R2, port16(w.local), l);
            hits.push((w, l));
        }
        a.ja(other);
        for (w, l) in hits {
            a.bind(l);
            // Never marked twice; never a packet of several (only its
            // first message would carry the mark).
            h.ldx(a, Size::H, R9, f.pay());
            a.mov(R2, R9);
            a.alui(RSH, R2, 8);
            a.jmpi(JNE, R2, 0, drop);
            a.ldx(Size::W, R2, R6, SKB_GSO_SEGS);
            a.jmpi(JGT, R2, 1, drop);
            h.ldx(a, Size::W, R7, f.udp());
            a.ld_imm64(R8, ports32(w.wire, p.port));
            mark(a, udp, w.lane, drop);
            pass(a);
        }
        a.bind(other);
    }
    if !lanes.serve.is_empty() {
        h.ldx(a, Size::H, R2, f.udp());
        let mut hits = Vec::new();
        for s in &lanes.serve {
            let l = a.label();
            for port in &s.lanes {
                a.jmpi(JEQ, R2, port16(*port), l);
            }
            hits.push((s, l));
        }
        a.ja(next);
        for (s, l) in hits {
            a.bind(l);
            h.ldx(a, Size::H, R7, f.udp());
            a.movi(R8, port16(s.port));
            rewrite(a, udp, udp + 6, 2, drop);
            pass(a);
        }
    } else {
        a.ja(next);
    }
}

// --- The maps of the daemon ------------------------------------------------------

/// The descriptors of the maps of the lanes, for [`super::hookgen::load`].
#[derive(Debug, Clone, Copy)]
pub struct LaneFds<'a> {
    pub pins: std::os::fd::BorrowedFd<'a>,
    pub weights: std::os::fd::BorrowedFd<'a>,
    pub trials: std::os::fd::BorrowedFd<'a>,
}

/// The maps of the lanes of this process: made once (at the first program
/// of a lane), kept while it runs, never pinned (as those of the pacer,
/// [`super::pacer::kernel_maps`]).
#[derive(Debug)]
pub struct LaneMaps {
    pins: Map,
    weights: Map,
    trials: Map,
}

impl LaneMaps {
    /// Makes them.
    pub fn create() -> Result<Self, String> {
        Ok(Self {
            pins: Map::lru_hash(PINS_MAP, PIN_KEY_SIZE, PIN_VALUE_SIZE, PINS_MAP_SIZE)?,
            weights: Map::hash(WEIGHTS_MAP, 8, Weights::SIZE as u32, WEIGHTS_MAP_SIZE)?,
            trials: Map::percpu_hash(
                TRIAL_MAP,
                TrialKey::SIZE as u32,
                TrialCount::SIZE as u32,
                TRIAL_MAP_SIZE,
            )?,
        })
    }

    /// Their descriptors.
    pub fn fds(&self) -> LaneFds<'_> {
        LaneFds {
            pins: self.pins.fd(),
            weights: self.weights.fd(),
            trials: self.trials.fd(),
        }
    }

    /// The key of the weights of the tunnel to `peer` through the network's
    /// device `ifindex`.
    fn weights_key(ifindex: u32, peer: Ipv4Addr) -> [u8; 8] {
        let mut k = [0u8; 8];
        k[..4].copy_from_slice(&ifindex.to_ne_bytes());
        k[4..].copy_from_slice(&peer.octets());
        k
    }

    /// Sets the weights of the lanes of the tunnel to `peer` (its inner
    /// address) through the network's device `ifindex`.
    pub fn set_weights(&self, ifindex: u32, peer: Ipv4Addr, w: &Weights) -> Result<(), String> {
        self.weights
            .update(&Self::weights_key(ifindex, peer), &w.to_bytes())
            .map_err(|e| format!("{WEIGHTS_MAP}: {e}"))
    }

    /// Removes them (the tunnel has no lanes any more).
    pub fn forget_weights(&self, ifindex: u32, peer: Ipv4Addr) -> Result<(), String> {
        self.weights
            .delete(&Self::weights_key(ifindex, peer))
            .map_err(|e| format!("{WEIGHTS_MAP}: {e}"))
    }

    /// The pins of the flows (and the cursors, hash 0), with their lane.
    pub fn pins(&self) -> Result<Vec<(PinKey, u32)>, String> {
        Ok(self
            .pins
            .lookup_batch()
            .map_err(|e| format!("{PINS_MAP}: {e}"))?
            .iter()
            .filter_map(|(k, v)| {
                let key = PinKey::from_bytes(k)?;
                let lane = u32::from_ne_bytes(v.get(..4)?.try_into().ok()?);
                Some((key, lane))
            })
            .collect())
    }

    /// Arms a candidate of a trial: its packets are counted, its pings
    /// reflected.
    pub fn arm(&self, key: TrialKey) -> Result<(), String> {
        let zeros = vec![0u8; self.trials.value_len()];
        self.trials
            .update(&key.to_bytes(), &zeros)
            .map_err(|e| format!("{TRIAL_MAP}: {e}"))
    }

    /// What arrived of an armed candidate.
    pub fn trial(&self, key: TrialKey) -> Result<Option<TrialCount>, String> {
        match self.trials.lookup(&key.to_bytes()) {
            Ok(None) => Ok(None),
            Ok(Some(_)) => Ok(Some(TrialCount::merged(
                self.trials
                    .per_cpu(&key.to_bytes())
                    .map_err(|e| format!("{TRIAL_MAP}: {e}"))?
                    .iter()
                    .map(|b| TrialCount::from_bytes(b)),
            ))),
            Err(e) => Err(format!("{TRIAL_MAP}: {e}")),
        }
    }

    /// Disarms a candidate.
    pub fn disarm(&self, key: TrialKey) -> Result<(), String> {
        self.trials
            .delete(&key.to_bytes())
            .map_err(|e| format!("{TRIAL_MAP}: {e}"))
    }
}

/// The maps of the lanes of this process, made at the first call (an error
/// is kept: the kernel takes no programs of lanes then).
pub fn kernel_maps() -> Result<Arc<LaneMaps>, String> {
    static MAPS: OnceLock<Result<Arc<LaneMaps>, String>> = OnceLock::new();
    MAPS.get_or_init(|| LaneMaps::create().map(Arc::new))
        .clone()
}

/// Whether strict reverse path filtering (`rp_filter` 1) holds for a lane
/// device of the box: the kernel takes the larger of `all` and the
/// device's own value (that of `default` for a device still to come: `all`
/// at 2, loose, outweighs a device at 1, and `all` at 1 a device at 0), and
/// a strict check drops what a lane decrypts where it comes in (its
/// source, the inner address of the peer, is routed through the network's
/// device; a loose one lets it in, as the lane device has an address,
/// [`crate::desired::WgLaneSpec::local`]). `root`: the sysctls below `net`
/// ([`super::breakout::SYSCTL_ROOT`]).
pub fn rp_strict(root: &std::path::Path) -> bool {
    let conf = root.join("ipv4/conf");
    let level = |dev: &str| {
        std::fs::read_to_string(conf.join(dev).join("rp_filter"))
            .ok()
            .and_then(|v| v.trim().parse::<u8>().ok())
            .unwrap_or(0)
    };
    let all = level("all");
    let mut devices = vec!["default".to_string()];
    if let Ok(dir) = std::fs::read_dir(&conf) {
        devices.extend(
            dir.filter_map(|e| e.ok()?.file_name().into_string().ok())
                .filter(|n| crate::topology::lane_of_name(n).is_some()),
        );
    }
    devices.iter().any(|d| all.max(level(d)) == 1)
}

#[cfg(test)]
pub(crate) mod tests;

pub mod reseq;
