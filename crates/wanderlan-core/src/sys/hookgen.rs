//! The program of one interface and direction ([`super::hook`]), put
//! together from the blocks its spec asks for.
//!
//! Every block gets the skb in r6 (set once at the start) and two places to
//! go: the next block, and `drop` (`TC_ACT_SHOT`). Nothing stays in a
//! register from one block to the next. The blocks, in this order:
//!
//! * the packets of the lane relay's legs without the MPTCP option, on a
//!   network's WireGuard device and its lane devices ([`super::headers`]):
//!   incoming the option comes back before anything looks at the packet,
//!   also before the redirect of a lane device under strict reverse path
//!   filtering (which keeps the legs' packets by their ports, and those are
//!   back only then); outgoing it goes first as well, because a packet of a
//!   leg is none of the packets of the other blocks and leaves from there;
//! * decoding the compressed VXLAN packets, incoming on a WireGuard device
//!   ([`super::compress`]): first, so that every later block sees the
//!   packet as it was sent (the steering of the lanes, the resequencing);
//! * learning where the clients behind NAT are, incoming on an uplink
//!   ([`super::learn`]): it never changes a frame;
//! * clearing the flow hash of the tunnel packets, incoming on an uplink
//!   ([`super::rehash`]): it changes no byte of a frame either;
//! * the ECN of the tunnel packets into their tagged inner frames, incoming
//!   on an uplink ([`super::ecn`]): last there, it may write the outer and
//!   the inner IP header (and drop an inner Not-ECT packet the outer CE
//!   marked);
//! * the split horizon of a tunnel, outgoing ([`super::split`]), the first
//!   of a tunnel:
//!   a frame it drops needs nothing more (no part, no Packet Too Big that
//!   would teach the bridge a wrong port), and it matches the VLAN in the
//!   bridge (before the VLAN rules translate it); the copies of the split
//!   below keep the tag and the interface of their frame, the same decision
//!   for every part;
//! * the drops of the local breakouts, outgoing on a tunnel, a trunk port
//!   or the port of a router ([`super::breakout_hook`]), for the same
//!   reasons right after the split horizon: only drops, of the VLAN in the
//!   bridge (the forward hook of nftables saw it), before anything is split
//!   or written; the copies of the split pass them as their frame did (the
//!   same interface, tag and MAC, no transport header);
//! * the limits of the broadcasts and multicasts per VLAN on a tunnel
//!   ([`super::storm`]): only drops, after those above (a frame they drop
//!   is no part of a flood), before anything is split;
//! * the priority of every frame of a tunnel with a shaper, by the class of
//!   its VLAN ([`super::prio`]): before the split, so its parts carry it;
//! * splitting packets on a tunnel ([`super::frag`]): the copies it sends
//!   go through the whole program again and are trimmed to their part there
//!   (after the split horizon, which lets them pass as their frame), so
//!   every later block meets every part once;
//! * broadcast DHCP replies, outgoing ([`super::dhcp`]): before the VLAN
//!   rules, as it matches the VLAN in the bridge (the forward hook of
//!   nftables saw it before a trunk translated it);
//! * clamping the MSS of TCP SYNs on a tunnel ([`super::mss`]; the copies
//!   of the split are fragments, never clamped);
//! * the pacer on a tunnel, the data outgoing ([`super::pace`]: counted,
//!   its departure time), the ACKs incoming ([`super::win`]: counted, their
//!   window rewritten): after every block that drops (a frame dropped is
//!   not counted) and after the MSS clamping (the MSS it sees is the one
//!   that holds); it drops only an ACK whose checksum it could not keep
//!   right;
//! * the hash of the flow of every frame of a tunnel, outgoing
//!   ([`super::flowhash`]), or through NAT the hash from which the tunnel
//!   picks its source port ([`super::nat`]): after every block that may
//!   still drop or change the frame, for every part of the split, and
//!   before the kernel puts the VLAN tag into the frame;
//! * the VLAN rules of a trunk port ([`super::vlan`]);
//! * learning the IPv6 routers and diverting frames to the routers of the
//!   local breakouts, incoming on a trunk port and a tunnel
//!   ([`super::breakout_hook`]): as the prerouting hook of the bridge
//!   saw a frame after tc ingress, with the VLAN the rules translated it to
//!   (a frame they drop never gets there);
//! * the tag for untagged fragments, incoming on a trunk port
//!   ([`super::breakout_hook::emit_fragments`]): after the VLAN rules, which
//!   take a frame with a tag for one that came with it;
//! * learning the IP addresses and DHCP names of the devices, and comparing
//!   the spanning tree messages ([`super::spantree`]), incoming on a
//!   trunk port and a tunnel ([`super::neigh`]): with the VLAN of the
//!   network; it never changes a frame, and drops only such a message;
//! * compressing the VXLAN packets to the peers that decode, outgoing on a
//!   WireGuard device ([`super::compress`]): after the steering of
//!   the lanes (which redirects a packet to the lane device, whose program
//!   compresses it there);
//! * cutting the packets too large for the path and bundling their rests,
//!   outgoing on a WireGuard device ([`super::bundle`]): after it, so that it
//!   sees the packet as it leaves; its other side comes first of all on the
//!   way in, before the decoder;
//! * counting what arrives of the tunnels, incoming on a WireGuard device
//!   ([`super::limit::emit_count`]): first of all, every packet as it came
//!   off the line, once;
//! * the send limit of the tunnels, outgoing on a WireGuard device
//!   ([`super::limit`]): last, where every packet passes once, with the size
//!   it leaves with. The legs' packets without their option go there at
//!   once. The copies the bundling sends leave through the device and so
//!   through the whole program again: each meets the limit as the packet it
//!   is on the line, and this run goes on with the other half of the frame.
//!   Only whether a frame may go at all is asked before it is cut.
//!
//! The programs of an uplink and of the ports of a breakout refer to the
//! maps of the learned endpoints and of the IPv6 routers, those of a tunnel
//! to the maps of the pacer: in the code placeholders (so the program and
//! its hash are the same for every daemon), the daemon's maps put in where
//! it is loaded ([`load`]).
//!
//! The rare ways of the blocks count into a map of the daemon
//! ([`HookSpec::count`], [`count`]): a frame split, a Packet Too Big sent,
//! a frame the VLAN rules drop, a broadcast or multicast frame that comes
//! in through a trunk port or a tunnel (the loop guard's evidence of a
//! storm). The way of a frame that fits or that no rule
//! drops stays as it was; the count costs a lookup of the map and an add
//! to the value it found (16 instructions, one helper call; the first of an
//! interface and kind an update of the map too).
//!
//! A frame the program lets pass leaves with `TC_ACT_UNSPEC`: the filters
//! after ours (of other software) still see it.
//!
//! Every program comes in two variants ([`Access`], in the spec): the one
//! with helpers reads the frame with `bpf_skb_load_bytes` onto the stack;
//! the direct one reads the headers at constant offsets in the frame itself
//! (`data`, `data_end`; [`read`]: a bounds check, the helper where the
//! frame is not linear that far). Both give the same verdict and frame.
//! What lies at a variable offset (behind IPv4 options and IPv6 extension
//! headers, the TCP options) stays with the helpers in both (without
//! `CAP_PERFMON` the verifier takes no variable offset added to a packet
//! pointer), and so does every write in both (`bpf_skb_store_bytes`,
//! `bpf_l4_csum_replace`, `bpf_skb_vlan_push` …: the MSS, the flag of DHCP,
//! the headers of a split packet, the destination MAC a breakout rewrites,
//! [`write_mac`]): a program that wrote the frame directly would get a
//! prologue from the verifier that copies every cloned frame (floods, taps)
//! before it runs, whether it writes that frame or not. A program stores
//! into memory only on the stack and into a value of a map that a lookup
//! found (the counter of a speed test). The daemon decides the variant at
//! its start ([`super::caps`]).
//!
//! The programs are loaded with only the capabilities of the service
//! (`CAP_BPF`, never `CAP_PERFMON`): no variable offsets on the stack or
//! added to packet pointers, and on Linux 6.12.0 to 6.12.4 no narrow store
//! and no write of a helper into an 8-byte slot of the stack that holds a
//! spilled register: after a store of 8 bytes of a constant or bounded value,
//! or a narrow one at its start, also across the blocks (see `st8` in
//! [`super::frag`]). On every 6.12 (not on 6.18) the verifier also follows a
//! jump the other way than a constant decides it (a speculative execution,
//! without `CAP_PERFMON`): on every way through the program, nothing is read
//! (a register, a byte of the stack) that the way did not write. No loops (unrolled), no tail calls; immediates are
//! sign-extended to 64 bits, so none is negative where it stands for a
//! value of 32 bits (those above 2^31 are compared by jumps of 32 bits,
//! constants of 64 bits loaded with two instructions).

use std::os::fd::{AsRawFd as _, BorrowedFd, OwnedFd};

use super::bpf::*;
use super::hook::{Count, HookSpec};
use super::pacer::PacerFds;
use super::tc::{Direction, TcAction};
use super::{
    breakout_hook, bundle, compress, dhcp, ecn, flowhash, frag, fwcheck_hook, headers, lanes,
    learn, limit, mss, nat, neigh, pace, prio, rehash, relay_hook, split, storm, vlan, win,
};

/// The program for `spec` (the map of the learned endpoints a placeholder,
/// see [`load`]), for the tests: one too large for the jumps of BPF fails
/// them.
#[cfg(test)]
pub(super) fn program(spec: &HookSpec) -> Vec<Insn> {
    assemble(spec).finish().unwrap_or_else(|e| panic!("{e}"))
}

/// The program for `spec`, its jumps not yet resolved: those of a large
/// config may not reach (the exceptions of many breakouts,
/// [`Asm::finish`]). The same spec gives the same code, always (the
/// hash of a spec is memoized, [`HookSpec::hash`]).
pub(super) fn assemble(spec: &HookSpec) -> Asm {
    let mut a = Asm::default();
    let drop = a.label();
    let limited = spec
        .limit
        .as_ref()
        .filter(|l| spec.direction == Direction::Egress && !l.peers.is_empty());
    let leg = a.label();
    a.mov(R6, R1);
    // What arrives of a tunnel whose other end learns its send limit is
    // counted as it comes off the line, before anything is put together,
    // dropped or handed on.
    if let Some(l) = spec
        .limit
        .as_ref()
        .filter(|l| spec.direction == Direction::Ingress && !l.peers.is_empty())
    {
        let next = a.label();
        let short = spec.headers.as_ref().map_or(&[][..], |h| &h.peers);
        limit::emit_count(&mut a, spec.access, l, short, next);
        a.bind(next);
    }
    // The pieces of a bundle are put together first: compressed frames
    // (also where a lane hands on to the network's device: its sequence
    // numbers are those of the lane).
    if let Some(b) = spec
        .bundle
        .as_ref()
        .filter(|_| spec.direction == Direction::Ingress)
    {
        let next = a.label();
        let counted = spec.limit.is_some();
        bundle::emit_in(&mut a, spec.access, b, (counts(spec), counted), next, drop);
        a.bind(next);
    }
    // Then the legs' packets get their MPTCP option back, before they go on
    // to another device or anything looks at them; outgoing they lose it
    // first of all.
    if let Some(h) = &spec.headers {
        let next = a.label();
        match spec.direction {
            Direction::Ingress => {
                headers::emit_in(&mut a, spec.access, h, counts(spec), next, drop)
            }
            Direction::Egress => {
                // (With a send limit a packet without its option goes there.)
                let limit = limited.map(|_| leg);
                headers::emit_out(&mut a, spec.access, h, counts(spec), limit, next, drop)
            }
        }
        a.bind(next);
    }
    if let Some(base) = spec.to_base {
        // (Its program counts what arrives too.)
        let counted = spec.limit.is_some();
        lanes::emit_to_base(&mut a, spec.access, base, spec.to_base_keep, counted);
        if a.is_used(drop) {
            a.bind(drop);
            a.movi(R0, TC_ACT_SHOT);
            a.exit();
        }
        return a;
    }
    // A compressed packet is decoded before anything looks at it.
    if let Some(c) = spec
        .compress
        .as_ref()
        .filter(|_| spec.direction == Direction::Ingress)
    {
        let next = a.label();
        compress::emit_decode(&mut a, spec.access, c, counts(spec), next, drop);
        a.bind(next);
    }
    // The lane relay's interception comes first: a frame it diverts or
    // hands back meets no other block.
    match &spec.relay {
        Some(relay_hook::RelayHook::Divert(d)) if spec.direction == Direction::Egress => {
            let next = a.label();
            relay_hook::emit_divert(&mut a, spec.access, d, next, drop);
            a.bind(next);
        }
        Some(relay_hook::RelayHook::Skip) if spec.direction == Direction::Ingress => {
            let next = a.label();
            relay_hook::emit_skip(&mut a, next);
            a.bind(next);
        }
        _ => {}
    }
    if let Some(r) = &spec.reseq {
        let next = a.label();
        lanes::reseq::emit_receive(&mut a, spec.access, r, next, drop);
        a.bind(next);
    }
    if let Some(up) = &spec.lanes {
        let next = a.label();
        match spec.direction {
            Direction::Ingress => {
                lanes::emit_ingress(&mut a, spec.access, up, counts(spec), next, drop)
            }
            Direction::Egress => lanes::emit_egress(&mut a, spec.access, up, next, drop),
        }
        a.bind(next);
    }
    if let Some(steer) = &spec.steer {
        let next = a.label();
        lanes::emit_steer(&mut a, spec.access, steer, next);
        a.bind(next);
    }
    if let Some(learn) = &spec.learn {
        let next = a.label();
        learn::emit(&mut a, spec.access, learn, next);
        a.bind(next);
    }
    if let Some(rehash) = &spec.rehash {
        let next = a.label();
        rehash::emit(&mut a, spec.access, rehash, next);
        a.bind(next);
    }
    if let Some(ecn) = &spec.ecn {
        let next = a.label();
        ecn::emit(&mut a, spec.access, ecn, next, drop);
        a.bind(next);
    }
    if !spec.split.is_empty() {
        let next = a.label();
        split::emit(&mut a, spec.access, &spec.split, next, drop);
        a.bind(next);
    }
    if spec.hops && spec.direction == Direction::Egress {
        let next = a.label();
        vlan::emit_hops(&mut a, counts(spec), next, drop);
        a.bind(next);
    }
    let next = a.label();
    breakout_hook::emit_egress(&mut a, spec.access, &spec.breakout, next, drop);
    a.bind(next);
    if let Some(limits) = &spec.storm {
        let next = a.label();
        storm::emit(&mut a, limits, spec.count, next, drop);
        a.bind(next);
    }
    if !spec.prio.is_empty() {
        prio::emit(&mut a, &spec.prio);
    }
    if let Some(limit) = spec.frag {
        let next = a.label();
        frag::emit(
            &mut a,
            limit,
            (spec.whole, spec.cut_later),
            spec.count,
            spec.detour,
            next,
            drop,
        );
        a.bind(next);
    }
    if !spec.dhcp.is_empty() {
        let next = a.label();
        dhcp::emit(&mut a, spec.access, &spec.dhcp, next);
        a.bind(next);
    }
    if let Some(clamp) = spec.mss {
        let next = a.label();
        mss::emit(&mut a, spec.access, clamp, spec.direction, next, drop);
        a.bind(next);
    }
    // (The hold of the ACKs only with the pacer.)
    let hold_acks = spec.pacer_hold.filter(|_| spec.pacer);
    if spec.pacer {
        let next = a.label();
        match spec.direction {
            Direction::Egress => pace::emit(&mut a, spec.access, spec.pacer_lanes, hold_acks, next),
            Direction::Ingress => {
                win::emit(&mut a, spec.access, spec.pacer_lanes, hold_acks, next, drop)
            }
        }
        a.bind(next);
    }
    if spec.nat.is_some() {
        nat::emit(&mut a);
    } else if spec.flow_hash {
        flowhash::emit(&mut a);
    }
    if !spec.vlan.is_empty() {
        let next = a.label();
        let dropped = spec.count.then_some(match spec.direction {
            Direction::Ingress => Count::MappedDropIn,
            Direction::Egress => Count::MappedDropOut,
        });
        vlan::emit(&mut a, &spec.vlan, dropped, next, drop);
        a.bind(next);
    }
    let next = a.label();
    breakout_hook::emit_ingress(&mut a, spec.access, &spec.breakout, next);
    a.bind(next);
    if let Some(vid) = spec
        .tag_fragments
        .filter(|_| spec.direction == Direction::Ingress)
    {
        let next = a.label();
        breakout_hook::emit_fragments(&mut a, spec.access, vid, next);
        a.bind(next);
    }
    if let Some(n) = &spec.neigh {
        let next = a.label();
        neigh::emit(&mut a, spec.access, n, spec.count, next, drop);
        a.bind(next);
    }
    // A packet is compressed after everything else looked at it.
    if let Some(c) = spec
        .compress
        .as_ref()
        .filter(|_| spec.direction == Direction::Egress)
    {
        let next = a.label();
        compress::emit_encode(&mut a, spec.access, c, counts(spec), next, drop);
        a.bind(next);
    }
    // What is still too large for the path then is cut: where the send
    // limit lets it go (a part dropped later would cost two frames).
    if let Some(b) = spec
        .bundle
        .as_ref()
        .filter(|_| spec.direction == Direction::Egress)
    {
        if let Some(l) = limited {
            let next = a.label();
            limit::admit(&mut a, spec.access, l, b, next, drop);
            a.bind(next);
        }
        let next = a.label();
        bundle::emit_out(&mut a, spec.access, b, counts(spec), next, drop);
        a.bind(next);
    }
    if let Some(l) = limited {
        a.bind(leg);
        let next = a.label();
        let beside = limit::Beside {
            short: spec.headers.as_ref().map_or(&[], |h| &h.peers),
            cuts: spec.bundle.as_ref().is_some_and(|b| !b.peers.is_empty()),
        };
        limit::emit(&mut a, spec.access, l, beside, next, drop);
        a.bind(next);
    }
    // An ACK the hold of the ACKs holds leaves through its device; else
    // nothing (more) to do: on to the filters after ours.
    if let Some(h) = hold_acks
        && spec.direction == Direction::Ingress
    {
        win::emit_release(&mut a, h);
    }
    a.movi(R0, TC_ACT_UNSPEC);
    a.exit();
    emit_drop(&mut a, drop);
    a
}

/// The end of the program for the packets a block drops (only where one
/// does: the verifier takes no code that is never reached).
fn emit_drop(a: &mut Asm, drop: Label) {
    if a.is_used(drop) {
        a.bind(drop);
        a.movi(R0, TC_ACT_SHOT);
        a.exit();
    }
}

/// Where [`count`] puts the key and the value of the map: below where the
/// blocks after a split write (`breakout_hook` down to -128), so that no
/// narrow store and no helper writes into these slots after its stores of
/// 8 bytes (spills, see `st8` in [`super::frag`]).
const S_COUNT_KEY: i16 = -136;
const S_COUNT_VAL: i16 = -144;

/// True if the program for `spec` counts something into the map of the
/// counters ([`super::hook::COUNT_MAP`]): it counts, and splits packets,
/// limits broadcasts, learns the devices (and counts the broadcasts that
/// come in) or has VLAN rules that drop.
pub fn counts(spec: &HookSpec) -> bool {
    spec.count
        && (spec.frag.is_some()
            || spec.storm.is_some()
            || spec.neigh.is_some()
            || spec.hops
            || spec
                .compress
                .as_ref()
                .is_some_and(|c| spec.direction == Direction::Ingress || !c.peers.is_empty())
            || spec.bundle.as_ref().is_some_and(|b| !b.peers.is_empty())
            || spec.vlan.iter().any(|(_, a)| *a == TcAction::Drop)
            || spec
                .headers
                .as_ref()
                .is_some_and(|h| spec.direction == Direction::Ingress || !h.peers.is_empty())
            || (spec.direction == Direction::Ingress
                && spec.lanes.as_ref().is_some_and(|l| !l.serve.is_empty())))
}

/// True if the program for `spec` uses the maps of the WireGuard lanes
/// ([`lanes::kernel_maps`]): it steers flows, counts the trials of a lane
/// server, or measures for the pacer of a tunnel with lanes (which reads
/// the steering's pins).
pub fn uses_lanes(spec: &HookSpec) -> bool {
    spec.steer.as_ref().is_some_and(|s| !s.peers.is_empty())
        || (spec.pacer && spec.pacer_lanes.is_some())
        || (spec.direction == Direction::Ingress
            && spec.lanes.as_ref().is_some_and(|l| !l.serve.is_empty()))
}

/// True if the program for `spec` compares the spanning trees
/// ([`super::spantree`]) and uses the map of their claims.
pub fn uses_claims(spec: &HookSpec) -> bool {
    spec.neigh.is_some_and(|n| n.claims.is_some())
}

/// True if the program for `spec` uses the maps of the resequencing of
/// striped lanes ([`lanes::reseq::kernel_maps`]): it receives stamps and
/// holds them (only clearing them needs no map but its counters).
pub fn uses_reseq(spec: &HookSpec) -> bool {
    spec.reseq.is_some()
}

/// True if the program for `spec` uses the maps of the table of the
/// compression ([`super::ctable`]): it has peers of the table.
pub fn uses_table(spec: &HookSpec) -> bool {
    spec.compress.as_ref().is_some_and(|c| !c.table.is_empty())
}

/// True if the program for `spec` uses the maps of the bundling
/// ([`bundle::kernel_maps`]): on a WireGuard device with peers, and on a
/// tunnel that remembers the flows of the detour for it.
pub fn uses_bundle(spec: &HookSpec) -> bool {
    spec.bundle.as_ref().is_some_and(|b| !b.peers.is_empty())
        || (spec.frag.is_some() && frag::remembers(spec.whole, spec.cut_later, spec.detour))
}

/// True if the program for `spec` uses the maps of the send limit of the
/// tunnels ([`super::limit`]): it has peers with one, or counts what comes
/// from them.
pub fn uses_limit(spec: &HookSpec) -> bool {
    spec.limit.as_ref().is_some_and(|l| !l.peers.is_empty())
}

/// True if the program for `spec` uses the maps of the lane relay
/// ([`relay_hook::kernel_maps`]): it diverts into the relay (B1; B2 needs
/// none).
pub fn uses_relay(spec: &HookSpec) -> bool {
    spec.direction == Direction::Egress
        && matches!(spec.relay, Some(relay_hook::RelayHook::Divert(_)))
}

/// True if the program for `spec` uses the maps of the legs' packets
/// without the MPTCP option ([`headers::HeaderMaps`]).
pub fn uses_headers(spec: &HookSpec) -> bool {
    spec.headers.as_ref().is_some_and(|h| !h.peers.is_empty())
}

/// One more in the counter `what` of the interface the program runs on
/// (`__sk_buff.ifindex`: the program is the same on every interface), in
/// the map of the counters (a placeholder, see [`load`]): one added to the
/// value of this CPU where the lookup found it (no other CPU writes it); a
/// new entry starts with 1 (the helper writes it), a full map takes none.
/// r6 the skb; r0 to r5 and the stack at [`S_COUNT_KEY`] and
/// [`S_COUNT_VAL`] are used.
pub(super) fn count(a: &mut Asm, what: Count) {
    let code = i32::try_from(what.code()).unwrap_or(0);
    count_by(a, |a| a.movi(R3, code));
}

/// [`count`] of the kind `kind` puts into r3 (its code, [`Count::code`]),
/// with the registers r6 to r9 and r3 alone.
pub(super) fn count_by(a: &mut Asm, kind: impl FnOnce(&mut Asm)) {
    let new = a.label();
    let done = a.label();
    // The key: the interface in the low half, what in the high.
    a.ldx(Size::W, R2, R6, SKB_IFINDEX);
    kind(a);
    a.alui(LSH, R3, 32);
    a.alu(OR, R2, R3);
    a.stx(Size::DW, R10, S_COUNT_KEY, R2);
    a.ld_map_fd(R1, MAP_COUNTERS);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(S_COUNT_KEY));
    a.call(MAP_LOOKUP_ELEM);
    a.jmpi(JEQ, R0, 0, new);
    a.ldx(Size::DW, R3, R0, 0);
    a.alui(ADD, R3, 1);
    a.stx(Size::DW, R0, 0, R3);
    a.ja(done);
    a.bind(new);
    a.sti(Size::DW, R10, S_COUNT_VAL, 1);
    a.ld_map_fd(R1, MAP_COUNTERS);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(S_COUNT_KEY));
    a.mov(R3, R10);
    a.alui(ADD, R3, i32::from(S_COUNT_VAL));
    a.movi(R4, 0);
    a.call(MAP_UPDATE_ELEM);
    a.bind(done);
}

/// The maps of the daemon a program may use (each `None` where there is
/// none yet).
#[derive(Debug, Clone, Copy, Default)]
pub struct Maps<'a> {
    /// The learned endpoints of the clients behind NAT
    /// ([`super::hook::LEARN_MAP`]).
    pub learn: Option<BorrowedFd<'a>>,
    /// The IPv6 routers of the VLANs of the breakouts
    /// ([`super::hook::ROUTERS6_MAP`]).
    pub routers6: Option<BorrowedFd<'a>>,
    /// The counters of the programs ([`super::hook::COUNT_MAP`]).
    pub count: Option<BorrowedFd<'a>>,
    /// The windows of the broadcast limits ([`storm::STORM_MAP`]).
    pub storm: Option<BorrowedFd<'a>>,
    /// The maps of the devices ([`super::neigh`]).
    pub neigh: Option<NeighMaps<'a>>,
    /// The claims of the spanning trees ([`super::spantree::CLAIM_MAP`]).
    pub claims: Option<BorrowedFd<'a>>,
    /// The maps of the pacer of the tunnels ([`super::pacer`]).
    pub pacer: Option<PacerFds<'a>>,
    /// The maps of the WireGuard lanes ([`super::lanes`]).
    pub lanes: Option<lanes::LaneFds<'a>>,
    /// The maps of the resequencing of striped lanes
    /// ([`super::lanes::reseq`]).
    pub reseq: Option<lanes::reseq::ReseqFds<'a>>,
    /// The maps of the lane relay ([`super::relay_hook`]).
    pub relay: Option<relay_hook::RelayFds<'a>>,
    /// The maps of the breakout check ([`super::fwcheck_hook`]).
    pub check: Option<fwcheck_hook::CheckFds<'a>>,
    /// The maps of the table of the compression ([`super::ctable`]).
    pub table: Option<super::ctable::TableFds<'a>>,
    /// The maps of the legs' packets without the MPTCP option
    /// ([`super::headers`]).
    pub headers: Option<headers::HeaderFds<'a>>,
    /// The maps of the bundling ([`super::bundle`]).
    pub bundle: Option<bundle::BundleFds<'a>>,
    /// The maps of the send limit of the tunnels ([`super::limit`]).
    pub limit: Option<limit::LimitFds<'a>>,
}

/// The maps of the devices ([`super::neigh`]).
#[derive(Debug, Clone, Copy)]
pub struct NeighMaps<'a> {
    /// Their IP addresses ([`super::hook::NEIGH_MAP`]).
    pub addresses: BorrowedFd<'a>,
    /// Their DHCP requests ([`super::hook::DHCP_MAP`]).
    pub requests: BorrowedFd<'a>,
    /// Where a request is put together ([`super::hook::DHCP_SCRATCH_MAP`]).
    pub scratch: BorrowedFd<'a>,
}

/// Loads the program for `spec` into the kernel, named
/// [`HookSpec::program_name`], with the daemon's `maps`: that of the
/// learned endpoints where the spec learns where clients are, that of the
/// IPv6 routers where it learns them or diverts IPv6 to them
/// ([`breakout_hook::uses_routers6`]), that of the counters where it counts
/// ([`counts`]), those of the devices where it learns them, those of the
/// pacer where it paces, those of the breakout check where it learns
/// gateways or catches answers ([`fwcheck_hook::uses_maps`]). The error
/// says why not, also where the program is too large for the jumps of BPF:
/// refused then, as one the verifier finds too complex
/// ([`LoadError::too_large`]), so that its helper variant (smaller) is
/// tried, and the reduced spec of a tunnel after that.
pub fn load(spec: &HookSpec, maps: Maps<'_>) -> Result<OwnedFd, LoadError> {
    let mut insns = assemble(spec)
        .finish()
        .map_err(|e| LoadError::too_large(format!("load the BPF program: {e}")))?;
    let mut fds = Vec::new();
    if spec.learn.is_some() {
        let Some(map) = maps.learn else {
            return Err(LoadError::other(
                "load the BPF program: it learns where clients are, but has no map for that".into(),
            ));
        };
        fds.push((MAP_LEARN, map.as_raw_fd()));
    }
    if breakout_hook::uses_routers6(&spec.breakout) {
        let Some(map) = maps.routers6 else {
            return Err(LoadError::other(
                "load the BPF program: it learns the IPv6 routers of a local breakout, but has no map for them"
                    .into(),
            ));
        };
        fds.push((MAP_ROUTERS6, map.as_raw_fd()));
    }
    if counts(spec) {
        let Some(map) = maps.count else {
            return Err(LoadError::other(
                "load the BPF program: it counts, but has no map for that".into(),
            ));
        };
        fds.push((MAP_COUNTERS, map.as_raw_fd()));
    }
    if spec.storm.is_some() {
        let Some(map) = maps.storm else {
            return Err(LoadError::other(
                "load the BPF program: it limits broadcasts, but has no map for that".into(),
            ));
        };
        fds.push((MAP_STORM, map.as_raw_fd()));
    }
    if spec.neigh.is_some() {
        let Some(m) = maps.neigh else {
            return Err(LoadError::other(
                "load the BPF program: it learns the devices, but has no maps for that".into(),
            ));
        };
        fds.push((MAP_NEIGH, m.addresses.as_raw_fd()));
        fds.push((MAP_DHCP_SEEN, m.requests.as_raw_fd()));
        fds.push((MAP_DHCP_SCRATCH, m.scratch.as_raw_fd()));
    }
    if uses_claims(spec) {
        let Some(map) = maps.claims else {
            return Err(LoadError::other(
                "load the BPF program: it compares the spanning trees, but has no map for that"
                    .into(),
            ));
        };
        fds.push((MAP_CLAIMS, map.as_raw_fd()));
    }
    if spec.pacer {
        let Some(m) = maps.pacer else {
            return Err(LoadError::other(
                "load the BPF program: it measures for the pacer, but has no maps for that".into(),
            ));
        };
        fds.push((MAP_CONN, m.conn.as_raw_fd()));
        fds.push((MAP_TUN_CTL, m.ctl.as_raw_fd()));
        fds.push((MAP_TUN_STAT, m.stat.as_raw_fd()));
        fds.push((MAP_TUN_ZEROS, m.zeros.as_raw_fd()));
        fds.push((MAP_TUN_FLY, m.fly.as_raw_fd()));
    }
    if uses_lanes(spec) {
        let Some(m) = maps.lanes else {
            return Err(LoadError::other(
                "load the BPF program: it steers or counts for the WireGuard lanes, but has no maps for that"
                    .into(),
            ));
        };
        fds.push((MAP_LANES, m.pins.as_raw_fd()));
        fds.push((MAP_LANE_W, m.weights.as_raw_fd()));
        fds.push((MAP_LANE_TRIAL, m.trials.as_raw_fd()));
    }
    if uses_reseq(spec) {
        let Some(m) = maps.reseq else {
            return Err(LoadError::other(
                "load the BPF program: it receives the stamps of striped lanes, but has no maps for that"
                    .into(),
            ));
        };
        fds.push((MAP_RESEQ, m.state.as_raw_fd()));
        fds.push((MAP_RESEQ_ST, m.stat.as_raw_fd()));
    }
    if uses_relay(spec) {
        let Some(m) = maps.relay else {
            return Err(LoadError::other(
                "load the BPF program: it diverts into the lane relay, but has no maps for that"
                    .into(),
            ));
        };
        fds.extend(relay_hook::map_fds(m));
    }
    if fwcheck_hook::uses_maps(&spec.breakout) {
        let Some(m) = maps.check else {
            return Err(LoadError::other(
                "load the BPF program: it learns gateways or catches answers for the breakout check, but has no maps for that"
                    .into(),
            ));
        };
        fds.extend(fwcheck_hook::map_fds(m));
    }
    if uses_table(spec) {
        let Some(m) = maps.table else {
            return Err(LoadError::other(
                "load the BPF program: it uses the table of the compression, but has no maps for it"
                    .into(),
            ));
        };
        fds.push((MAP_CT_TX, m.tx.as_raw_fd()));
        fds.push((MAP_CT_ST, m.st.as_raw_fd()));
        fds.push((MAP_CT_WANT, m.want.as_raw_fd()));
        fds.push((MAP_CT_RX, m.rx.as_raw_fd()));
        fds.push((MAP_CT_CNT, m.cnt.as_raw_fd()));
    }
    if uses_headers(spec) {
        let Some(m) = maps.headers else {
            return Err(LoadError::other(
                "load the BPF program: it restores the packets of the legs, but has no maps for that"
                    .into(),
            ));
        };
        fds.push((MAP_HDR, m.subflows.as_raw_fd()));
        fds.push((MAP_HDR_MSS, m.mss.as_raw_fd()));
    }
    if uses_bundle(spec) {
        let Some(m) = maps.bundle else {
            return Err(LoadError::other(
                "load the BPF program: it bundles split tunnel packets, but has no maps for that"
                    .into(),
            ));
        };
        fds.push((MAP_BU_TX, m.tx.as_raw_fd()));
        fds.push((MAP_BU_RX, m.rx.as_raw_fd()));
        fds.push((MAP_BU_FLOW, m.flow.as_raw_fd()));
        fds.push((MAP_BU_EASE, m.ease.as_raw_fd()));
        fds.push((MAP_BU_CUT, m.cut.as_raw_fd()));
    }
    if uses_limit(spec) {
        let Some(m) = maps.limit else {
            return Err(LoadError::other(
                "load the BPF program: it limits what a tunnel sends, but has no maps for that"
                    .into(),
            ));
        };
        fds.push((MAP_LIM_CTL, m.ctl.as_raw_fd()));
        fds.push((MAP_LIM_CLOCK, m.clock.as_raw_fd()));
        fds.push((MAP_LIM_FLOW, m.flow.as_raw_fd()));
        fds.push((MAP_LIM_CNT, m.count.as_raw_fd()));
        fds.push((MAP_LIM_SENT, m.sent.as_raw_fd()));
        fds.push((MAP_LIM_GOT, m.got.as_raw_fd()));
    }
    set_maps(&mut insns, &fds)
        .map_err(|e| LoadError::other(format!("load the BPF program: {e}")))?;
    super::bpf::load_program(&insns, &spec.program_name())
}

/// The priority of the filter the tests put after ours.
#[cfg(test)]
pub(super) const MARKER_PRIO: u16 = super::hook::HOOK_PRIO + 0x100;
/// What it writes into the last byte of the source MAC of every frame it
/// sees.
#[cfg(test)]
pub(super) const MARKED: u8 = 0x77;

/// The program of the tests' filter after ours: it marks every frame it
/// sees ([`MARKED`]) and lets it pass.
#[cfg(test)]
pub(super) fn marker() -> Vec<Insn> {
    let mut a = Asm::default();
    a.mov(R6, R1);
    a.sti(Size::B, R10, -8, i32::from(MARKED));
    a.mov(R1, R6);
    a.movi(R2, 11);
    a.mov(R3, R10);
    a.alui(ADD, R3, -8);
    a.movi(R4, 1);
    a.movi(R5, 0);
    a.call(SKB_STORE_BYTES);
    a.movi(R0, TC_ACT_OK);
    a.exit();
    a.finish().unwrap_or_else(|e| panic!("{e}"))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::config::Priority;
    use crate::sys::hook::{
        AckHold, BreakoutHook, BreakoutVlan, Claims, DhcpFrom, Divert, LEARN_KEY_SIZE, Learn, Mss,
        Neigh, SplitFrom, ToPort, TunnelPackets,
    };
    use crate::sys::storm::StormLimits;
    use crate::sys::tc::{Direction, TcAction};

    const MSS: Mss = Mss { v4: 1406, v6: 1386 };
    const ROUTER: [u8; 6] = [2, 0, 0, 0, 0xb0, 30];

    /// `ranges` sorted, overlapping and touching ones joined.
    fn joined<T: Copy + Ord>(
        mut ranges: Vec<(T, T)>,
        next: impl Fn(T) -> Option<T>,
    ) -> Vec<(T, T)> {
        ranges.sort_unstable();
        let mut out: Vec<(T, T)> = Vec::new();
        for (from, to) in ranges {
            match out.last_mut() {
                Some((_, last)) if next(*last).is_none_or(|n| from <= n) => *last = (*last).max(to),
                _ => out.push((from, to)),
            }
        }
        out
    }

    /// The ranges a breakout keeps in the network, IPv4 and IPv6.
    type Keep = (Vec<(u32, u32)>, Vec<(u128, u128)>);

    /// What a breakout keeps in the network: the destinations that are not
    /// public and `except` exceptions per family (networks and single
    /// addresses, spread over the public ones).
    fn keep(except: u32) -> Keep {
        let mut v4: Vec<(u32, u32)> = crate::breakout::not_public_v4()
            .iter()
            .map(|n| (u32::from(n.network()), u32::from(n.broadcast())))
            .collect();
        let mut v6: Vec<(u128, u128)> = crate::breakout::not_public_v6()
            .iter()
            .map(|n| (u128::from(n.network()), u128::from(n.broadcast())))
            .collect();
        for k in 0..except {
            let a = 0x0b00_0000 + k * 0x0013_1f00;
            v4.push((a, a + (k % 3) * 0xff));
            // 2001:db8:<k>::/48, or one address in it.
            let b = (0x2001_0db8_u128 << 96) | (u128::from(k) << 80);
            v6.push(if k % 2 == 0 {
                (b, b | ((1 << 80) - 1))
            } else {
                (b | 7, b | 7)
            });
        }
        (
            joined(v4, |v: u32| v.checked_add(1)),
            joined(v6, |v: u128| v.checked_add(1)),
        )
    }

    /// The incoming part of the breakouts of a trunk port (its PVID 30):
    /// VLANs 30 and 40 learn routers and divert (30 with UPnP), 50 IPv4
    /// only, 60 with UPnP but without NAT-PMP, 70 UPnP and IPv6 only;
    /// `except` exceptions each.
    fn trunk_in(except: u32) -> BreakoutHook {
        let (keep4, keep6) = keep(except);
        let vlan = |vid, id| BreakoutVlan { vid, id };
        let divert = |vid, id, v6: bool, upnp: bool| Divert {
            vlan: vlan(vid, id),
            mac: [2, 0, 0, 0, 0xb0, u8::try_from(vid).unwrap()],
            keep4: Some(keep4.clone()),
            keep6: v6.then(|| keep6.clone()),
            upnp,
            natpmp: upnp,
            router_addr: false,
            check: false,
        };
        let no_natpmp = Divert {
            natpmp: false,
            ..divert(60, 0x202, false, true)
        };
        let v6_only = Divert {
            keep4: None,
            ..divert(70, 0x203, true, true)
        };
        BreakoutHook {
            untagged_vid: Some(30),
            learn6: vec![vlan(30, 1), vlan(40, 0x13)],
            divert: vec![
                divert(30, 1, true, true),
                divert(40, 0x13, true, false),
                divert(50, 0x201, false, false),
                no_natpmp,
                v6_only,
            ],
            ..BreakoutHook::default()
        }
    }

    /// The outgoing part of the breakouts of a tunnel.
    fn tunnel_out() -> BreakoutHook {
        BreakoutHook {
            router_macs: vec![ROUTER],
            from_ports: vec![21, 22],
            ssdp_from_trunks: vec![(7, 30), (7, 40), (12, 30)],
            ..BreakoutHook::default()
        }
    }

    /// The outgoing part of the breakouts of a trunk port, with `macs`
    /// routers.
    fn trunk_out(macs: u8) -> BreakoutHook {
        BreakoutHook {
            router_macs: (0..macs).map(|k| [2, 0, 0, 0, 0xb0, k]).collect(),
            ssdp_replies: vec![30, 40],
            inner: vec![7, 12, 21, 22],
            port_filter: vec![(21, true), (22, false)],
            ..BreakoutHook::default()
        }
    }

    /// The outgoing part of the port of a router.
    fn to_router(upnp: bool) -> BreakoutHook {
        BreakoutHook {
            to_port: Some(ToPort {
                trunks: vec![7, 12],
                mac: ROUTER,
                upnp,
            }),
            ..BreakoutHook::default()
        }
    }

    /// Learning on an uplink: one tunnel port with one client, or several
    /// ports with many (in ranges and alone).
    fn learn(l3: bool, many: bool) -> Learn {
        let ports: BTreeMap<u16, std::collections::BTreeSet<u32>> = if many {
            (0..4u16)
                .map(|k| {
                    let vnis = (0..300u32)
                        .map(|v| u32::from(k) << 20 | (v * (1 + v % 3)))
                        .collect();
                    (51820 + k * 7, vnis)
                })
                .collect()
        } else {
            [(51822, [0x12_3456].into())].into()
        };
        Learn {
            l3,
            v6: false,
            ports,
        }
    }

    /// Clearing the hash of the tunnel packets on an uplink: one tunnel
    /// port, or several (those of the networks of the box).
    fn rehash(l3: bool, many: bool) -> TunnelPackets {
        let ports = if many {
            [51822, 4789, 51832, 51842].into()
        } else {
            [51822].into()
        };
        TunnelPackets {
            l3,
            v6: false,
            ports,
        }
    }

    /// DHCP requests from two trunk ports, one of them in two VLANs.
    fn dhcp() -> Vec<DhcpFrom> {
        [("ens19", 7, 30), ("ens19", 7, 40), ("ens20", 12, 30)]
            .into_iter()
            .map(|(port, ifindex, vid)| DhcpFrom {
                port: port.into(),
                ifindex,
                vid,
            })
            .collect()
    }

    /// The split horizon of a tunnel: from two others of its group, or
    /// from many in groups of their own (in many VLAN ranges).
    fn split(many: bool) -> Vec<SplitFrom> {
        let ranges = |k: u16| -> Vec<(u16, u16)> {
            if many {
                (0..1 + k % 20)
                    .map(|j| (200 * j + k, 200 * j + k + 50))
                    .collect()
            } else {
                vec![(10, 19), (21, 21), (100, 4094)]
            }
        };
        (0..if many { 40 } else { 2 })
            .map(|k: u16| SplitFrom {
                port: format!("vx-{k}"),
                ifindex: 3 * u32::from(k) + 2,
                vlans: ranges(k),
            })
            .collect()
    }

    /// Broadcast limits: of every VLAN and two of their own (one none), or
    /// none of every VLAN and many of their own.
    fn storm(many: bool) -> StormLimits {
        if many {
            StormLimits {
                limit: None,
                vlans: (100..400)
                    .map(|v| (v, Some(u32::from(v % 3) * 100 + 50)))
                    .collect(),
            }
        } else {
            StormLimits {
                limit: Some(50),
                vlans: vec![(20, Some(5000)), (40, None)],
            }
        }
    }

    /// Classes in the shaper: a few VLANs, or many in ranges.
    fn prio(many: bool) -> Vec<(u16, Priority)> {
        if many {
            (100..400)
                .map(|v| (v, Priority::ALL[usize::from(v / 7 % 3)]))
                .collect()
        } else {
            vec![
                (20, Priority::Voice),
                (30, Priority::Video),
                (40, Priority::Bulk),
            ]
        }
    }

    /// The lanes of a tunnel for the pacer's blocks of the tests.
    const PACER_LANES: crate::sys::hook::PacerLanes = crate::sys::hook::PacerLanes {
        base: 77,
        peer: std::net::Ipv4Addr::new(192, 0, 2, 2),
        n: 3,
    };

    fn specs() -> Vec<HookSpec> {
        let many: Vec<(u16, TcAction)> = (1..=300)
            .map(|v| {
                (
                    v,
                    if v % 7 == 0 {
                        TcAction::Drop
                    } else {
                        TcAction::Translate(v + 1000)
                    },
                )
            })
            .collect();
        let mut out = Vec::new();
        for direction in [Direction::Ingress, Direction::Egress] {
            for vlan in [
                vec![(30, TcAction::Translate(130))],
                vec![(20, TcAction::Drop), (30, TcAction::Drop)],
                many.clone(),
            ] {
                out.push(HookSpec {
                    vlan,
                    ..HookSpec::new(direction)
                });
            }
            // A tunnel: the MSS clamped (incoming, outgoing).
            out.push(HookSpec {
                mss: Some(MSS),
                ..HookSpec::new(direction)
            });
        }
        for limit in [500, 1346, 1446] {
            out.push(HookSpec {
                frag: Some(limit),
                ..HookSpec::new(Direction::Egress)
            });
            // The outgoing frames of a tunnel: split, the MSS clamped.
            out.push(HookSpec {
                mss: Some(MSS),
                frag: Some(limit),
                ..HookSpec::new(Direction::Egress)
            });
            out.push(HookSpec {
                vlan: vec![(30, TcAction::Translate(130)), (40, TcAction::Drop)],
                frag: Some(limit),
                ..HookSpec::new(Direction::Egress)
            });
            // A tunnel to a site whose switch sees a mapped VLAN twice.
            out.push(HookSpec {
                dhcp: dhcp(),
                mss: Some(MSS),
                frag: Some(limit),
                ..HookSpec::new(Direction::Egress)
            });
            // A tunnel of a group (split horizon), the same.
            out.push(HookSpec {
                split: split(false),
                dhcp: dhcp(),
                mss: Some(MSS),
                frag: Some(limit),
                ..HookSpec::new(Direction::Egress)
            });
        }
        // The split horizon alone: a small group, many sources and ranges.
        for many in [false, true] {
            out.push(HookSpec {
                split: split(many),
                ..HookSpec::new(Direction::Egress)
            });
        }
        // Broadcast limits alone: few, many.
        for many in [false, true] {
            out.push(HookSpec {
                storm: Some(storm(many)),
                ..HookSpec::new(Direction::Egress)
            });
        }
        // Classes in the shaper alone: few, many.
        for many in [false, true] {
            out.push(HookSpec {
                prio: prio(many),
                ..HookSpec::new(Direction::Egress)
            });
        }
        // The outgoing frames of a trunk port in such a switch.
        for vlan in [vec![(30, TcAction::Translate(130))], many] {
            out.push(HookSpec {
                vlan,
                dhcp: dhcp(),
                ..HookSpec::new(Direction::Egress)
            });
        }
        // The hash of the flows, alone and with every other block of a
        // tunnel not through NAT (the outgoing program of every such
        // tunnel), the pacer too where the kernel takes its maps.
        out.push(HookSpec {
            flow_hash: true,
            ..HookSpec::new(Direction::Egress)
        });
        out.push(HookSpec {
            split: split(true),
            dhcp: dhcp(),
            mss: Some(MSS),
            flow_hash: true,
            frag: Some(1446),
            storm: Some(storm(true)),
            prio: prio(true),
            ..HookSpec::new(Direction::Egress)
        });
        // A tunnel through NAT: alone, and with every other block of a
        // tunnel.
        out.push(HookSpec {
            nat: Some(51822),
            ..HookSpec::new(Direction::Egress)
        });
        out.push(HookSpec {
            split: split(true),
            dhcp: dhcp(),
            mss: Some(MSS),
            nat: Some(51822),
            frag: Some(1446),
            storm: Some(storm(true)),
            prio: prio(true),
            ..HookSpec::new(Direction::Egress)
        });
        // A tunnel that splits through the detour: alone (the smallest
        // limit, without IPv6, and that of a path of 1500 through
        // WireGuard), counted, and with every other block of a tunnel.
        let detour = Some(super::super::hook::Detour { to: 90, back: 91 });
        for limit in [500, 1386] {
            out.push(HookSpec {
                frag: Some(limit),
                detour,
                count: true,
                ..HookSpec::new(Direction::Egress)
            });
        }
        out.push(HookSpec {
            split: split(true),
            dhcp: dhcp(),
            mss: Some(MSS),
            nat: Some(51822),
            frag: Some(1386),
            detour,
            storm: Some(storm(true)),
            prio: prio(true),
            pacer: true,
            count: true,
            ..HookSpec::new(Direction::Egress)
        });
        // An uplink: with and without Ethernet, one or several tunnel
        // ports; tunnel packets over IPv4, and over IPv6 too.
        for l3 in [false, true] {
            for many in [false, true] {
                for v6 in [false, true] {
                    let learning = || {
                        Some(Learn {
                            v6,
                            ..learn(l3, many)
                        })
                    };
                    let packets = || {
                        Some(TunnelPackets {
                            v6,
                            ..rehash(l3, many)
                        })
                    };
                    out.push(HookSpec {
                        learn: learning(),
                        ..HookSpec::new(Direction::Ingress)
                    });
                    // With RPS on the tunnels: alone, and after learning.
                    out.push(HookSpec {
                        rehash: packets(),
                        ..HookSpec::new(Direction::Ingress)
                    });
                    out.push(HookSpec {
                        learn: learning(),
                        rehash: packets(),
                        ..HookSpec::new(Direction::Ingress)
                    });
                    // ECN into the tagged frames: alone (every uplink of a
                    // box with tunnels), and after the others.
                    out.push(HookSpec {
                        ecn: packets(),
                        ..HookSpec::new(Direction::Ingress)
                    });
                    out.push(HookSpec {
                        learn: learning(),
                        rehash: packets(),
                        ecn: packets(),
                        ..HookSpec::new(Direction::Ingress)
                    });
                    // The WireGuard lanes: a lane server, a lane client,
                    // both, alone and before the others.
                    for lanes in crate::sys::lanes::tests::uplinks(l3, v6, many) {
                        out.push(HookSpec {
                            lanes: Some(lanes.clone()),
                            ..HookSpec::new(Direction::Egress)
                        });
                        out.push(HookSpec {
                            lanes: Some(lanes.clone()),
                            ..HookSpec::new(Direction::Ingress)
                        });
                        out.push(HookSpec {
                            lanes: Some(lanes),
                            learn: learning(),
                            rehash: packets(),
                            ecn: packets(),
                            ..HookSpec::new(Direction::Ingress)
                        });
                    }
                }
            }
        }
        // The steering of a network's WireGuard device (one tunnel with
        // two lanes, three tunnels with up to four), a lane device.
        for many in [false, true] {
            out.push(HookSpec {
                steer: Some(crate::sys::lanes::tests::steer(many)),
                ..HookSpec::new(Direction::Egress)
            });
        }
        // The same with a stripe of its own (an experiment).
        let mut striped = crate::sys::lanes::tests::steer(true);
        for p in &mut striped.peers {
            p.stripe = 4;
        }
        out.push(HookSpec {
            steer: Some(striped),
            ..HookSpec::new(Direction::Egress)
        });
        out.push(HookSpec {
            to_base: Some(7),
            ..HookSpec::new(Direction::Ingress)
        });
        // The resequencing of striped lanes (an experiment): the stamps of
        // the steering (one tunnel, three with a stripe), the receive of a
        // network's device or lane device with the device of the hold and
        // without (it only clears the stamps).
        let mut stamped = crate::sys::lanes::tests::steer(true);
        stamped.stamp = true;
        out.push(HookSpec {
            steer: Some(stamped.clone()),
            ..HookSpec::new(Direction::Egress)
        });
        for p in &mut stamped.peers {
            p.stripe = 2;
        }
        out.push(HookSpec {
            steer: Some(stamped),
            ..HookSpec::new(Direction::Egress)
        });
        for hold in [Some(9), None] {
            out.push(HookSpec {
                reseq: Some(crate::sys::hook::Reseq {
                    port: 51829,
                    base: 7,
                    delay_ns: 12_000_000,
                    hold,
                }),
                ..HookSpec::new(Direction::Ingress)
            });
        }
        // The legs' packets without the MPTCP option: alone (a lane
        // device), before the redirect of one, before the steering and the
        // compression (a network's device); to one peer, to the most.
        let hdr = |n: u8| {
            Some(crate::sys::hook::Headers {
                l3: true,
                own: std::net::Ipv4Addr::new(247, 128, 0, 1),
                peers: (0..n)
                    .map(|i| (std::net::Ipv4Addr::new(247, 128, 1, i), i))
                    .collect(),
            })
        };
        for n in [1, 127] {
            for direction in [Direction::Ingress, Direction::Egress] {
                out.push(HookSpec {
                    headers: hdr(n),
                    count: true,
                    ..HookSpec::new(direction)
                });
            }
            out.push(HookSpec {
                headers: hdr(n),
                to_base: Some(7),
                to_base_keep: Some((51824, 51827)),
                ..HookSpec::new(Direction::Ingress)
            });
        }
        // The compression of the VXLAN packets between the WireGuard
        // devices: outgoing on a lane device (one peer, many), on a
        // network's device after the steering (also striped and stamped);
        // incoming alone and before the resequencing.
        let comp = |n: u8| {
            Some(crate::sys::hook::Compress {
                l3: true,
                port: 51824,
                peers: (0..n)
                    .map(|i| {
                        (
                            std::net::Ipv4Addr::new(247, 128, 1, 200 + i),
                            51824 + u16::from(i),
                        )
                    })
                    .collect(),
                table: Vec::new(),
            })
        };
        for n in [1, 40] {
            out.push(HookSpec {
                compress: comp(n),
                ..HookSpec::new(Direction::Egress)
            });
        }
        let mut stamped = crate::sys::lanes::tests::steer(true);
        out.push(HookSpec {
            steer: Some(stamped.clone()),
            compress: comp(3),
            ..HookSpec::new(Direction::Egress)
        });
        stamped.stamp = true;
        for p in &mut stamped.peers {
            p.stripe = 2;
        }
        out.push(HookSpec {
            steer: Some(stamped),
            compress: comp(3),
            ..HookSpec::new(Direction::Egress)
        });
        out.push(HookSpec {
            compress: comp(0),
            ..HookSpec::new(Direction::Ingress)
        });
        // With the table of the compression: to some peers (one of one,
        // most of many, behind the steering), from some sources (one, the
        // most), also before the resequencing.
        let tab = |n: u8, of: u8| {
            comp(n).map(|mut c| {
                c.table = (0..of.min(n))
                    .map(|i| (std::net::Ipv4Addr::new(247, 128, 1, 200 + i), i * 3))
                    .collect();
                c
            })
        };
        // With the send limit: alone (one peer, many), after the compression
        // and the steering.
        let limit = |n: u8| {
            Some(limit::Limit {
                l3: true,
                peers: (0..n)
                    .map(|i| limit::LimitPeer {
                        inner: std::net::Ipv4Addr::new(247, 128, 1, 200 + i),
                        slot: i,
                        over: if i % 2 == 0 {
                            limit::OVER_V4
                        } else {
                            limit::OVER_V6
                        },
                    })
                    .collect(),
            })
        };
        for n in [1, 40] {
            out.push(HookSpec {
                limit: limit(n),
                ..HookSpec::new(Direction::Egress)
            });
        }
        out.push(HookSpec {
            steer: Some(crate::sys::lanes::tests::steer(true)),
            compress: tab(3, 3),
            limit: limit(3),
            count: true,
            ..HookSpec::new(Direction::Egress)
        });
        for (n, of) in [(1, 1), (40, 30)] {
            out.push(HookSpec {
                compress: tab(n, of),
                ..HookSpec::new(Direction::Egress)
            });
        }
        out.push(HookSpec {
            steer: Some(crate::sys::lanes::tests::steer(true)),
            compress: tab(3, 2),
            ..HookSpec::new(Direction::Egress)
        });
        out.push(HookSpec {
            headers: hdr(3),
            steer: Some(crate::sys::lanes::tests::steer(true)),
            compress: tab(3, 2),
            ..HookSpec::new(Direction::Egress)
        });
        out.push(HookSpec {
            headers: hdr(3),
            compress: tab(0, 1),
            ..HookSpec::new(Direction::Ingress)
        });
        for of in [1, 128] {
            out.push(HookSpec {
                compress: tab(0, of).map(|mut c| {
                    c.table = (0..of)
                        .map(|i| (std::net::Ipv4Addr::new(247, 128, 1, i), i))
                        .collect();
                    c
                }),
                ..HookSpec::new(Direction::Ingress)
            });
        }
        out.push(HookSpec {
            reseq: Some(crate::sys::hook::Reseq {
                port: 51829,
                base: 7,
                delay_ns: 12_000_000,
                hold: Some(9),
            }),
            compress: tab(0, 1).map(|mut c| {
                c.table = vec![(std::net::Ipv4Addr::new(247, 128, 1, 9), 5)];
                c
            }),
            ..HookSpec::new(Direction::Ingress)
        });
        for hold in [Some(9), None] {
            out.push(HookSpec {
                reseq: Some(crate::sys::hook::Reseq {
                    port: 51829,
                    base: 7,
                    delay_ns: 12_000_000,
                    hold,
                }),
                compress: comp(0),
                ..HookSpec::new(Direction::Ingress)
            });
        }
        // The local breakouts: a trunk port (incoming: after its VLAN
        // rules; with a few exceptions and with the most), a tunnel (in,
        // out), a trunk port (out: one router and many), the port of a
        // router.
        for except in [2, crate::breakout::MAX_EXCEPT as u32] {
            out.push(HookSpec {
                vlan: vec![(130, TcAction::Translate(30)), (30, TcAction::Drop)],
                breakout: trunk_in(except),
                ..HookSpec::new(Direction::Ingress)
            });
        }
        out.push(HookSpec {
            mss: Some(MSS),
            breakout: BreakoutHook {
                learn6: trunk_in(0).learn6,
                ..BreakoutHook::default()
            },
            ..HookSpec::new(Direction::Ingress)
        });
        out.push(HookSpec {
            split: split(false),
            dhcp: dhcp(),
            mss: Some(MSS),
            nat: Some(51822),
            frag: Some(1446),
            storm: Some(storm(false)),
            prio: prio(false),
            breakout: tunnel_out(),
            ..HookSpec::new(Direction::Egress)
        });
        for macs in [1, 6] {
            out.push(HookSpec {
                vlan: vec![(30, TcAction::Translate(130))],
                dhcp: dhcp(),
                breakout: trunk_out(macs),
                ..HookSpec::new(Direction::Egress)
            });
        }
        for upnp in [false, true] {
            out.push(HookSpec {
                breakout: to_router(upnp),
                ..HookSpec::new(Direction::Egress)
            });
        }
        // The breakout check: the gateways learned on a trunk port (every
        // VLAN but 40: IPv4 and IPv6, with UPnP, IPv4 only, IPv6 only),
        // with its devices; the answers caught on the way out of one (from
        // one tunnel, from three; alone, with the drops of the breakouts and
        // what else a trunk port has, with the blocks of a tunnel after it).
        let mut checked = trunk_in(2);
        for d in &mut checked.divert {
            d.check = d.vlan.vid != 40;
        }
        out.push(HookSpec {
            vlan: vec![(130, TcAction::Translate(30)), (30, TcAction::Drop)],
            breakout: checked,
            neigh: Some(Neigh {
                untagged_vid: Some(30),
                claims: None,
            }),
            ..HookSpec::new(Direction::Ingress)
        });
        out.push(HookSpec {
            breakout: BreakoutHook {
                catch: vec![40],
                ..BreakoutHook::default()
            },
            ..HookSpec::new(Direction::Egress)
        });
        out.push(HookSpec {
            vlan: vec![(30, TcAction::Translate(130))],
            dhcp: dhcp(),
            breakout: BreakoutHook {
                catch: vec![40, 41, 45],
                ..trunk_out(6)
            },
            ..HookSpec::new(Direction::Egress)
        });
        out.push(HookSpec {
            split: split(false),
            dhcp: dhcp(),
            mss: Some(MSS),
            frag: Some(1446),
            storm: Some(storm(false)),
            prio: prio(false),
            breakout: BreakoutHook {
                catch: vec![40],
                ..trunk_out(2)
            },
            ..HookSpec::new(Direction::Egress)
        });
        // Every block (also those of other interfaces and directions).
        let mut every = trunk_in(16);
        let BreakoutHook {
            router_macs,
            from_ports,
            ssdp_from_trunks,
            ..
        } = tunnel_out();
        let out_of_trunk = trunk_out(2);
        every.router_macs = router_macs;
        every.from_ports = from_ports;
        every.ssdp_from_trunks = ssdp_from_trunks;
        every.ssdp_replies = out_of_trunk.ssdp_replies;
        every.inner = out_of_trunk.inner;
        every.port_filter = out_of_trunk.port_filter;
        every.to_port = to_router(true).to_port;
        out.push(HookSpec {
            vlan: vec![(30, TcAction::Translate(130)), (40, TcAction::Drop)],
            split: split(true),
            dhcp: dhcp(),
            mss: Some(MSS),
            rehash: Some(rehash(false, true)),
            ecn: Some(TunnelPackets {
                v6: true,
                ..rehash(false, true)
            }),
            frag: Some(1446),
            storm: Some(storm(false)),
            prio: prio(false),
            breakout: every,
            ..HookSpec::new(Direction::Egress)
        });
        // The measuring of the pacer: alone, after the MSS (every tunnel,
        // both ways), after every other block of a tunnel (incoming: the
        // routers of a breakout, learning the devices). Only on a tunnel, as
        // the daemon has it: not with the blocks of every interface at once
        // (above).
        for direction in [Direction::Ingress, Direction::Egress] {
            out.push(HookSpec {
                pacer: true,
                ..HookSpec::new(direction)
            });
            out.push(HookSpec {
                mss: Some(MSS),
                pacer: true,
                ..HookSpec::new(direction)
            });
        }
        out.push(HookSpec {
            mss: Some(MSS),
            breakout: BreakoutHook {
                learn6: trunk_in(0).learn6,
                ..BreakoutHook::default()
            },
            neigh: Some(Neigh {
                untagged_vid: None,
                claims: None,
            }),
            pacer: true,
            ..HookSpec::new(Direction::Ingress)
        });
        out.push(HookSpec {
            split: split(true),
            dhcp: dhcp(),
            mss: Some(MSS),
            nat: Some(51822),
            frag: Some(1446),
            storm: Some(storm(true)),
            prio: prio(true),
            breakout: tunnel_out(),
            pacer: true,
            ..HookSpec::new(Direction::Egress)
        });
        // The hold of the ACKs (an experiment): with the blocks of a
        // tunnel's programs both ways (incoming the VLAN rules and the
        // blocks after the pacer's, before its end), without and with
        // lanes.
        let hold = AckHold {
            ifindex: 9,
            target_ns: 45_000_000,
            window_ns: 3_000_000_000,
        };
        for pacer_lanes in [None, Some(PACER_LANES)] {
            out.push(HookSpec {
                vlan: vec![(30, TcAction::Translate(130)), (40, TcAction::Drop)],
                mss: Some(MSS),
                breakout: BreakoutHook {
                    learn6: trunk_in(0).learn6,
                    ..BreakoutHook::default()
                },
                neigh: Some(Neigh {
                    untagged_vid: None,
                    claims: None,
                }),
                pacer: true,
                pacer_lanes,
                pacer_hold: Some(hold),
                ..HookSpec::new(Direction::Ingress)
            });
            out.push(HookSpec {
                mss: Some(MSS),
                flow_hash: true,
                pacer: true,
                pacer_lanes,
                pacer_hold: Some(hold),
                ..HookSpec::new(Direction::Egress)
            });
        }
        // The tag for untagged fragments: alone, and with all a trunk port
        // has.
        out.push(HookSpec {
            tag_fragments: Some(30),
            ..HookSpec::new(Direction::Ingress)
        });
        out.push(HookSpec {
            vlan: vec![(130, TcAction::Translate(30)), (30, TcAction::Drop)],
            breakout: trunk_in(2),
            neigh: Some(Neigh {
                untagged_vid: Some(30),
                claims: Some(Claims {
                    bridge: 7,
                    trunk: true,
                }),
            }),
            tag_fragments: Some(30),
            ..HookSpec::new(Direction::Ingress)
        });
        // Learning the devices: alone (a trunk port without a PVID, a
        // tunnel), after the VLAN rules and the breakouts of a trunk port
        // (its PVID 30), after the MSS and the routers of a tunnel.
        out.push(HookSpec {
            neigh: Some(Neigh {
                untagged_vid: None,
                claims: None,
            }),
            ..HookSpec::new(Direction::Ingress)
        });
        out.push(HookSpec {
            vlan: vec![(130, TcAction::Translate(30)), (30, TcAction::Drop)],
            breakout: trunk_in(2),
            neigh: Some(Neigh {
                untagged_vid: Some(30),
                claims: None,
            }),
            ..HookSpec::new(Direction::Ingress)
        });
        out.push(HookSpec {
            mss: Some(MSS),
            breakout: BreakoutHook {
                learn6: trunk_in(0).learn6,
                ..BreakoutHook::default()
            },
            neigh: Some(Neigh {
                untagged_vid: None,
                claims: None,
            }),
            ..HookSpec::new(Direction::Ingress)
        });
        // The same with the spanning trees compared: a tunnel, a trunk port.
        for untagged_vid in [None, Some(30)] {
            out.push(HookSpec {
                neigh: Some(Neigh {
                    untagged_vid,
                    claims: Some(Claims {
                        bridge: 0x9000_0007,
                        trunk: untagged_vid.is_some(),
                    }),
                }),
                ..HookSpec::new(Direction::Ingress)
            });
        }
        // The lane relay's interception: B1 first in a tunnel's outgoing
        // program (a peer whose key is above 2^31, one trunk port or three
        // and a list of ports, with the blocks of a tunnel), B2 first in
        // its incoming one.
        let divert = |peer: [u8; 4], trunks: Vec<u32>, ports: Option<Vec<u16>>| {
            Some(relay_hook::RelayHook::Divert(relay_hook::RelayDivert {
                net: 3,
                peer: peer.into(),
                trunks,
                ports,
            }))
        };
        out.push(HookSpec {
            relay: divert([240, 1, 2, 3], vec![4], None),
            mss: Some(MSS),
            flow_hash: true,
            pacer: true,
            pacer_lanes: Some(PACER_LANES),
            ..HookSpec::new(Direction::Egress)
        });
        out.push(HookSpec {
            relay: divert([240, 1, 2, 200], vec![4, 9, 12], Some(vec![22, 443, 8080])),
            split: split(true),
            mss: Some(MSS),
            nat: Some(51822),
            frag: Some(1446),
            storm: Some(storm(true)),
            prio: prio(true),
            breakout: tunnel_out(),
            pacer: true,
            ..HookSpec::new(Direction::Egress)
        });
        out.push(HookSpec {
            relay: divert([240, 1, 2, 3], Vec::new(), None),
            flow_hash: true,
            ..HookSpec::new(Direction::Egress)
        });
        out.push(HookSpec {
            relay: Some(relay_hook::RelayHook::Skip),
            vlan: vec![(30, TcAction::Translate(130)), (40, TcAction::Drop)],
            mss: Some(MSS),
            neigh: Some(Neigh {
                untagged_vid: None,
                claims: None,
            }),
            pacer: true,
            pacer_lanes: Some(PACER_LANES),
            ..HookSpec::new(Direction::Ingress)
        });
        // The bundling: on a WireGuard device alone and with the steering
        // and the compression, one peer and several, with the timer and
        // without; the other side; a tunnel whose packets are cut later.
        let bundle = |n: u8, hold: bool| {
            Some(crate::sys::hook::Bundle {
                l3: true,
                peers: (0..n)
                    .map(|k| crate::sys::hook::BundlePeer {
                        inner: [10, 99, 0, 2 + k].into(),
                        port: 51823,
                        // (Of three, one with smaller packets for the
                        // pieces.)
                        whole: 1440 - 16 * u16::from(k / 2),
                        room: 1440 - 16 * u16::from(k),
                    })
                    .collect(),
                hold: hold.then_some(crate::sys::hook::BundleHold {
                    to: 92,
                    ns: bundle::HOLD_NS,
                }),
            })
        };
        let carried: Vec<HookSpec> = out
            .iter()
            .filter(|s| s.compress.is_some())
            .cloned()
            .collect();
        for spec in carried {
            for (n, hold) in [(1, true), (3, true), (3, false)] {
                if spec.direction == Direction::Egress || hold {
                    out.push(HookSpec {
                        bundle: bundle(n, hold && spec.direction == Direction::Egress),
                        ..spec.clone()
                    });
                }
            }
        }
        // What a box of this version has on a WireGuard device: the bundling
        // and the legs' packets without the MPTCP option in one program,
        // with the steering and the compression, and before the redirect of
        // a lane device.
        let both: Vec<HookSpec> = out.iter().filter(|s| s.bundle.is_some()).cloned().collect();
        for spec in both {
            for n in [1, 3] {
                out.push(HookSpec {
                    headers: hdr(n),
                    ..spec.clone()
                });
            }
        }
        for keep in [None, Some((51824, 51827))] {
            out.push(HookSpec {
                headers: hdr(3),
                to_base: Some(7),
                to_base_keep: keep,
                bundle: bundle(2, false),
                ..HookSpec::new(Direction::Ingress)
            });
        }
        // A lane device that hands on to the network's device puts the
        // bundles of its lane together first.
        for keep in [None, Some((47000, 47007))] {
            out.push(HookSpec {
                to_base: Some(7),
                to_base_keep: keep,
                bundle: bundle(2, false),
                ..HookSpec::new(Direction::Ingress)
            });
        }
        // With the send limit too, every part to the same peers: what a box
        // with one has on a network's device and on a lane device; and each
        // of the two without the other.
        for n in [1, 3, 16] {
            let lane = together(n, true, true, true);
            out.push(HookSpec {
                steer: Some(crate::sys::lanes::tests::steer(n > 1)),
                ..lane.clone()
            });
            out.push(lane);
            out.push(together(n, false, true, true));
            out.push(together(n, true, false, true));
        }
        for direction in [Direction::Egress, Direction::Ingress] {
            out.push(HookSpec {
                bundle: bundle(2, direction == Direction::Egress)
                    .map(|b| crate::sys::hook::Bundle { l3: false, ..b }),
                ..HookSpec::new(direction)
            });
        }
        out.push(HookSpec {
            frag: Some(1386),
            whole: true,
            detour: Some(crate::sys::hook::Detour { to: 90, back: 91 }),
            cut_later: true,
            mss: Some(MSS),
            pacer: true,
            flow_hash: true,
            ..HookSpec::new(Direction::Egress)
        });
        // Those that split or drop for the VLAN rules, counting as the
        // programs of the daemon do.
        let counting: Vec<HookSpec> = out
            .iter()
            .map(|spec| HookSpec {
                count: true,
                ..spec.clone()
            })
            .filter(counts)
            .collect();
        out.extend(counting);
        out
    }

    /// The way out of a lane device with `n` peers that take all of it: the
    /// compression with its table, the legs' packets without the MPTCP
    /// option, the bundling, a send limit each; each of the first 22 over a
    /// path of another size.
    fn together(n: u8, headers: bool, cut: bool, limited: bool) -> HookSpec {
        let inner = |i: u8| std::net::Ipv4Addr::new(247, 128, 1, 100 + i);
        HookSpec {
            headers: headers.then(|| crate::sys::hook::Headers {
                l3: true,
                own: std::net::Ipv4Addr::new(247, 128, 0, 1),
                peers: (0..n).map(|i| (inner(i), i)).collect(),
            }),
            compress: Some(crate::sys::hook::Compress {
                l3: true,
                port: 51824,
                peers: (0..n).map(|i| (inner(i), 51824 + u16::from(i))).collect(),
                table: (0..n).map(|i| (inner(i), i)).collect(),
            }),
            bundle: cut.then(|| crate::sys::hook::Bundle {
                l3: true,
                peers: (0..n)
                    .map(|i| crate::sys::hook::BundlePeer {
                        inner: inner(i),
                        port: 51823,
                        whole: 1440 - 16 * u16::from(i % 22),
                        room: 1440 - 16 * u16::from(i % 22) - 48 * u16::from(i % 3),
                    })
                    .collect(),
                hold: Some(crate::sys::hook::BundleHold {
                    to: 92,
                    ns: bundle::HOLD_NS,
                }),
            }),
            limit: limited.then(|| limit::Limit {
                l3: true,
                peers: (0..n)
                    .map(|i| limit::LimitPeer {
                        inner: inner(i),
                        slot: i,
                        over: [limit::OVER_V4, limit::OVER_V6][usize::from(i % 2)],
                    })
                    .collect(),
            }),
            count: true,
            ..HookSpec::new(Direction::Egress)
        }
    }

    /// The way out of a network's device with `n` tunnels of `lanes` lanes
    /// each and all that goes out with them in one program: the steering, the
    /// compression with its table, the legs' packets without the MPTCP option
    /// (`headers`), the bundling, a send limit for as many as have one.
    fn many_tunnels(n: usize, lanes: u8, access: Access, headers: bool) -> HookSpec {
        use crate::sys::hook::{
            Bundle, BundleHold, BundlePeer, Compress, Headers, Steer, SteerPeer,
        };
        let own = std::net::Ipv4Addr::new(247, 128, 0, 1);
        let n = u8::try_from(n).unwrap();
        let inner = |i: u8| std::net::Ipv4Addr::new(247, 128, 1 + i / 100, 1 + i % 100);
        let numbered = || (0..n).map(|i| (inner(i), i)).collect();
        HookSpec {
            access,
            count: true,
            steer: Some(Steer {
                port: 51824,
                peers: (0..n)
                    .map(|i| SteerPeer {
                        inner: inner(i),
                        lanes: (1..lanes).map(|l| (l, 1000 + u32::from(l))).collect(),
                        first: 0,
                        stripe: 0,
                    })
                    .collect(),
                stamp: false,
            }),
            compress: Some(Compress {
                l3: true,
                port: 51824,
                peers: (0..n).map(|i| (inner(i), 51824)).collect(),
                table: numbered(),
            }),
            headers: headers.then(|| Headers {
                l3: true,
                own,
                peers: numbered(),
            }),
            bundle: Some(Bundle {
                l3: true,
                peers: (0..n)
                    .map(|i| BundlePeer {
                        inner: inner(i),
                        port: 51823,
                        whole: 1440,
                        room: 1392,
                    })
                    .collect(),
                hold: Some(BundleHold {
                    to: 92,
                    ns: bundle::HOLD_NS,
                }),
            }),
            limit: Some(limit::Limit {
                l3: true,
                peers: (0..n.min(u8::try_from(limit::SLOTS).unwrap()))
                    .map(|i| limit::LimitPeer {
                        inner: inner(i),
                        slot: i,
                        over: limit::OVER_V4,
                    })
                    .collect(),
            }),
            ..HookSpec::new(Direction::Egress)
        }
    }

    /// The way in of a trunk port with `vlans` VLANs that break out, each with
    /// the most exceptions.
    fn many_breakouts(vlans: u16, access: Access) -> HookSpec {
        let (keep4, keep6) = keep(crate::breakout::MAX_EXCEPT as u32);
        let divert: Vec<Divert> = (0..vlans)
            .map(|k| Divert {
                vlan: BreakoutVlan {
                    vid: 10 + k,
                    id: k + 1,
                },
                mac: [2, 0, 0, 0, 0xb0, u8::try_from(k).unwrap()],
                keep4: Some(keep4.clone()),
                keep6: Some(keep6.clone()),
                upnp: true,
                natpmp: true,
                router_addr: false,
                check: false,
            })
            .collect();
        HookSpec {
            vlan: vec![(130, TcAction::Translate(30)), (30, TcAction::Drop)],
            breakout: BreakoutHook {
                untagged_vid: Some(10),
                learn6: divert.iter().map(|d| d.vlan).collect(),
                divert,
                ..BreakoutHook::default()
            },
            access,
            ..HookSpec::new(Direction::Ingress)
        }
    }

    /// Every program of [`specs`] with its name, the counter of a speed
    /// test ([`crate::sys::speed`]; a magic above 2^31 too), and the marker
    /// and the DHCP watch of the switch check
    /// ([`crate::sys::switch_check`]; bytes above 2^31, all VLANs one way
    /// or another, requests or not): the rules of the module doc hold for
    /// all of them, in both variants ([`Access`]: the direct one named so).
    fn programs() -> Vec<(String, Vec<Insn>)> {
        use crate::sys::switch_check::{WatchSpec, marker_program, watch_program};
        let mut out: Vec<(String, Vec<Insn>)> = specs()
            .into_iter()
            .flat_map(|spec| {
                Access::ALL.map(|access| {
                    let spec = HookSpec {
                        access,
                        ..spec.clone()
                    };
                    let what = match access {
                        Access::Helper => spec.name(),
                        Access::Direct => format!("{} (direct)", spec.name()),
                    };
                    (what, program(&spec))
                })
            })
            .collect();
        for magic in [[1, 2, 3, 4], [0xde, 0xad, 0xbe, 0xef]] {
            out.push((
                format!("speed {magic:02x?}"),
                crate::sys::speed::program(magic).unwrap(),
            ));
        }
        let mut head: Vec<u8> = (0xe0..0xe0 + 27).collect();
        head[12..14].copy_from_slice(&[0x88, 0xb5]);
        for (vid, len) in [(30, 27), (4094, 32), (1, 14), (2, 15)] {
            let mut head = head.clone();
            head.resize(len, 0xff);
            out.push((
                format!("marker {vid} {len}"),
                marker_program(vid, &head).unwrap(),
            ));
        }
        let vlans = [
            vec![Some(130)],
            vec![None],
            vec![None, Some(30)],
            vec![Some(1), Some(30), Some(4094)],
        ];
        for vlans in vlans {
            for requests in [false, true] {
                let spec = WatchSpec {
                    vlans: vlans.iter().copied().collect(),
                    requests,
                };
                out.push((format!("watch {spec:?}"), watch_program(&spec).unwrap()));
            }
        }
        out
    }

    /// Where the jump at `at` leads (`None`: no jump).
    fn jump(insns: &[Insn], at: usize) -> Option<usize> {
        let insn = insns[at];
        let op = insn.code & 0xf0;
        let jumps =
            insn.code & 0x07 == JMP32 || (insn.code & 0x07 == JMP && ![CALL, EXIT].contains(&op));
        jumps.then(|| at + 1 + usize::try_from(insn.off).expect("no jump goes back"))
    }

    /// The widest jump of a program: over how many instructions once the
    /// kernel has put in as many of its own as it can ([`grown`]), and where.
    fn widest(insns: &[Insn]) -> (usize, usize) {
        let grown = grown(insns);
        (0..insns.len())
            .filter_map(|at| jump(insns, at).map(|to| (grown[to] - grown[at + 1], at)))
            .max()
            .unwrap_or_default()
    }

    /// What a program does, however its jumps get to their places: every
    /// instruction but the `ja`s, which of them comes next, and which one
    /// where it jumps.
    fn ways(insns: &[Insn]) -> Vec<(Insn, usize, Option<usize>)> {
        let ja = |at: usize| insns.get(at).is_some_and(|i| i.code == JMP | JA);
        let mut before = vec![0];
        for at in 0..insns.len() {
            before.push(before[at] + usize::from(!ja(at)));
        }
        let lands = |mut at: usize| {
            while ja(at) {
                at = jump(insns, at).unwrap();
            }
            before[at]
        };
        (0..insns.len())
            .filter(|at| !ja(*at))
            .map(|at| {
                let to = jump(insns, at).map(lands);
                let off = if to.is_some() { 0 } else { insns[at].off };
                (Insn { off, ..insns[at] }, lands(at + 1), to)
            })
            .collect()
    }

    /// The return values the program sets (`mov r0, imm`).
    fn returns(insns: &[Insn]) -> Vec<i32> {
        insns
            .iter()
            .filter(|i| i.code == ALU64 | MOV | K && i.regs & 0x0f == R0)
            .map(|i| i.imm)
            .collect()
    }

    /// FNV-1a over the names and the code of every program of
    /// [`programs`] whose spec has no lane relay, no breakout check, no
    /// compression, no bundling, no detour, no send limit, no tag for
    /// fragments and no spanning tree, with their number and that of their
    /// instructions.
    fn relay_off_digest() -> (u32, usize, usize) {
        let mut h: u32 = 0x811c_9dc5;
        let mut eat = |b: u8| {
            h ^= u32::from(b);
            h = h.wrapping_mul(0x0100_0193);
        };
        let all: Vec<(String, Vec<Insn>)> = programs()
            .into_iter()
            .filter(|(name, _)| {
                !name.split(' ').any(|t| {
                    t == "relay"
                        || t.starts_with("relay=")
                        || t == "bocatch"
                        || t.starts_with("bocheck=")
                        || t.starts_with("comp=")
                        || t == "decomp"
                        || t.starts_with("bundle=")
                        || t == "unbundle"
                        || t == "detour"
                        || t.starts_with("hdr=")
                        || t.starts_with("limit=")
                        || t.starts_with("fragtag=")
                        || t == "stp"
                })
            })
            .collect();
        let mut insns = 0;
        for (name, code) in &all {
            name.bytes().for_each(&mut eat);
            eat(0);
            for insn in code {
                insn.bytes().into_iter().for_each(&mut eat);
            }
            insns += code.len();
        }
        (h, all.len(), insns)
    }

    /// Without the lane relay (its switch unset) every program is that of
    /// test13 (commit d3e0d6b) byte for byte: the same names, the same
    /// code, as a digest of them all. (A change of code outside the relay
    /// changes it on purpose; then this is its new one: since the pacer
    /// with lanes reads a connection's lane from the steering's pin at
    /// every frame, [`crate::sys::pace`], 16 instructions fewer; since a
    /// frame that is no TCP by its first bytes passes no gate of the
    /// pacer, [`crate::sys::pace::not_tcp`], 770 more; since a lane's mark
    /// changes the UDP checksum once for both its fields,
    /// [`crate::sys::lanes`], 448 more and one call of the kernel fewer;
    /// since a pure ACK reads no pin, 10 more; since the pacer keeps its
    /// scratch in the value of its counters, [`crate::sys::pace::scr`],
    /// 182 more; since the split tells a frame whose checksum is still to
    /// be computed by the kernel's own state, [`crate::sys::frag`], 2 960
    /// fewer; since the split cuts a packet into as many parts as it needs,
    /// up to the largest IPv4 packet, [`crate::sys::frag`], 330 380 more;
    /// since the lanes take the fragments of a packet, both the steering
    /// and the mux of the lane server, [`crate::sys::lanes`], 10 560 more;
    /// since only the departure times through the helper are left, which
    /// every box with Linux 5.18 or later had already, two programs and
    /// 8 518 instructions fewer, the same ones twice: those of commit
    /// 7d2033c2 with the helper give the digest of that change alone;
    /// since the steering has weights for 16 lanes, a mask of those that
    /// take no new flows, and the counts of the new flows in the weights
    /// and no longer in the pins, [`crate::sys::lanes`], 806 fewer: of 780
    /// programs the 70 with a steering changed, and no other; since the
    /// steering sends ARP round the lanes, 372 more, in the 10 of these
    /// programs that have one; since the programs of the trunk ports and
    /// tunnels count the broadcasts that come in, [`crate::sys::neigh`], six
    /// programs and 14 873 instructions more; since a window scale of 255 is
    /// read as 14, [`crate::sys::pace`], 1 092 fewer; since the IPv6 routers
    /// are learned only from valid advertisements and within the share of
    /// their VLAN, [`crate::sys::breakout_hook`], 2 550 more; since the
    /// sender of a box that asks for a device is no device,
    /// [`crate::sys::neigh`], 72 more, 3 in each of the 24 that learn; since
    /// a question in the name of a device teaches nothing,
    /// [`crate::sys::neigh`], 96 more, 4 in each of them.)
    #[test]
    fn without_the_relay_the_programs_are_those_of_test13() {
        // (Measured on test13 itself and on fab6711, the legs: the same,
        // 0x08ba_7ca6 with 667 225 instructions.)
        assert_eq!(relay_off_digest(), (0xf83d_e461, 502, 1_014_146));
    }

    /// The measuring of the pacer comes after the MSS clamping (it sees the
    /// MSS that holds) and before the hash of the source port through NAT,
    /// both ways.
    #[test]
    fn the_pacer_measures_after_the_mss_clamping_and_before_nat() {
        for direction in [Direction::Ingress, Direction::Egress] {
            let insns = program(&HookSpec {
                mss: Some(MSS),
                nat: (direction == Direction::Egress).then_some(51822),
                pacer: true,
                ..HookSpec::new(direction)
            });
            let at = |f: &dyn Fn(&Insn) -> bool| -> Vec<usize> {
                (0..insns.len()).filter(|&at| f(&insns[at])).collect()
            };
            let call = |helper: i32| at(&|i| i.code == JMP | CALL && i.imm == helper);
            // (The block of the ACKs keeps the checksum of the windows it
            // rewrites right with the same helper, after those of the MSS.)
            let clamping = program(&HookSpec {
                mss: Some(MSS),
                ..HookSpec::new(direction)
            });
            let clamps = clamping
                .iter()
                .filter(|i| i.code == JMP | CALL && i.imm == L4_CSUM_REPLACE)
                .count();
            let mss = call(L4_CSUM_REPLACE)[..clamps].to_vec();
            let gate = at(&|i| i.code == LD | IMM | Size::DW as u8 && i.imm == MAP_TUN_CTL);
            let counts = at(&|i| i.code == STX | ATOMIC | Size::DW as u8);
            assert!(!mss.is_empty() && !gate.is_empty() && !counts.is_empty());
            assert!(mss.last() < gate.first(), "{direction:?}");
            if direction == Direction::Egress {
                let nat = call(GET_HASH_RECALC);
                assert!(!nat.is_empty() && counts.last() < nat.first());
            }
        }
    }

    /// With the hold of the ACKs the programs of the pacer are others
    /// (their names say `hold`): the incoming one gives a held frame its
    /// departure time and redirects it to the device of the hold, once, at
    /// its end; the outgoing one redirects nothing. Without the pacer there
    /// is no hold.
    #[test]
    fn the_hold_redirects_the_incoming_frames_only() {
        let hold = AckHold {
            ifindex: 9,
            target_ns: 45_000_000,
            window_ns: 3_000_000_000,
        };
        for direction in [Direction::Ingress, Direction::Egress] {
            let without = HookSpec {
                mss: Some(MSS),
                pacer: true,
                ..HookSpec::new(direction)
            };
            let with = HookSpec {
                pacer_hold: Some(hold),
                ..without.clone()
            };
            assert_ne!(with.hash(), without.hash());
            assert!(with.tokens().contains("hold"), "{}", with.tokens());
            let insns = program(&with);
            let calls = |helper: i32| -> Vec<usize> {
                (0..insns.len())
                    .filter(|&at| insns[at].code == JMP | CALL && insns[at].imm == helper)
                    .collect()
            };
            let redirects = calls(REDIRECT);
            match direction {
                Direction::Ingress => {
                    assert_eq!(redirects.len(), 1);
                    let at = redirects[0];
                    assert_eq!((insns[at - 2].imm, insns[at - 1].imm), (9, 0));
                    assert_eq!(insns[at + 1].code, JMP | EXIT);
                    assert_eq!(calls(SKB_SET_TSTAMP).len(), 1);
                    assert!(calls(SKB_SET_TSTAMP)[0] < at);
                }
                Direction::Egress => assert!(redirects.is_empty()),
            }
            let unpaced = HookSpec {
                pacer: false,
                ..with.clone()
            };
            let plain = HookSpec {
                pacer: false,
                ..without.clone()
            };
            assert_eq!(unpaced.hash(), plain.hash());
        }
    }

    /// The programs of the pacer without the hold of the ACKs (the
    /// experiment off, [`crate::sys::win::HOLD_ENV`]), as a tunnel has them
    /// in each direction and variant, without and with lanes: their hashes,
    /// which name them, from their code.
    fn pacer_hashes() -> Vec<u32> {
        let lanes = PACER_LANES;
        let mut out = Vec::new();
        for direction in [Direction::Ingress, Direction::Egress] {
            for access in Access::ALL {
                for pacer_lanes in [None, Some(lanes)] {
                    let spec = HookSpec {
                        mss: Some(MSS),
                        flow_hash: direction == Direction::Egress,
                        neigh: (direction == Direction::Ingress).then_some(Neigh {
                            untagged_vid: None,
                            claims: None,
                        }),
                        pacer: true,
                        pacer_lanes,
                        access,
                        count: true,
                        ..HookSpec::new(direction)
                    };
                    out.push(spec.hash());
                }
            }
        }
        out
    }

    /// Without the hold of the ACKs the programs of the pacer are those of
    /// before it came, byte for byte: the same hashes, the same names. (A
    /// change of the pacer's code changes them on purpose; then these are
    /// its new ones: since commit e552940, the subflows of MPTCP that keep
    /// the window of their receiver, [`crate::sys::pacer::ST_MPTCP`]; the
    /// outgoing ones with lanes since they read a connection's lane from
    /// the steering's pin at every frame; all since a frame that is no TCP
    /// by its first bytes passes no gate, [`crate::sys::pace::not_tcp`];
    /// the outgoing ones with lanes since a pure ACK reads no pin; all
    /// since the scratch is in the value of the counters,
    /// [`crate::sys::pace::scr`]; the incoming ones since they count the
    /// broadcasts that come in, [`crate::sys::neigh`]; all since a window
    /// scale of 255 is read as 14, [`crate::sys::pace`]; the incoming ones
    /// since the sender of a box that asks for a device is no device, and
    /// since a question in the name of a device teaches nothing,
    /// [`crate::sys::neigh`].)
    #[test]
    fn without_the_hold_the_programs_stay_as_they_were() {
        assert_eq!(
            pacer_hashes(),
            [
                0xef58_ce6d,
                0xb228_e7fb,
                0x37f0_c2d0,
                0x9560_6a10,
                0x627c_5cf6,
                0x4671_bc98,
                0xd835_60b5,
                0x7381_967c,
            ]
        );
    }

    /// The programs of the lanes without the resequencing (the experiment
    /// off, [`crate::sys::lanes::RESEQ_ENV`]): the steering of a network's
    /// device (one tunnel, three, three with a stripe of their own) and a
    /// lane device that hands everything to it, in each variant: their
    /// hashes, from their code.
    fn lane_hashes() -> Vec<u32> {
        let mut striped = crate::sys::lanes::tests::steer(true);
        for p in &mut striped.peers {
            p.stripe = 4;
        }
        let mut out = Vec::new();
        for access in Access::ALL {
            for steer in [
                crate::sys::lanes::tests::steer(false),
                crate::sys::lanes::tests::steer(true),
                striped.clone(),
            ] {
                let spec = HookSpec {
                    steer: Some(steer),
                    access,
                    count: true,
                    ..HookSpec::new(Direction::Egress)
                };
                out.push(spec.hash());
            }
            let spec = HookSpec {
                to_base: Some(7),
                access,
                count: true,
                ..HookSpec::new(Direction::Ingress)
            };
            out.push(spec.hash());
        }
        out
    }

    /// Without the resequencing the programs of the lanes are those of
    /// before it came (with the striping of commit feaa6be), byte for
    /// byte: the same hashes, the same names. (The steering with three
    /// changes since: it takes the fragments of a packet too, it has weights
    /// for 16 lanes, with the counts of the new flows in them, and it sends
    /// ARP independently of the flow pins.)
    #[test]
    fn without_the_resequencing_the_lanes_stay_as_they_were() {
        assert_eq!(
            lane_hashes(),
            [
                0x6adc_7590,
                0xe823_f587,
                0x2fcb_1624,
                0xf7ef_f1ae,
                0x6003_baa7,
                0x79cd_5f64,
                0xaf46_9971,
                0xf7ef_f1ae,
            ]
        );
    }

    #[test]
    fn every_instruction_is_reached() {
        // The verifier refuses a program with an instruction no way leads
        // to ("unreachable insn"). The jumps go forward only, so one pass.
        for (what, insns) in programs() {
            let mut reached = vec![false; insns.len()];
            reached[0] = true;
            let mut at = 0;
            while at < insns.len() {
                let insn = insns[at];
                // The second half of a 64-bit load.
                let width = if insn.code == LD | IMM | Size::DW as u8 {
                    2
                } else {
                    1
                };
                if reached[at] {
                    let class = insn.code & 0x07;
                    let op = insn.code & 0xf0;
                    let jump = class == JMP32 || (class == JMP && op != CALL && op != EXIT);
                    if jump {
                        let target =
                            usize::try_from(i64::try_from(at).unwrap() + 1 + i64::from(insn.off))
                                .unwrap();
                        reached[target] = true;
                    }
                    let falls = !(class == JMP && (op == EXIT || op == JA));
                    if falls && at + width < insns.len() {
                        reached[at + width] = true;
                    }
                    if width == 2 {
                        reached[at + 1] = true;
                    }
                }
                at += width;
            }
            if let Some(at) = reached.iter().position(|r| !r) {
                panic!("{what}: instruction {at} is never reached");
            }
        }
    }

    #[test]
    fn programs_are_whole_and_never_say_ok() {
        for (what, insns) in programs() {
            assert_eq!(insns[0].bytes()[..2], [ALU64 | MOV | X, (R1 << 4) | R6]);
            assert_eq!(insns.last().map(|i| i.code), Some(JMP | EXIT), "{what}");
            for (at, insn) in insns.iter().enumerate() {
                let op = insn.code & 0xf0;
                if (insn.code & 0x07 == JMP && op != CALL && op != EXIT)
                    || insn.code & 0x07 == JMP32
                {
                    let target = i64::try_from(at).unwrap() + 1 + i64::from(insn.off);
                    assert!(
                        (0..i64::try_from(insns.len()).unwrap()).contains(&target),
                        "{what}: jump at {at} leaves the program"
                    );
                    // Forward only: no loops.
                    assert!(insn.off >= 0, "{what}: jump back at {at}");
                    // A comparison of 64 bits with a negative immediate
                    // (sign-extended) is one with a value of 32 bits gone
                    // wrong (those of 32 bits compare 32).
                    if insn.code & 0x07 == JMP && op != JA && insn.code & X == 0 {
                        assert!(insn.imm >= 0, "{what}: comparison at {at}");
                    }
                }
                if insn.code & 0x07 == ALU64 && [AND, OR, XOR].contains(&op) && insn.code & X == 0 {
                    assert!(insn.imm >= 0, "{what}: mask at {at}");
                }
                // No tail calls (bpf_tail_call).
                assert_ne!((insn.code, insn.imm), (JMP | CALL, 12), "{what}");
            }
            // Pass on (UNSPEC) or drop: never end the classification with
            // OK (the filters after ours would not see the frame).
            // (A lane device's program only hands every packet on to the
            // network's device: a redirect, nothing passes on.)
            let returns = returns(&insns);
            assert!(
                returns.contains(&TC_ACT_UNSPEC) || what.contains("base="),
                "{what}"
            );
            assert!(
                returns
                    .iter()
                    .all(|r| [TC_ACT_UNSPEC, TC_ACT_SHOT].contains(r)),
                "{what}: {returns:?}"
            );
        }
        // Nothing to do: pass on, no unreachable drop.
        let empty = program(&HookSpec::new(Direction::Ingress));
        assert_eq!(returns(&empty), [TC_ACT_UNSPEC]);
        assert_eq!(empty.len(), 3);
    }

    #[test]
    fn splitting_comes_first_after_the_split_horizon() {
        // Its copies run through the program again: whatever comes after it
        // acts once on every part, never twice on a copy. Only the split
        // horizon comes before (it drops a frame before it is split).
        let alone = HookSpec {
            frag: Some(1446),
            ..HookSpec::new(Direction::Egress)
        };
        let after = [
            HookSpec {
                vlan: vec![(30, TcAction::Translate(130))],
                ..alone.clone()
            },
            HookSpec {
                mss: Some(MSS),
                ..alone.clone()
            },
        ];
        // The program of the split alone, but its end, starts the other
        // (the same instructions; the jumps to the drop at the end go
        // further).
        let ops = |insns: &[Insn]| -> Vec<(u8, u8, i32)> {
            insns.iter().map(|i| (i.code, i.regs, i.imm)).collect()
        };
        let frag = program(&alone);
        let start = frag.len() - 4;
        for both in after {
            let both = program(&both);
            assert_eq!(ops(&both[..start]), ops(&frag[..start]));
            assert!(both.len() > frag.len());
        }
        // The split horizon first: its program, but its end, starts the one
        // with both.
        let horizon = HookSpec {
            split: split(false),
            ..HookSpec::new(Direction::Egress)
        };
        let first = program(&horizon);
        let start = first.len() - 4;
        let both = program(&HookSpec {
            frag: Some(1446),
            ..horizon
        });
        assert_eq!(ops(&both[..start]), ops(&first[..start]));
    }

    /// What [`stray_stores`] knows of a register: the value a map lookup
    /// returned (at that instruction) before it was compared with 0, that
    /// value where it is not 0, or anything else (also a pointer into the
    /// frame).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Ptr {
        MaybeNull(usize),
        Value,
        Other,
    }

    /// The stores to memory (ST, STX, in any mode) that go neither to the
    /// stack (r10) nor to a value of a map: through the pointer
    /// `bpf_map_lookup_elem` returned (or a copy), on the way where a
    /// comparison found it not 0. On every way through the program.
    fn stray_stores(insns: &[Insn]) -> Vec<String> {
        // The registers, then the slots of the stack that hold such a value:
        // the shared sums of the pacer ([`super::pace::S_FLY`],
        // [`super::pace::S_LFLY`]), the counters of the bundles and the
        // older piece of a set ([`bundle::S_TALLY`], [`bundle::S_OWN`]), the
        // counters of the send limit and its cell ([`limit::SPILLS`]).
        const SLOTS: [i16; 6] = [
            super::pace::S_FLY,
            super::pace::S_LFLY,
            bundle::S_TALLY,
            bundle::S_OWN,
            limit::SPILLS[0],
            limit::SPILLS[1],
        ];
        const REGS: usize = 11 + SLOTS.len();
        let slot = |off: i16| SLOTS.iter().position(|s| *s == off).map(|k| 11 + k);
        let mut states: Vec<Option<[Ptr; REGS]>> = vec![None; insns.len() + 1];
        states[0] = Some([Ptr::Other; REGS]);
        let mut out = Vec::new();
        for at in 0..insns.len() {
            let Some(mut regs) = states[at].take() else {
                continue;
            };
            let i = insns[at];
            let (dst, src) = (usize::from(i.regs & 0x0f), usize::from(i.regs >> 4));
            let (class, op) = (i.code & 0x07, i.code & 0xf0);
            let to = at + 1 + usize::try_from(i.off.max(0)).unwrap();
            // Where to go on, with the registers there.
            let next: Vec<(usize, [Ptr; REGS])> = match class {
                // The priority of the frame, into the skb (r6, from a
                // register: the classes in the shaper); its departure time
                // (the pacer of the tunnels); its mark and the words over
                // IPCB's and IP6CB's flags (the lane relay's blocks); the
                // marks of the detour in its cb (the split).
                STX if dst == usize::from(R6)
                    && [
                        SKB_PRIORITY,
                        SKB_TSTAMP,
                        SKB_MARK,
                        SKB_CB0,
                        SKB_CB1,
                        SKB_CB2,
                        SKB_CB3,
                    ]
                    .contains(&i.off) =>
                {
                    vec![(at + 1, regs)]
                }
                ST | STX => {
                    if dst != usize::from(R10) && regs[dst] != Ptr::Value {
                        out.push(format!("a store at {at} through r{dst} ({:?})", regs[dst]));
                    }
                    if dst == usize::from(R10)
                        && let Some(k) = slot(i.off)
                    {
                        regs[k] = if class == STX && i.code & 0x18 == Size::DW as u8 {
                            regs[src]
                        } else {
                            Ptr::Other
                        };
                    }
                    // (An atomic operation that gives the value before it:
                    // in its register, the exchange in r0.)
                    if i.code & 0xe0 == ATOMIC && i.imm & 1 != 0 {
                        regs[if i.imm == 1 { src } else { 0 }] = Ptr::Other;
                    }
                    vec![(at + 1, regs)]
                }
                LD => {
                    regs[dst] = Ptr::Other;
                    vec![(at + 2, regs)]
                }
                LDX => {
                    regs[dst] = match slot(i.off) {
                        Some(k) if src == usize::from(R10) => regs[k],
                        _ => Ptr::Other,
                    };
                    vec![(at + 1, regs)]
                }
                ALU | ALU64 => {
                    regs[dst] = match (class, op, i.code & X != 0) {
                        (ALU64, MOV, true) => regs[src],
                        // (A constant into a value: its bounds are the
                        // verifier's.)
                        (ALU64, ADD, false) if regs[dst] == Ptr::Value => Ptr::Value,
                        _ => Ptr::Other,
                    };
                    vec![(at + 1, regs)]
                }
                _ if op == CALL => {
                    regs[..=5].fill(Ptr::Other);
                    if i.imm == MAP_LOOKUP_ELEM {
                        regs[0] = Ptr::MaybeNull(at);
                    }
                    vec![(at + 1, regs)]
                }
                _ if op == EXIT => Vec::new(),
                _ if op == JA => vec![(to, regs)],
                _ => {
                    // A comparison of a lookup's value with 0: not 0 on one
                    // way (every copy of it), 0 on the other.
                    let mut taken = regs;
                    if let (JMP, JEQ | JNE, 0, 0, Ptr::MaybeNull(id)) =
                        (class, op, i.code & X, i.imm, regs[dst])
                    {
                        let (zero, not) = if op == JEQ {
                            (&mut taken, &mut regs)
                        } else {
                            (&mut regs, &mut taken)
                        };
                        for (z, n) in zero.iter_mut().zip(not.iter_mut()) {
                            if *n == Ptr::MaybeNull(id) {
                                *z = Ptr::Other;
                                *n = Ptr::Value;
                            }
                        }
                    }
                    vec![(at + 1, regs), (to, taken)]
                }
            };
            for (n, regs) in next {
                match &mut states[n] {
                    Some(there) => {
                        for (a, b) in there.iter_mut().zip(regs) {
                            if *a != b {
                                *a = Ptr::Other;
                            }
                        }
                    }
                    none => *none = Some(regs),
                }
            }
        }
        out
    }

    /// The bounds checks of the direct accesses ([`bounds`]) in `insns`:
    /// where they start, or what is not of their shape. The loads of `data`
    /// and `data_end` are there only.
    fn bounds_checks(insns: &[Insn]) -> Result<Vec<usize>, String> {
        let is = |at: usize, code: u8, dst: Option<u8>, src: u8, off: i16| -> Option<u8> {
            let i = insns.get(at)?;
            (i.code == code
                && dst.is_none_or(|d| i.regs & 0x0f == d)
                && i.regs >> 4 == src
                && (i.off == off || i.code & 0x07 == JMP))
                .then_some(i.regs & 0x0f)
        };
        let mut out = Vec::new();
        let mut ends = Vec::new();
        for (at, insn) in insns.iter().enumerate() {
            let data = insn.code & 0x07 == LDX && insn.regs >> 4 == R6;
            if data && insn.off == SKB_DATA_END {
                ends.push(at);
            }
            if !data || insn.off != SKB_DATA {
                continue;
            }
            let shape = || -> Option<()> {
                let ptr = insn.regs & 0x0f;
                (insn.code == LDX | MEM | Size::W as u8).then_some(())?;
                let end = is(at + 1, LDX | MEM | Size::W as u8, None, R6, SKB_DATA_END)?;
                let mut k = at + 2;
                if insns[k].code == ALU64 | ADD | K && insns[k].regs & 0x0f == ptr {
                    (insns[k].imm > 0).then_some(())?;
                    k += 1;
                }
                let last = is(k, ALU64 | MOV | X, None, ptr, 0)?;
                is(k + 1, ALU64 | ADD | K, Some(last), 0, 0)?;
                (insns[k + 1].imm > 0).then_some(())?;
                is(k + 2, JMP | JLE | X, Some(last), end, 0)?;
                Some(())
            };
            match shape() {
                Some(()) => out.push(at),
                None => return Err(format!("data loaded at {at} outside a bounds check")),
            }
        }
        match ends.iter().find(|&&e| !out.contains(&(e - 1))) {
            Some(at) => Err(format!("data_end loaded at {at} outside a bounds check")),
            None => Ok(out),
        }
    }

    /// The kernel puts instructions of its own into a program while it loads
    /// it, and refuses all of it where a jump no longer reaches its place
    /// then. None gets that far, in any program ([`programs`]) nor with as
    /// many tunnels as a box has each number of lanes for
    /// ([`crate::lanes::most_for`]) and all that goes out with them. (How much
    /// the kernel puts in at most is an assumption: [`Insn::most`], held
    /// against the kernel by
    /// `the_kernel_puts_no_more_into_a_program_than_the_jumps_allow_for`.)
    #[test]
    fn every_jump_reaches_its_place_in_the_kernel_too() {
        for (what, insns) in programs() {
            let (over, at) = widest(&insns);
            assert!(over <= REACH, "{what}: the jump at {at} goes over {over}");
        }
        for n in crate::lanes::MOST_TUNNELS {
            for (access, headers) in Access::ALL
                .into_iter()
                .flat_map(|a| [(a, false), (a, true)])
            {
                let lanes = crate::lanes::most_for(n);
                let what = format!("{n} tunnels, {lanes} lanes, {access:?}, headers {headers}");
                let spec = many_tunnels(n, lanes, access, headers);
                let insns = program(&spec);
                let (over, at) = widest(&insns);
                assert!(over <= REACH, "{what}: the jump at {at} goes over {over}");
                // The steps on the way of a jump change nothing else. (A
                // program with a jump too far before the kernel adds to it has
                // nothing to compare with.)
                if let Ok(plain) = assemble(&spec).without_steps() {
                    assert_eq!(ways(&insns), ways(&plain), "{what}");
                }
            }
        }
    }

    /// The test above finds what the kernel refused: 85 tunnels with 8 lanes
    /// without steps, whose jumps all reach before the kernel adds to them.
    /// A program whose jumps all reach stays as it is, that of few tunnels
    /// among them: it has not one instruction more.
    #[test]
    fn only_jumps_that_would_not_reach_take_steps() {
        for access in Access::ALL {
            let mut same = 0;
            for spec in specs() {
                let spec = HookSpec { access, ..spec };
                let plain = assemble(&spec).without_steps().unwrap();
                if widest(&plain).0 <= REACH {
                    assert_eq!(program(&spec), plain, "{}", spec.name());
                    same += 1;
                }
            }
            assert!(same > 0, "{access:?}");
            let spec = many_tunnels(85, 8, access, true);
            let plain = assemble(&spec).without_steps().unwrap();
            assert!(widest(&plain).0 > REACH, "{access:?}: {:?}", widest(&plain));
            for (n, lanes) in [(1, 4), (1, 16), (4, 16), (10, 4), (16, 8)] {
                let spec = many_tunnels(n, lanes, access, true);
                let plain = assemble(&spec).without_steps().unwrap();
                assert_eq!(program(&spec), plain, "{n} tunnels, {lanes} lanes");
            }
        }
    }

    /// The jumps of BPF reach 32767 instructions, and the size of the
    /// program of a trunk port grows with its VLANs that break out (each
    /// with up to [`crate::breakout::MAX_EXCEPT`] exceptions per family,
    /// about 2300 instructions): a dozen of them with the most fit, twice as
    /// many with steps on the way of the jumps. Where there is no place for a
    /// step the program is refused (before the kernel is asked) instead of
    /// jumping elsewhere.
    #[test]
    fn a_program_too_large_for_its_jumps_is_refused() {
        for access in Access::ALL {
            for vlans in [12, 24] {
                let insns = program(&many_breakouts(vlans, access));
                for at in 0..insns.len() {
                    let inside = jump(&insns, at).is_none_or(|to| to < insns.len());
                    assert!(inside, "{access:?}, {vlans} VLANs: jump at {at}");
                }
                let (over, at) = widest(&insns);
                assert!(over <= REACH, "{access:?}, {vlans} VLANs: {over} at {at}");
            }
            // Without steps 24 are too many.
            let why = assemble(&many_breakouts(24, access)).without_steps();
            let why = why.unwrap_err();
            assert!(why.contains("too many for BPF"), "{why}");
        }
        // A jump over 40 000 instructions, one to a place never set.
        let mut a = Asm::default();
        let end = a.label();
        a.ja(end);
        for _ in 0..40_000 {
            a.movi(R0, 0);
        }
        a.bind(end);
        a.exit();
        // Refused as the verifier refuses a program too complex: the
        // helper variant and the reduced spec are tried.
        let why = LoadError::too_large(a.finish().unwrap_err());
        assert!(
            why.refused() && !why.transient() && why.message.contains("too many for BPF"),
            "{why}"
        );
        let mut a = Asm::default();
        let nowhere = a.label();
        a.ja(nowhere);
        assert!(a.finish().is_err());
    }

    #[test]
    fn packets_are_only_written_through_helpers() {
        // A store to memory goes to the stack (r10) or to a value of a map
        // only, in both variants (the MAC of a breakout too): a direct write
        // into the packet would make the verifier copy every cloned frame
        // before the program runs. Nor is the packet read directly (see the
        // module doc). The direct variants read it only after a bounds
        // check.
        for (what, insns) in programs() {
            let direct = what.ends_with("(direct)");
            let checks = bounds_checks(&insns).unwrap_or_else(|e| panic!("{what}: {e}"));
            assert!(direct || checks.is_empty(), "{what}: read directly");
            let stray = stray_stores(&insns);
            assert!(stray.is_empty(), "{what}:\n{}", stray.join("\n"));
        }
        // The check itself: a store through a lookup's value before it was
        // compared with 0, through the skb, or into the frame after a bounds
        // check, is found; one after the comparison not.
        let mut a = Asm::default();
        let done = a.label();
        a.mov(R6, R1);
        a.ld_map_fd(R1, MAP_COUNT);
        a.mov(R2, R10);
        a.call(MAP_LOOKUP_ELEM);
        a.mov(R7, R0);
        a.sti(Size::DW, R7, 0, 1);
        a.jmpi(JEQ, R0, 0, done);
        a.sti(Size::DW, R7, 0, 1);
        a.bind(done);
        a.sti(Size::W, R6, 0, 1);
        let end = a.label();
        let frame = a.label();
        bounds(&mut a, R2, 0, 6, (R3, R4), frame);
        a.ja(end);
        a.bind(frame);
        a.sti(Size::W, R2, 0, 1);
        a.bind(end);
        a.exit();
        let stray = stray_stores(&a.finish().unwrap());
        assert_eq!(stray.len(), 3, "{stray:?}");
        // Through a slot of the stack: found where it holds the skb on one of
        // the ways there, not where it holds the value.
        let mut a = Asm::default();
        let done = a.label();
        let other = a.label();
        a.mov(R6, R1);
        a.ld_map_fd(R1, MAP_COUNT);
        a.mov(R2, R10);
        a.call(MAP_LOOKUP_ELEM);
        a.jmpi(JEQ, R0, 0, done);
        a.stx(Size::DW, R10, bundle::S_TALLY, R0);
        a.ldx(Size::DW, R1, R10, bundle::S_TALLY);
        a.sti(Size::DW, R1, 0, 1);
        a.ldx(Size::DW, R2, R1, 0);
        a.jmpi(JEQ, R2, 0, other);
        a.stx(Size::DW, R10, bundle::S_TALLY, R6);
        a.bind(other);
        a.ldx(Size::DW, R1, R10, bundle::S_TALLY);
        a.sti(Size::DW, R1, 0, 1);
        a.bind(done);
        a.exit();
        let stray = stray_stores(&a.finish().unwrap());
        assert_eq!(stray.len(), 1, "{stray:?}");
    }

    /// What [`spill_conflicts`] knows of a register: a place on the stack
    /// (r10 and this), a constant, or nothing.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Val {
        Stack(i64),
        Const(i64),
        Unknown,
    }

    /// The state before an instruction, of all the runs that reach it: the
    /// registers, and the 8-byte slots of the stack that may hold a spilled
    /// register.
    #[derive(Debug, Clone)]
    struct Flow {
        regs: [Val; 11],
        spilled: std::collections::BTreeSet<i64>,
    }

    /// The helpers that do not write onto the stack (they may read it):
    /// map lookup, update and delete, ktime (and coarse), a random number,
    /// store bytes, l4 checksum, clone redirect, VLAN push and pop,
    /// redirect, csum diff, get hash, change tail, clear the hash, set
    /// hash, adjust room, l3 checksum, set the departure time, change head,
    /// the lookups of sockets.
    const READ_ONLY: [i32; 27] = [
        1, 2, 3, 5, 7, 9, 10, 11, 13, 18, 19, 23, 28, 32, 34, 38, 41, 43, 48, 50, 84, 85, 86, 99,
        124, 160, 192,
    ];

    /// The writes onto the stack of a program that the verifier refuses
    /// without `CAP_PERFMON` on Linux 6.12.0 to 6.12.4: a narrow store, or a
    /// write of a helper (byte by byte, `bpf_skb_load_bytes`), into an
    /// 8-byte slot that may hold a spilled register. A slot holds
    /// one after a store of 8 bytes (a bounded value is spilled; counted
    /// for every store of 8 bytes here) or a narrow one at its start, until
    /// a helper writes it. On every run through the program, all its
    /// blocks: jumps go forward only, so one pass in order sees every
    /// instruction after all that lead to it.
    fn spill_conflicts(insns: &[Insn]) -> Vec<String> {
        let mut flows: Vec<Option<Flow>> = vec![None; insns.len() + 1];
        let mut regs = [Val::Unknown; 11];
        regs[usize::from(R10)] = Val::Stack(0);
        flows[0] = Some(Flow {
            regs,
            spilled: std::collections::BTreeSet::new(),
        });
        let mut out = Vec::new();
        for at in 0..insns.len() {
            let Some(mut f) = flows[at].take() else {
                continue;
            };
            let i = insns[at];
            let (dst, src) = (usize::from(i.regs & 0x0f), usize::from(i.regs >> 4));
            let (class, op) = (i.code & 0x07, i.code & 0xf0);
            let to = at + 1 + usize::try_from(i.off.max(0)).unwrap();
            let mut next = vec![at + 1];
            match class {
                // (A store into a value of a map: not the stack.)
                ST | STX if dst != usize::from(R10) => {}
                ST | STX => {
                    let off = i64::from(i.off);
                    let slot = off.div_euclid(8);
                    if i.code & 0x18 == Size::DW as u8 {
                        f.spilled.insert(slot);
                    } else {
                        if f.spilled.contains(&slot) {
                            out.push(format!(
                                "a narrow store at {at} into a spilled slot ({off})"
                            ));
                        }
                        if off % 8 == 0 {
                            f.spilled.insert(slot);
                        }
                    }
                }
                LDX => f.regs[dst] = Val::Unknown,
                // A map (two instructions).
                LD => {
                    f.regs[dst] = Val::Unknown;
                    next = vec![at + 2];
                }
                ALU64 if op == MOV => {
                    f.regs[dst] = if i.code & X == 0 {
                        Val::Const(i64::from(i.imm))
                    } else {
                        f.regs[src]
                    };
                }
                ALU64 if op == ADD && i.code & X == 0 => {
                    f.regs[dst] = match f.regs[dst] {
                        Val::Stack(o) => Val::Stack(o + i64::from(i.imm)),
                        Val::Const(c) => Val::Const(c + i64::from(i.imm)),
                        Val::Unknown => Val::Unknown,
                    };
                }
                ALU | ALU64 => f.regs[dst] = Val::Unknown,
                _ if op == CALL => {
                    if i.imm == SKB_LOAD_BYTES {
                        match (f.regs[3], f.regs[4]) {
                            (Val::Stack(off), Val::Const(len)) => {
                                for slot in off.div_euclid(8)..=(off + len - 1).div_euclid(8) {
                                    if f.spilled.remove(&slot) {
                                        out.push(format!(
                                            "a helper at {at} writes into a spilled slot ({})",
                                            slot * 8
                                        ));
                                    }
                                }
                            }
                            // (Into a value of a map: not the stack.)
                            (Val::Unknown, _) => {}
                            other => out.push(format!("a helper at {at} writes {other:?}")),
                        }
                    } else {
                        assert!(READ_ONLY.contains(&i.imm), "helper {} at {at}", i.imm);
                    }
                    for r in &mut f.regs[..=5] {
                        *r = Val::Unknown;
                    }
                }
                _ if op == EXIT => next.clear(),
                _ if op == JA => next = vec![to],
                _ => next.push(to),
            }
            for n in next {
                match &mut flows[n] {
                    Some(there) => {
                        for (a, b) in there.regs.iter_mut().zip(f.regs) {
                            if *a != b {
                                *a = Val::Unknown;
                            }
                        }
                        there.spilled.extend(f.spilled.iter().copied());
                    }
                    none => *none = Some(f.clone()),
                }
            }
        }
        out
    }

    /// The map of an uplink's program is a placeholder in the code (one
    /// load of a map, descriptor 0), so its hash, and with it the name the
    /// daemon finds it by, is the same whatever the daemon's map; loading
    /// puts the map in there and nowhere else. The block comes first and is
    /// the same without Ethernet but for where the packet starts.
    #[test]
    fn the_map_goes_in_where_the_program_is_loaded() {
        for many in [false, true] {
            let spec = HookSpec {
                learn: Some(learn(false, many)),
                ..HookSpec::new(Direction::Ingress)
            };
            let insns = program(&spec);
            let maps: Vec<usize> = (0..insns.len())
                .filter(|&k| insns[k].code == LD | IMM | Size::DW as u8)
                .collect();
            assert_eq!(maps.len(), 1);
            assert_eq!(insns[maps[0]].regs >> 4, PSEUDO_MAP_FD);
            assert_eq!(insns[maps[0]].imm, 0);
            for fd in [3, 17] {
                let mut with = insns.clone();
                assert_eq!(set_map(&mut with, fd), 1);
                let changed: Vec<usize> =
                    (0..insns.len()).filter(|&k| with[k] != insns[k]).collect();
                assert_eq!(changed, maps);
                assert_eq!(with[maps[0]].imm, fd);
            }
            // The protocol of the frame first.
            assert_eq!(insns[1].off, SKB_PROTOCOL);
            let l3 = program(&HookSpec {
                learn: Some(learn(true, many)),
                ..spec.clone()
            });
            assert_eq!(l3.len(), insns.len());
            assert_ne!(
                spec.hash(),
                HookSpec {
                    learn: Some(learn(true, many)),
                    ..spec
                }
                .hash()
            );
        }
    }

    /// What the programs count costs nothing where nothing is counted: a
    /// counting program is the one without, its jumps aside, with the counts
    /// put in (at the split, before a Packet Too Big leaves, at the frames
    /// the VLAN rules drop), each with the map of the counters a placeholder
    /// (the same program on every interface and for every daemon).
    #[test]
    fn counting_adds_only_the_counts() {
        let counted = |spec: &HookSpec| -> Vec<Insn> {
            program(&HookSpec {
                count: true,
                ..spec.clone()
            })
        };
        // The instructions, but where the jumps go.
        let ops = |insns: &[Insn]| -> Vec<(u8, u8, i16, i32)> {
            insns
                .iter()
                .map(|i| {
                    let jump = matches!(i.code & 0x07, JMP | JMP32);
                    (i.code, i.regs, if jump { 0 } else { i.off }, i.imm)
                })
                .collect()
        };
        // A count (its kind in the second instruction).
        let template = {
            let mut a = Asm::default();
            count(&mut a, Count::Split);
            ops(&a.finish().unwrap())
        };
        let count_at = |at: &[(u8, u8, i16, i32)]| -> Option<i32> {
            let kind = at.get(1)?.3;
            let mut expected = template.clone();
            expected[1].3 = kind;
            at.starts_with(&expected).then_some(kind)
        };
        let tunnel = HookSpec {
            frag: Some(1446),
            ..HookSpec::new(Direction::Egress)
        };
        let trunk = |direction| HookSpec {
            vlan: vec![
                (20, TcAction::Drop),
                (30, TcAction::Drop),
                (130, TcAction::Translate(30)),
            ],
            ..HookSpec::new(direction)
        };
        for (spec, kinds) in [
            (tunnel.clone(), vec![Count::Split, Count::PacketTooBig]),
            (
                HookSpec {
                    frag: Some(500),
                    ..tunnel.clone()
                },
                vec![Count::Split],
            ),
            (trunk(Direction::Ingress), vec![Count::MappedDropIn]),
            (trunk(Direction::Egress), vec![Count::MappedDropOut]),
        ] {
            let (plain, with) = (ops(&program(&spec)), ops(&counted(&spec)));
            // Through both: the next instruction of the one without, or a
            // count (at a VLAN drop with its jump on to the drop).
            let (mut p, mut w, mut found) = (0, 0, Vec::new());
            while w < with.len() {
                if let Some(kind) = count_at(&with[w..]) {
                    found.push(kind);
                    w += template.len();
                    if spec.frag.is_none() {
                        assert_eq!(with[w].0, JMP | JA, "{}", spec.name());
                        w += 1;
                    }
                    continue;
                }
                assert!(
                    p < plain.len() && plain[p] == with[w],
                    "{}: at {w} neither the program without counts nor a count",
                    spec.name()
                );
                p += 1;
                w += 1;
            }
            assert_eq!(p, plain.len(), "{}", spec.name());
            let kinds: Vec<i32> = kinds
                .into_iter()
                .map(|k| i32::try_from(k.code()).unwrap())
                .collect();
            assert_eq!(found, kinds, "{}", spec.name());
        }
        // Without anything to count: the same program, the same hash.
        let mss = HookSpec {
            mss: Some(MSS),
            ..HookSpec::new(Direction::Egress)
        };
        let translate = HookSpec {
            vlan: vec![(30, TcAction::Translate(130))],
            ..HookSpec::new(Direction::Egress)
        };
        for spec in [mss, translate] {
            let with = HookSpec {
                count: true,
                ..spec.clone()
            };
            assert!(!counts(&with));
            assert_eq!(spec.hash(), with.hash());
        }
        // The map a placeholder, put in where it is loaded.
        let mut with = counted(&tunnel);
        assert_eq!(set_maps(&mut with, &[(MAP_COUNTERS, 17)]).unwrap(), 4);
        assert_ne!(
            tunnel.hash(),
            HookSpec {
                count: true,
                ..tunnel.clone()
            }
            .hash()
        );
    }

    /// Both maps in one program: each goes where its placeholder is, also
    /// where the descriptor of one is the placeholder of the other.
    #[test]
    fn each_map_goes_where_its_placeholder_is() {
        let spec = HookSpec {
            learn: Some(learn(false, false)),
            breakout: trunk_in(2),
            ..HookSpec::new(Direction::Ingress)
        };
        let insns = program(&spec);
        let maps = |insns: &[Insn]| -> Vec<i32> {
            insns
                .iter()
                .filter(|i| i.code == LD | IMM | Size::DW as u8 && i.regs >> 4 == PSEUDO_MAP_FD)
                .map(|i| i.imm)
                .collect()
        };
        let before = maps(&insns);
        assert!(before.contains(&MAP_LEARN) && before.contains(&MAP_ROUTERS6));
        let mut with = insns.clone();
        let fds = [(MAP_LEARN, MAP_ROUTERS6), (MAP_ROUTERS6, MAP_LEARN)];
        assert_eq!(set_maps(&mut with, &fds).unwrap(), before.len());
        let swapped: Vec<i32> = before
            .iter()
            .map(|&p| {
                if p == MAP_LEARN {
                    MAP_ROUTERS6
                } else {
                    MAP_LEARN
                }
            })
            .collect();
        assert_eq!(maps(&with), swapped);
    }

    #[test]
    fn nothing_writes_into_a_spilled_slot() {
        // See `st8` in `frag`. Left out is the lane relay's block: it spills
        // scalars only (its keys and values) into its own slots, and from
        // 6.12.5 on the verifier refuses a narrow write into a spilled
        // pointer only, so the blocks after it may write into those slots.
        // The same holds for the legs' packets without the MPTCP option
        // ([`headers`]), which spill scalars only and end where they wrote
        // any. (6.12.0 to 6.12.4 may refuse these two.)
        let own = relay_hook::SPILLED;
        for (what, insns) in programs()
            .into_iter()
            .filter(|(what, _)| !what.contains(" hdr="))
        {
            let conflicts: Vec<String> = spill_conflicts(&insns)
                .into_iter()
                .filter(|c| {
                    !(what.contains(" relay=")
                        && own.iter().any(|o| c.ends_with(&format!("({o})"))))
                })
                .collect();
            assert!(conflicts.is_empty(), "{what}:\n{}", conflicts.join("\n"));
        }
    }

    /// The registers a helper reads (its arguments) and the bytes of the
    /// stack it reads (pointer and length in registers; the keys and values
    /// of the maps: their sizes by the placeholder in r1) or writes.
    fn helper_args(helper: i32) -> usize {
        match helper {
            KTIME_GET_NS | KTIME_GET_COARSE_NS | GET_PRANDOM_U32 => 0,
            SKB_VLAN_POP | GET_HASH_RECALC | SET_HASH_INVALID | lanes::SK_RELEASE => 1,
            MAP_LOOKUP_ELEM | MAP_DELETE_ELEM | REDIRECT | SET_HASH | SKB_CHANGE_TYPE => 2,
            CLONE_REDIRECT
            | SKB_VLAN_PUSH
            | SKB_CHANGE_TAIL
            | SKB_CHANGE_HEAD
            | SKB_SET_TSTAMP
            | lanes::SK_ASSIGN => 3,
            MAP_UPDATE_ELEM | SKB_LOAD_BYTES | SKB_ADJUST_ROOM => 4,
            SKB_STORE_BYTES
            | L3_CSUM_REPLACE
            | L4_CSUM_REPLACE
            | CSUM_DIFF
            | lanes::SK_LOOKUP_UDP
            | relay_hook::SK_LOOKUP_TCP
            | relay_hook::SKC_LOOKUP_TCP => 5,
            other => panic!("helper {other}"),
        }
    }

    /// What [`uninitialized_reads`] knows of a register: a place on the
    /// stack, a constant, a map (its placeholder), a place in a value of
    /// the pacer's counters (0: those r7 holds, 1: those a lookup just
    /// found; their scratch, [`super::pace::scr`], is checked as the stack
    /// is), or nothing.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Reg {
        Stack(i64),
        Const(i64),
        Map(i32),
        Stat(usize, i64),
        /// A place in a value of a map of the bundling (whole, all zero
        /// when it is made).
        Value,
        Unknown,
    }

    /// The bytes of the pacer's scratch.
    const SCR: usize = super::pace::scr::SIZE;

    /// The placeholder the checker gives a tunnel's own hash of its control
    /// (found in the outer map, no descriptor of its own).
    const CTL_INNER: i32 = -7;
    /// The same for an inner map of the bundling.
    const BU_INNER: i32 = -8;

    /// The reads of registers or bytes of the stack that nothing wrote, on
    /// any way through the program, every jump taken and not taken. The
    /// verifier of kernels up to 6.12 follows those ways too where a
    /// constant decides a jump (without `CAP_PERFMON`: as a speculative
    /// execution might, see `emit_egress` in [`super::breakout_hook`]) and
    /// refuses such a read on them.
    fn uninitialized_reads(insns: &[Insn]) -> Vec<String> {
        #[derive(Debug, Clone)]
        struct State {
            regs: [Option<Reg>; 11],
            stack: [bool; 512],
            scr: [[bool; SCR]; 2],
            /// The slots of the stack that hold a pointer into a value.
            spilled: BTreeMap<i16, Reg>,
        }
        let mut states: Vec<Option<State>> = vec![None; insns.len() + 1];
        let mut regs = [None; 11];
        regs[usize::from(R1)] = Some(Reg::Unknown);
        regs[usize::from(R10)] = Some(Reg::Stack(0));
        states[0] = Some(State {
            regs,
            stack: [false; 512],
            scr: [[false; SCR]; 2],
            spilled: BTreeMap::new(),
        });
        let mut out = Vec::new();
        for at in 0..insns.len() {
            let Some(mut st) = states[at].take() else {
                continue;
            };
            let i = insns[at];
            let (dst, src) = (usize::from(i.regs & 0x0f), usize::from(i.regs >> 4));
            let (class, op) = (i.code & 0x07, i.code & 0xf0);
            let need = |st: &State, r: usize, out: &mut Vec<String>| {
                if st.regs[r].is_none() {
                    out.push(format!("at {at}: r{r} read before it is written"));
                }
            };
            let bytes = |code: u8| -> i64 {
                match code & 0x18 {
                    0x10 => 1,
                    0x08 => 2,
                    0x00 => 4,
                    _ => 8,
                }
            };
            let to = at + 1 + usize::try_from(i.off.max(0)).unwrap();
            let mut next = vec![at + 1];
            // The bytes from `base` + `off` (a place on the stack, 2, or
            // in a scratch, 0 or 1), `len`.
            let range =
                |st: &State, r: usize, off: i64, len: i64| -> Option<(usize, usize, usize)> {
                    let (mem, from) = match st.regs[r] {
                        Some(Reg::Stack(base)) => (2, usize::try_from(512 + base + off).ok()?),
                        Some(Reg::Stat(k, base)) => (
                            k,
                            usize::try_from(base + off - i64::from(super::pace::scr::BASE)).ok()?,
                        ),
                        _ => return None,
                    };
                    Some((mem, from, from + usize::try_from(len).ok()?))
                };
            let written = |st: &State, (mem, from, end): (usize, usize, usize)| match mem {
                2 => st.stack[from..end].iter().all(|b| *b),
                k => st.scr[k][from..end].iter().all(|b| *b),
            };
            let write = |st: &mut State, (mem, from, end): (usize, usize, usize)| match mem {
                2 => st.stack[from..end].fill(true),
                k => st.scr[k][from..end].fill(true),
            };
            match class {
                LD => {
                    st.regs[dst] = Some(if src == usize::from(PSEUDO_MAP_FD) {
                        Reg::Map(i.imm)
                    } else {
                        Reg::Unknown
                    });
                    next = vec![at + 2];
                }
                LDX => {
                    need(&st, src, &mut out);
                    if let Some(r) = range(&st, src, i64::from(i.off), bytes(i.code))
                        && !written(&st, r)
                    {
                        out.push(if r.0 == 2 {
                            format!(
                                "at {at}: stack {} read before it is written",
                                r.1 as i64 - 512
                            )
                        } else {
                            format!("at {at}: scratch {} read before it is written", r.1)
                        });
                    }
                    st.regs[dst] = Some(match st.spilled.get(&i.off) {
                        Some(v) if src == usize::from(R10) && bytes(i.code) == 8 => *v,
                        _ => Reg::Unknown,
                    });
                }
                ST | STX => {
                    need(&st, dst, &mut out);
                    if class == STX {
                        need(&st, src, &mut out);
                    }
                    if dst == usize::from(R10) {
                        st.spilled.remove(&(i.off & !7));
                        if class == STX && bytes(i.code) == 8 && st.regs[src] == Some(Reg::Value) {
                            st.spilled.insert(i.off, Reg::Value);
                        }
                    }
                    if let Some(r) = range(&st, dst, i64::from(i.off), bytes(i.code)) {
                        write(&mut st, r);
                    }
                }
                ALU | ALU64 => {
                    if op != MOV {
                        need(&st, dst, &mut out);
                    }
                    if i.code & X != 0 && op != END {
                        need(&st, src, &mut out);
                    }
                    st.regs[dst] = Some(match (class, op, i.code & X != 0) {
                        (ALU64, MOV, false) => Reg::Const(i64::from(i.imm)),
                        (ALU64, MOV, true) => st.regs[src].unwrap_or(Reg::Unknown),
                        (ALU64, ADD, false) => match st.regs[dst] {
                            Some(Reg::Stack(o)) => Reg::Stack(o + i64::from(i.imm)),
                            Some(Reg::Const(c)) => Reg::Const(c + i64::from(i.imm)),
                            Some(Reg::Stat(k, o)) => Reg::Stat(k, o + i64::from(i.imm)),
                            Some(Reg::Value) => Reg::Value,
                            _ => Reg::Unknown,
                        },
                        _ => Reg::Unknown,
                    });
                    // r7 onto the counters a lookup found: their scratch
                    // is what was written through them since.
                    if dst == usize::from(R7) && st.regs[dst] == Some(Reg::Stat(1, 0)) {
                        st.scr[0] = st.scr[1];
                        for r in &mut st.regs {
                            *r = match *r {
                                Some(Reg::Stat(1, o)) => Some(Reg::Stat(0, o)),
                                Some(Reg::Stat(0, _)) => Some(Reg::Unknown),
                                other => other,
                            };
                        }
                    }
                }
                _ if op == CALL => {
                    for r in 1..=helper_args(i.imm) {
                        need(&st, r, &mut out);
                    }
                    let len = |r: usize| match st.regs[r] {
                        Some(Reg::Const(n)) => n,
                        _ => 0,
                    };
                    let (key, value) = match st.regs[1] {
                        Some(Reg::Map(MAP_LEARN)) => (i64::from(LEARN_KEY_SIZE), 8),
                        Some(Reg::Map(MAP_COUNT | MAP_SEEN)) => (4, 8),
                        Some(Reg::Map(MAP_DHCP)) => (12, 32),
                        Some(Reg::Map(MAP_STORM)) => (8, 16),
                        Some(Reg::Map(MAP_NEIGH)) => (24, 16),
                        Some(Reg::Map(MAP_CLAIMS)) => (16, 24),
                        // (Its value is one of the scratch map, not on the
                        // stack.)
                        Some(Reg::Map(MAP_DHCP_SEEN)) => (16, 0),
                        Some(Reg::Map(MAP_DHCP_SCRATCH)) => (4, 0),
                        // (The values of the pacer are made from those of
                        // its zeros, not on the stack.)
                        Some(Reg::Map(MAP_CONN)) => (44, 0),
                        Some(Reg::Map(MAP_TUN_CTL | CTL_INNER | MAP_TUN_ZEROS | MAP_TUN_FLY)) => {
                            (4, 0)
                        }
                        // (The bundling: by device and peer, then the
                        // slot; the flows of the detour; the peers
                        // nothing is bundled to; the room of a CPU.)
                        Some(Reg::Map(MAP_BU_TX | MAP_BU_RX)) => (8, 0),
                        Some(Reg::Map(BU_INNER | MAP_BU_FLOW | MAP_BU_EASE | MAP_BU_CUT)) => (4, 0),
                        // (Its key: the ifindex and the lane.)
                        Some(Reg::Map(MAP_TUN_STAT)) => (8, 0),
                        Some(Reg::Map(MAP_LANES)) => (i64::from(lanes::PIN_KEY_SIZE), 8),
                        // (The lanes' weights and trial counts are only
                        // looked up by the programs.)
                        Some(Reg::Map(MAP_LANE_W | MAP_LANE_TRIAL)) => (8, 0),
                        // (The resequencing: a new window, new counters.)
                        Some(Reg::Map(MAP_RESEQ)) => (8, 16),
                        Some(Reg::Map(MAP_RESEQ_ST)) => (8, 64),
                        // (The lane relay's.)
                        Some(Reg::Map(MAP_RL_DIV)) => (24, 24),
                        Some(Reg::Map(MAP_RL_INJ)) => (16, 32),
                        Some(Reg::Map(MAP_RL_DIV6)) => (48, 24),
                        Some(Reg::Map(MAP_RL_INJ6)) => (48, 32),
                        Some(Reg::Map(MAP_RL_READY | MAP_RL_READY6 | MAP_RL_CNT)) => (4, 0),
                        Some(Reg::Map(MAP_RL_VETH)) => (8, 0),
                        Some(Reg::Map(MAP_RL_FDB | MAP_RL_PAST)) => (12, 0),
                        // (The breakout check's: the tests' values are
                        // the daemon's, the programs write into them.)
                        Some(Reg::Map(MAP_FW_GW)) => (
                            i64::from(crate::fwcheck::GW_KEY_SIZE),
                            i64::from(crate::fwcheck::GW_VALUE_SIZE),
                        ),
                        Some(Reg::Map(MAP_FW_PROBE)) => {
                            (i64::from(crate::fwcheck::PROBE_KEY_SIZE), 0)
                        }
                        Some(Reg::Map(MAP_FW_PEND)) => (4, 0),
                        Some(Reg::Map(MAP_HDR)) => {
                            (headers::KEY_LEN as i64, headers::VALUE_LEN as i64)
                        }
                        Some(Reg::Map(MAP_HDR_MSS)) => (4, 0),
                        Some(Reg::Map(
                            MAP_LIM_CTL | MAP_LIM_CLOCK | MAP_LIM_FLOW | MAP_LIM_CNT | MAP_LIM_SENT
                            | MAP_LIM_GOT,
                        )) => (4, 0),
                        _ => (8, 8),
                    };
                    let reads: Vec<(usize, i64)> = match i.imm {
                        SKB_STORE_BYTES | CSUM_DIFF => vec![(3, len(4))],
                        lanes::SK_LOOKUP_UDP
                        | relay_hook::SK_LOOKUP_TCP
                        | relay_hook::SKC_LOOKUP_TCP => vec![(2, len(3))],
                        MAP_LOOKUP_ELEM | MAP_DELETE_ELEM => vec![(2, key)],
                        MAP_UPDATE_ELEM if value == 0 => vec![(2, key)],
                        MAP_UPDATE_ELEM => vec![(2, key), (3, value)],
                        _ => Vec::new(),
                    };
                    for (r, n) in reads {
                        match range(&st, r, 0, n) {
                            _ if st.regs[r] == Some(Reg::Value) => {}
                            Some(r) if written(&st, r) => {}
                            _ => out.push(format!(
                                "at {at}: helper {} reads what is not written",
                                i.imm
                            )),
                        }
                    }
                    if i.imm == SKB_LOAD_BYTES
                        && let Some(r) = range(&st, 3, 0, len(4))
                    {
                        write(&mut st, r);
                    }
                    // (The outer map of the pacer's controls gives the
                    // tunnel's own hash, looked up with a key of 4; its
                    // counters a value with a scratch not yet written.)
                    st.regs[0] = Some(match (i.imm, st.regs[1]) {
                        (MAP_LOOKUP_ELEM, Some(Reg::Map(MAP_TUN_CTL))) => Reg::Map(CTL_INNER),
                        (MAP_LOOKUP_ELEM, Some(Reg::Map(MAP_BU_TX | MAP_BU_RX))) => {
                            Reg::Map(BU_INNER)
                        }
                        (MAP_LOOKUP_ELEM, Some(Reg::Map(BU_INNER | MAP_BU_CUT))) => Reg::Value,
                        (MAP_LOOKUP_ELEM, Some(Reg::Map(MAP_TUN_STAT))) => {
                            st.scr[1] = [false; SCR];
                            Reg::Stat(1, 0)
                        }
                        _ => Reg::Unknown,
                    });
                    for r in &mut st.regs[1..=5] {
                        *r = None;
                    }
                }
                _ if op == EXIT => {
                    need(&st, 0, &mut out);
                    next.clear();
                }
                _ if op == JA => next = vec![to],
                _ => {
                    need(&st, dst, &mut out);
                    if i.code & X != 0 {
                        need(&st, src, &mut out);
                    }
                    next.push(to);
                }
            }
            for n in next {
                match &mut states[n] {
                    Some(there) => {
                        for (a, b) in there.regs.iter_mut().zip(st.regs) {
                            *a = match (*a, b) {
                                (Some(x), Some(y)) if x == y => Some(x),
                                (Some(_), Some(_)) => Some(Reg::Unknown),
                                _ => None,
                            };
                        }
                        there.spilled.retain(|k, v| st.spilled.get(k) == Some(v));
                        for (a, b) in there.stack.iter_mut().zip(st.stack) {
                            *a &= b;
                        }
                        for (x, y) in there.scr.iter_mut().zip(st.scr) {
                            for (a, b) in x.iter_mut().zip(y) {
                                *a &= b;
                            }
                        }
                    }
                    none => *none = Some(st.clone()),
                }
            }
        }
        out.dedup();
        out
    }

    #[test]
    fn every_way_reads_only_what_it_wrote() {
        for (what, insns) in programs() {
            let reads = uninitialized_reads(&insns);
            assert!(reads.is_empty(), "{what}:\n{}", reads.join("\n"));
        }
    }

    /// The lane relay's own programs (B3 on its veths, B4 in its
    /// namespace) follow the rules of the module doc too, in both variants:
    /// whole, forward jumps only, every instruction reached, nothing read
    /// that a way did not write, stores only onto the stack, into a value
    /// found and into the skb's mark and `cb`, the frame read directly only
    /// after a bounds check (the direct variant), no narrow store into a
    /// spilled slot; they pass on or drop (or redirect).
    #[test]
    fn the_relay_programs_follow_the_rules() {
        for access in Access::ALL {
            for (what, insns) in [
                ("inject", relay_hook::inject_program(access).unwrap()),
                (
                    "assign",
                    relay_hook::assign_program(access, crate::relay::LISTEN_PORT).unwrap(),
                ),
            ] {
                let what = format!("{what} {access:?}");
                assert_eq!(insns[0].bytes()[..2], [ALU64 | MOV | X, (R1 << 4) | R6]);
                assert_eq!(insns.last().map(|i| i.code), Some(JMP | EXIT), "{what}");
                let mut reached = vec![false; insns.len() + 1];
                reached[0] = true;
                let mut at = 0;
                while at < insns.len() {
                    let i = insns[at];
                    let width = if i.code == LD | IMM | Size::DW as u8 {
                        2
                    } else {
                        1
                    };
                    let (class, op) = (i.code & 0x07, i.code & 0xf0);
                    if reached[at] {
                        if class == JMP32 || (class == JMP && op != CALL && op != EXIT) {
                            assert!(i.off >= 0, "{what}: jump back at {at}");
                            let to = at + 1 + usize::try_from(i.off).unwrap();
                            assert!(to < insns.len(), "{what}: jump out at {at}");
                            reached[to] = true;
                        }
                        if !(class == JMP && (op == EXIT || op == JA)) {
                            reached[at + width] = true;
                        }
                        if width == 2 {
                            reached[at + 1] = true;
                        }
                    }
                    at += width;
                }
                assert!(
                    reached[..insns.len()].iter().all(|r| *r),
                    "{what}: not every instruction is reached"
                );
                let reads = uninitialized_reads(&insns);
                assert!(reads.is_empty(), "{what}:\n{}", reads.join("\n"));
                let stray = stray_stores(&insns);
                assert!(stray.is_empty(), "{what}:\n{}", stray.join("\n"));
                let spills = spill_conflicts(&insns);
                assert!(spills.is_empty(), "{what}:\n{}", spills.join("\n"));
                let checks = bounds_checks(&insns).unwrap_or_else(|e| panic!("{what}: {e}"));
                assert_eq!(!checks.is_empty(), access == Access::Direct, "{what}");
                assert!(
                    returns(&insns)
                        .iter()
                        .all(|r| [TC_ACT_UNSPEC, TC_ACT_SHOT].contains(r)),
                    "{what}"
                );
            }
        }
    }

    /// The tests that need a real kernel (see the tests of
    /// [`crate::sys::frag`]).
    mod in_kernel {
        use super::*;

        use crate::sys::bpf::{Map, restricted, test_run_from};
        use crate::sys::hook::{
            COUNT_MAP, COUNT_MAP_SIZE, DHCP_KEY_SIZE, DHCP_MAP, DHCP_MAP_SIZE, DHCP_SCRATCH_MAP,
            DHCP_VALUE_SIZE, LEARN_MAP, LEARN_MAP_SIZE, NEIGH_KEY_SIZE, NEIGH_MAP, NEIGH_MAP_SIZE,
            NEIGH_VALUE_SIZE, ROUTERS6_MAP, ROUTERS6_MAP_SIZE,
        };
        use crate::sys::pacer::{CF_MEASURE, KernelMaps, PacerMaps as _, TunCtl};
        use crate::sys::spantree::{CLAIM_KEY_SIZE, CLAIM_MAP, CLAIM_MAP_SIZE, CLAIM_VALUE_SIZE};
        use crate::sys::storm::{STORM_KEY_SIZE, STORM_MAP, STORM_MAP_SIZE, STORM_VALUE_SIZE};

        /// The maps of a daemon, twice (a program takes any of them); the
        /// pacer of the tunnels measures (on the interface of a test run,
        /// the loopback one).
        struct DaemonMaps {
            learn: [Map; 2],
            routers: [Map; 2],
            count: [Map; 2],
            storm: [Map; 2],
            neigh: [[Map; 3]; 2],
            claims: [Map; 2],
            pacer: [KernelMaps; 2],
            lanes: [crate::sys::lanes::LaneMaps; 2],
            reseq: [crate::sys::lanes::reseq::ReseqMaps; 2],
            relay: [relay_hook::RelayMaps; 2],
            check: [fwcheck_hook::CheckMaps; 2],
            table: [crate::sys::ctable::TableMaps; 2],
            headers: [headers::HeaderMaps; 2],
            bundle: [bundle::BundleMaps; 2],
            limit: [limit::LimitMaps; 2],
        }

        impl DaemonMaps {
            fn new() -> Self {
                let two = |f: &dyn Fn() -> Map| [f(), f()];
                Self {
                    learn: two(&|| {
                        Map::lru_hash(LEARN_MAP, LEARN_KEY_SIZE, 8, LEARN_MAP_SIZE).unwrap()
                    }),
                    routers: two(&|| Map::lru_hash(ROUTERS6_MAP, 8, 8, ROUTERS6_MAP_SIZE).unwrap()),
                    count: two(&|| Map::percpu_hash(COUNT_MAP, 8, 8, COUNT_MAP_SIZE).unwrap()),
                    storm: two(&|| {
                        Map::lru_hash(STORM_MAP, STORM_KEY_SIZE, STORM_VALUE_SIZE, STORM_MAP_SIZE)
                            .unwrap()
                    }),
                    neigh: [(), ()].map(|()| {
                        [
                            Map::lru_hash(
                                NEIGH_MAP,
                                NEIGH_KEY_SIZE,
                                NEIGH_VALUE_SIZE,
                                NEIGH_MAP_SIZE,
                            )
                            .unwrap(),
                            Map::lru_hash(DHCP_MAP, DHCP_KEY_SIZE, DHCP_VALUE_SIZE, DHCP_MAP_SIZE)
                                .unwrap(),
                            Map::percpu_array(DHCP_SCRATCH_MAP, DHCP_VALUE_SIZE, 1).unwrap(),
                        ]
                    }),
                    claims: two(&|| {
                        Map::lru_hash(CLAIM_MAP, CLAIM_KEY_SIZE, CLAIM_VALUE_SIZE, CLAIM_MAP_SIZE)
                            .unwrap()
                    }),
                    pacer: [(), ()].map(|()| {
                        let maps = KernelMaps::create().unwrap();
                        let ctl = TunCtl {
                            lease_ns: u64::MAX,
                            flags: CF_MEASURE,
                            ..TunCtl::default()
                        };
                        maps.set_ctl(1, &ctl).unwrap();
                        maps
                    }),
                    lanes: [(), ()].map(|()| crate::sys::lanes::LaneMaps::create().unwrap()),
                    reseq: [(), ()]
                        .map(|()| crate::sys::lanes::reseq::ReseqMaps::create().unwrap()),
                    relay: [(), ()].map(|()| relay_hook::RelayMaps::create().unwrap()),
                    check: [(), ()].map(|()| fwcheck_hook::CheckMaps::create().unwrap()),
                    table: [(), ()].map(|()| crate::sys::ctable::TableMaps::create().unwrap()),
                    headers: [(), ()].map(|()| headers::HeaderMaps::create().unwrap()),
                    bundle: [(), ()].map(|()| bundle::BundleMaps::create().unwrap()),
                    limit: [(), ()].map(|()| limit::LimitMaps::create().unwrap()),
                }
            }

            /// The maps of the devices, the `k`-th.
            fn neigh(&self, k: usize) -> NeighMaps<'_> {
                let [addresses, requests, scratch] = &self.neigh[k];
                NeighMaps {
                    addresses: addresses.fd(),
                    requests: requests.fd(),
                    scratch: scratch.fd(),
                }
            }

            /// The maps `spec` needs, the `k`-th of each.
            fn of(&self, spec: &HookSpec, k: usize) -> Maps<'_> {
                Maps {
                    learn: spec.learn.is_some().then(|| self.learn[k].fd()),
                    routers6: breakout_hook::uses_routers6(&spec.breakout)
                        .then(|| self.routers[k].fd()),
                    count: counts(spec).then(|| self.count[k].fd()),
                    storm: spec.storm.is_some().then(|| self.storm[k].fd()),
                    neigh: spec.neigh.is_some().then(|| self.neigh(k)),
                    claims: uses_claims(spec).then(|| self.claims[k].fd()),
                    pacer: spec.pacer.then(|| self.pacer[k].fds()),
                    lanes: uses_lanes(spec).then(|| self.lanes[k].fds()),
                    reseq: uses_reseq(spec).then(|| self.reseq[k].fds()),
                    relay: uses_relay(spec).then(|| self.relay[k].fds()),
                    check: fwcheck_hook::uses_maps(&spec.breakout).then(|| self.check[k].fds()),
                    table: uses_table(spec).then(|| self.table[k].fds()),
                    headers: uses_headers(spec).then(|| self.headers[k].fds()),
                    bundle: uses_bundle(spec).then(|| self.bundle[k].fds()),
                    limit: uses_limit(spec).then(|| self.limit[k].fds()),
                }
            }
        }

        /// Loads every spec of [`specs`] in the variant `access` with each of
        /// the maps of a daemon: why the kernel refused those it refused.
        /// Without a map it needs, none loads.
        fn load_all(access: Access) -> Vec<String> {
            let maps = DaemonMaps::new();
            let mut refused = Vec::new();
            for spec in specs() {
                let spec = HookSpec { access, ..spec };
                let all = Maps {
                    learn: Some(maps.learn[0].fd()),
                    routers6: Some(maps.routers[0].fd()),
                    count: Some(maps.count[0].fd()),
                    storm: Some(maps.storm[0].fd()),
                    neigh: Some(maps.neigh(0)),
                    claims: Some(maps.claims[0].fd()),
                    pacer: Some(maps.pacer[0].fds()),
                    lanes: Some(maps.lanes[0].fds()),
                    reseq: Some(maps.reseq[0].fds()),
                    relay: Some(maps.relay[0].fds()),
                    check: Some(maps.check[0].fds()),
                    table: Some(maps.table[0].fds()),
                    headers: Some(maps.headers[0].fds()),
                    bundle: Some(maps.bundle[0].fds()),
                    limit: Some(maps.limit[0].fds()),
                };
                let needs = maps.of(&spec, 0);
                for without in [
                    needs.learn.map(|_| Maps { learn: None, ..all }),
                    needs.routers6.map(|_| Maps {
                        routers6: None,
                        ..all
                    }),
                    needs.count.map(|_| Maps { count: None, ..all }),
                    needs.storm.map(|_| Maps { storm: None, ..all }),
                    needs.neigh.map(|_| Maps { neigh: None, ..all }),
                    needs.claims.map(|_| Maps {
                        claims: None,
                        ..all
                    }),
                    needs.pacer.map(|_| Maps { pacer: None, ..all }),
                    needs.lanes.map(|_| Maps { lanes: None, ..all }),
                    needs.reseq.map(|_| Maps { reseq: None, ..all }),
                    needs.relay.map(|_| Maps { relay: None, ..all }),
                    needs.check.map(|_| Maps { check: None, ..all }),
                    needs.table.map(|_| Maps { table: None, ..all }),
                    needs.headers.map(|_| Maps {
                        headers: None,
                        ..all
                    }),
                    needs.limit.map(|_| Maps { limit: None, ..all }),
                ]
                .into_iter()
                .flatten()
                {
                    assert!(load(&spec, without).is_err(), "no map");
                }
                for k in 0..2 {
                    if let Err(e) = load(&spec, maps.of(&spec, k)) {
                        refused.push(format!("{}: {e}", spec.name()));
                    }
                }
            }
            refused
        }

        /// The way out of a WireGuard device loads with many peers too, each
        /// over a path of another size: what that costs the verifier (the
        /// instructions it follows, a million at most; a line `verifier:
        /// …` per number of peers) grows with the peers alone, not with the
        /// sizes or the parts beside each other.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn many_peers_stay_within_the_verifier() {
            use std::io::Write as _;
            for access in Access::ALL {
                restricted(|| {
                    let maps = DaemonMaps::new();
                    let mut refused = Vec::new();
                    for n in [1, 4, 8, 16, 32, 64] {
                        let mut line = format!("{access:?}, {n} peers:");
                        for (what, h, b, l) in [
                            ("comp", false, false, false),
                            ("hdr", true, false, false),
                            ("bundle", false, true, false),
                            ("hdr+bundle", true, true, false),
                            ("limit", false, false, true),
                            ("hdr+limit", true, false, true),
                            ("bundle+limit", false, true, true),
                            ("all", true, true, true),
                        ] {
                            let spec = HookSpec {
                                access,
                                ..together(n, h, b, l)
                            };
                            let said = match load(&spec, maps.of(&spec, 0)) {
                                Ok(fd) => {
                                    let info = format!("/proc/self/fdinfo/{}", fd.as_raw_fd());
                                    std::fs::read_to_string(info)
                                        .unwrap()
                                        .lines()
                                        .find_map(|l| l.strip_prefix("verified_insns:"))
                                        .map_or_else(|| "?".into(), |v| v.trim().to_string())
                                }
                                Err(e) => {
                                    refused.push(format!("{n} peers, {what}: {e}"));
                                    "refused".into()
                                }
                            };
                            line.push_str(&format!(" {what} {said};"));
                        }
                        let _ = writeln!(std::io::stderr(), "verifier: {line}");
                    }
                    // (Where the kernel refuses the direct variant with many
                    // peers, the daemon takes the other one.)
                    if access == Access::Direct {
                        let _ = writeln!(std::io::stderr(), "refused: {}", refused.join("\n"));
                        refused.retain(|r| !r.starts_with("64 "));
                    }
                    assert!(refused.is_empty(), "{access:?}: {}", refused.join("\n"));
                });
            }
        }

        /// The verifier of the running kernel takes every program of the
        /// daemon, also blocks together that no interface has yet (VLAN
        /// rules and splitting), in both variants with only the capabilities
        /// of the service (the verifier's rules are stricter than for root); those
        /// of the uplinks with any map of the learned endpoints. The probe
        /// of the daemon takes the direct variant. The line `BPF access on
        /// …` says so (scripts/pi-kernels.sh shows it per kernel).
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn the_kernel_takes_the_programs() {
            for access in Access::ALL {
                let refused = restricted(|| load_all(access));
                assert!(
                    refused.is_empty(),
                    "{access:?}, refused:\n{}",
                    refused.join("\n")
                );
            }
            let probe = restricted(crate::sys::bpf::probe_direct);
            assert_eq!(probe, Ok(()), "the daemon would take the helpers");
            // (Past the capture of the test's output: the console of
            // scripts/pi-kernels.sh shows it.)
            use std::io::Write as _;
            let _ = writeln!(
                std::io::stderr(),
                "BPF access on {}: helpers ok; the daemon reads directly",
                crate::kernel::release(std::path::Path::new("/"))
            );
            // Every program has an id of its own (with the capabilities of
            // the service).
            let ids = restricted(|| {
                use std::os::fd::AsFd as _;
                let progs: Vec<OwnedFd> = (0..2)
                    .map(|_| crate::sys::bpf::load(&marker(), "test_marker").unwrap())
                    .collect();
                progs
                    .iter()
                    .map(|p| crate::sys::bpf::prog_id(p.as_fd()).unwrap())
                    .collect::<Vec<u32>>()
            });
            assert!(ids[0] > 0 && ids[1] > 0 && ids[0] != ids[1], "{ids:?}");
            // The probe of whether the kernel runs programs at all.
            if let Err(e) = restricted(crate::sys::bpf::probe) {
                panic!("the probe: {e}");
            }
        }

        /// The kernel puts no more instructions of its own into a program than
        /// [`Insn::most`] says, or a jump could miss its place after all: held
        /// against every program the daemon would load here and against those
        /// of many tunnels. (With `net.core.bpf_jit_harden = 2` it puts in the
        /// most.)
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn the_kernel_puts_no_more_into_a_program_than_the_jumps_allow_for() {
            use crate::lanes::{MOST_TUNNELS, most_for};
            use std::os::fd::AsFd as _;
            restricted(|| {
                let maps = DaemonMaps::new();
                for access in Access::ALL {
                    let many = MOST_TUNNELS.map(|n| many_tunnels(n, most_for(n), access, true));
                    let mut most = (0, String::new());
                    for spec in specs().into_iter().chain(many) {
                        let spec = HookSpec { access, ..spec };
                        let insns = program(&spec);
                        // (That the kernel takes it is for other tests to say.)
                        let Ok(fd) = load(&spec, maps.of(&spec, 0)) else {
                            continue;
                        };
                        let (is, may) = (
                            crate::sys::bpf::loaded_insns(fd.as_fd()).unwrap(),
                            *grown(&insns).last().unwrap(),
                        );
                        let line = format!("{} became {is}, at most {may}", insns.len());
                        assert!(is <= may, "{}: {line}", spec.name());
                        most = most.max((is * 1000 / may, line));
                    }
                    assert!(most.0 > 0, "nothing loaded");
                    eprintln!("{access:?}: nearest to the most: {}", most.1);
                }
            });
        }

        /// A trunk port with so many breakouts that its program has steps on
        /// the way of the jumps: the kernel takes it, or refuses it for good
        /// (the daemon tries one with less then), and never fails as if it
        /// lacked memory.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn a_program_with_steps_is_taken_or_refused_for_good() {
            restricted(|| {
                let maps = DaemonMaps::new();
                for access in Access::ALL {
                    for vlans in [12, 24, 48] {
                        let spec = many_breakouts(vlans, access);
                        let said = match load(&spec, maps.of(&spec, 0)) {
                            Ok(_) => "taken".to_string(),
                            Err(e) => {
                                assert!(e.refused(), "{access:?}, {vlans} VLANs: {e}");
                                format!("refused: {e}")
                            }
                        };
                        eprintln!("{access:?}, {vlans} VLANs that break out: {said}");
                    }
                }
            });
        }

        /// More than four lanes cost no tunnel anything else: with as many
        /// tunnels as a box has 16 and 8 lanes for
        /// ([`crate::lanes::most_for`]) the kernel takes the steering and all
        /// that goes out with it in one program. With as many as have 4 and 2
        /// lanes too, but for kernels whose verifier needs more than its million
        /// instructions for that: that is a refusal the daemon goes by (no
        /// failure that passes), and the kernel takes the lanes with what the
        /// daemon leaves then ([`crate::datapath::hooks`]).
        ///
        /// The most tunnels with all of it, by the lanes of each; with one more
        /// the daemon leaves something out (measured on 2026-12-30, tried up to
        /// 200, the same programs on every kernel and in 1.5.3):
        ///
        /// | Kernel               | 16 lanes | 8 lanes | 4 lanes | 2 lanes |
        /// |----------------------|----------|---------|---------|---------|
        /// | 6.12, x86_64         | 67       | 102     | 118     | 126     |
        /// | 6.12, arm64          | 67       | 102     | 118     | 126     |
        /// | 6.18, arm64          | 67       | 102     | 118     | 126     |
        /// | 7.0 (Ubuntu), arm64  | 67       | 102     | 118     | 126     |
        /// | 6.18, x86_64         | 128      | 200     | 200     | 200     |
        /// | 7.0 (Ubuntu), x86_64 | 128      | 200     | 200     | 200     |
        /// | 7.3, x86_64          | 130      | 200     | 200     | 200     |
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn the_kernel_takes_everything_beside_the_lanes_of_many_tunnels() {
            use crate::lanes::{MOST_TUNNELS, most_for};
            // (As the daemon: read directly, and through the helpers where the
            // kernel refuses that.)
            let takes = |maps: &DaemonMaps, spec: &HookSpec| {
                let by = |access: Access| {
                    let spec = HookSpec {
                        access,
                        ..spec.clone()
                    };
                    load(&spec, maps.of(&spec, 0)).map(|_| access)
                };
                by(Access::Direct).or_else(|_| by(Access::Helper))
            };
            // What the daemon leaves out, one after the other.
            type Leave = fn(&mut HookSpec);
            let less: [(&str, Leave); 4] = [
                ("the short headers", |s| s.headers = None),
                ("the bundling", |s| s.bundle = None),
                ("the send limits", |s| s.limit = None),
                ("the compression", |s| s.compress = None),
            ];
            // (By the table above: no kernel tried on arm64 so far has room for
            // all of it, on x86_64 those from 6.18 on.)
            let short = cfg!(target_arch = "aarch64") || crate::kernel::running() < Some((6, 18));
            restricted(|| {
                let maps = DaemonMaps::new();
                for n in MOST_TUNNELS {
                    let mut spec = many_tunnels(n, most_for(n), Access::Helper, true);
                    let what = format!("{n} tunnels, {} lanes", most_for(n));
                    let mut without = Vec::new();
                    let mut left = less.iter();
                    let access = loop {
                        match takes(&maps, &spec) {
                            Ok(access) => break access,
                            Err(e) if short && most_for(n) <= 4 && e.refused() => {
                                let Some((block, leave)) = left.next() else {
                                    panic!("{what}: not even the lanes alone: {e}");
                                };
                                leave(&mut spec);
                                without.push(*block);
                            }
                            Err(e) => panic!("{what}, without {without:?}: {e}"),
                        }
                    };
                    eprintln!("{what}: {access:?}, without {without:?}");
                }
            });
        }

        /// Frames for every way of the blocks: those of the measurement
        /// ([`super::cost`]), ARP, a frame too short for IPv4, IPv4 with
        /// options, a first and a later fragment, a SYN of IPv6 behind a
        /// hop-by-hop header, a router advertisement, a DHCP request, a
        /// keepalive of a client behind NAT, SSDP, a frame to a router of a
        /// breakout, one to the router address (UPnP) and to NAT-PMP, a tag
        /// of 802.1Q in the frame.
        fn frames() -> Vec<(String, Vec<u8>)> {
            use super::cost::{for_this_host, tcp, udp, v4, v6};
            let mut out: Vec<(String, Vec<u8>)> = super::cost::frames()
                .into_iter()
                .map(|(what, f)| (what.to_string(), f))
                .collect();
            let with = |what: &str, f: Vec<u8>, edit: &dyn Fn(&mut Vec<u8>)| {
                let mut f = f;
                edit(&mut f);
                (what.to_string(), f)
            };
            let udp4 = v4(17, udp(64));
            out.push(with("ARP", udp4.clone(), &|f| {
                f[12..14].copy_from_slice(&[8, 6]);
            }));
            out.push(("too short".into(), udp4[..30].to_vec()));
            out.push(("Ethernet only".into(), udp4[..14].to_vec()));
            out.push(with(
                "IPv4 options",
                v4(6, tcp(0x02, &[2, 4, 5, 0xb4], 0)),
                &|f| {
                    // (A header of 24 bytes: the options are the first 4 of TCP.)
                    f[14] = 0x46;
                },
            ));
            out.push(with("first fragment", udp4.clone(), &|f| f[20] |= 0x20));
            out.push(with("later fragment", udp4.clone(), &|f| f[21] = 0x10));
            let mut hop = vec![6, 0, 1, 4, 0, 0, 0, 0];
            hop.extend_from_slice(&tcp(0x02, &[2, 4, 5, 0xa0, 1, 1, 4, 2], 0));
            out.push(with("IPv6 SYN behind hop-by-hop", v6(0, hop), &|_| {}));
            let mut ra = vec![134, 0, 0, 0, 64, 0, 7, 8];
            ra.resize(16, 0);
            out.push(with("router advertisement", v6(58, ra), &|f| {
                f[..6].copy_from_slice(&[0x33, 0x33, 0, 0, 0, 1]);
            }));
            // UDP from 68 to 67 (its length set), a BOOTP request.
            let mut dhcp = vec![0, 68, 0, 67, 0, 248, 0, 0, 1, 1, 6, 0];
            dhcp.resize(8 + 240, 0);
            out.push(with("DHCP request", v4(17, dhcp), &|f| {
                f[..6].copy_from_slice(&[0xff; 6]);
                f[30..34].copy_from_slice(&[0xff; 4]);
            }));
            // UDP from 40001 to 51822, VXLAN of VNI 0x123456, a keepalive.
            let mut vx = vec![
                0x9c, 0x41, 0xca, 0x6e, 0, 76, 0, 0, 8, 0, 0, 0, 0x12, 0x34, 0x56, 0,
            ];
            vx.extend_from_slice(&[2, 0x77, 0x6c, 0, 0, 1, 2, 0, 0, 0, 0x0c, 1, 0x88, 0xb5]);
            vx.resize(8 + 8 + 60, 0);
            out.push(with("keepalive", v4(17, vx.clone()), &|f| {
                f[..6].copy_from_slice(&[0; 6]);
            }));
            out.push(with("keepalive over IPv6", v6(17, vx), &|f| {
                f[..6].copy_from_slice(&[0; 6]);
            }));
            out.push(with("SSDP", v4(17, udp(64)), &|f| {
                f[..6].copy_from_slice(&[1, 0, 0x5e, 0x7f, 0xff, 0xfa]);
                f[34..38].copy_from_slice(&[0x07, 0x6c, 0x07, 0x6c]);
            }));
            out.push(with("to a router", v4(17, udp(64)), &|f| {
                f[..6].copy_from_slice(&ROUTER);
                f[30..34].copy_from_slice(&[8, 8, 8, 8]);
            }));
            out.push(with("UPnP", v4(6, tcp(0x02, &[], 0)), &|f| {
                f[30..34].copy_from_slice(&[192, 0, 0, 8]);
                f[36..38].copy_from_slice(&2869u16.to_be_bytes());
            }));
            out.push(with("NAT-PMP", v4(17, udp(12)), &|f| {
                f[36..38].copy_from_slice(&5351u16.to_be_bytes());
            }));
            out.push(with("802.1Q in the frame", udp4.clone(), &|f| {
                f.splice(12..12, [0x81, 0, 0, 30]);
            }));
            // Tunnel packets for this host with ECN bits outside, a tagged
            // frame inside (to port 51822, no UDP checksum but where it says
            // so): CE around IPv4 ECT(0) and around Not-ECT (dropped),
            // ECT(1) around IPv6 ECT(0), CE around two tags; CE around IPv4
            // ECT(0) for another host (left alone).
            let tos = |f: &mut Vec<u8>, ip: usize, ecn: u8| {
                f[ip + 1] = (f[ip + 1] & !3) | ecn;
                f[ip + 10..ip + 12].fill(0);
                let mut sum: u32 = f[ip..ip + 20]
                    .chunks(2)
                    .map(|w| u32::from(u16::from_be_bytes([w[0], w[1]])))
                    .sum();
                while sum > 0xffff {
                    sum = (sum & 0xffff) + (sum >> 16);
                }
                f[ip + 10..ip + 12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
            };
            let tunnel = |outer: u8, inner: Vec<u8>, sum: bool| -> Vec<u8> {
                let mut l4 = udp(0);
                l4[2..4].copy_from_slice(&51822u16.to_be_bytes());
                l4.extend_from_slice(&[8, 0, 0, 0, 0x12, 0x34, 0x56, 0]);
                l4.extend(inner);
                let len = u16::try_from(l4.len()).unwrap();
                l4[4..6].copy_from_slice(&len.to_be_bytes());
                let mut f = v4(17, l4);
                if !sum {
                    f[40..42].fill(0);
                }
                tos(&mut f, 14, outer);
                for_this_host(f)
            };
            let tagged = |mut f: Vec<u8>, tags: &[[u8; 4]]| -> Vec<u8> {
                for tag in tags.iter().rev() {
                    f.splice(12..12, *tag);
                }
                f
            };
            let q30 = [0x81, 0, 0, 30];
            let mut ect0 = udp4.clone();
            tos(&mut ect0, 14, 2);
            let mut v6ect0 = v6(17, udp(64));
            v6ect0[15] |= 2 << 4;
            out.push((
                "tunnel: CE around tagged IPv4 ECT(0)".into(),
                tunnel(3, tagged(ect0.clone(), &[q30]), false),
            ));
            out.push((
                "tunnel: CE around tagged IPv4 Not-ECT".into(),
                tunnel(3, tagged(udp4.clone(), &[q30]), false),
            ));
            out.push((
                "tunnel: ECT(1) around tagged IPv6 ECT(0)".into(),
                tunnel(1, tagged(v6ect0.clone(), &[[0x88, 0xa8, 0, 40]]), false),
            ));
            out.push((
                format!("tunnel: ECT(1) around tagged IPv6 ECT(0), {WITH_UDP_CHECKSUM}"),
                tunnel(1, tagged(v6ect0.clone(), &[[0x88, 0xa8, 0, 40]]), true),
            ));
            out.push((
                "tunnel: CE around two tags".into(),
                tunnel(3, tagged(ect0.clone(), &[[0x88, 0xa8, 0, 40], q30]), false),
            ));
            out.push(with(
                "tunnel for another host: CE around tagged IPv4 ECT(0)",
                tunnel(3, tagged(ect0.clone(), &[q30]), false),
                &|f| f[..6].copy_from_slice(&[2, 0, 0, 0, 0, 2]),
            ));
            // The same over IPv6 (its ECN bits outside in the traffic class,
            // which no checksum covers).
            let tunnel6 = |outer: u8, inner: Vec<u8>, sum: bool| -> Vec<u8> {
                let mut f = tunnel(0, inner, sum);
                let mut l4 = f.split_off(34);
                l4[6..8].fill(0);
                let mut f = v6(17, l4);
                if !sum {
                    f[60..62].fill(0);
                }
                f[15] |= outer << 4;
                for_this_host(f)
            };
            out.push((
                format!("tunnel over IPv6: CE around tagged IPv4 ECT(0), {WITH_UDP_CHECKSUM}"),
                tunnel6(3, tagged(ect0.clone(), &[q30]), true),
            ));
            out.push((
                "tunnel over IPv6: CE around tagged IPv4 Not-ECT".into(),
                tunnel6(3, tagged(udp4.clone(), &[q30]), true),
            ));
            out.push((
                "tunnel over IPv6: ECT(1) around tagged IPv6 ECT(0)".into(),
                tunnel6(1, tagged(v6ect0.clone(), &[q30]), false),
            ));
            out.push((
                format!("tunnel over IPv6: ECT(1) around tagged IPv6 ECT(0), {WITH_UDP_CHECKSUM}"),
                tunnel6(1, tagged(v6ect0, &[q30]), true),
            ));
            out.push((
                format!("tunnel over IPv6: CE around two tags, {WITH_UDP_CHECKSUM}"),
                tunnel6(3, tagged(ect0, &[[0x88, 0xa8, 0, 40], q30]), true),
            ));
            out
        }

        /// The end of the names of the frames of [`frames`] with a UDP
        /// checksum that must still be right after every program.
        const WITH_UDP_CHECKSUM: &str = "with a UDP checksum";

        /// The UDP checksum of `frame` (Ethernet, IPv4 without options or
        /// IPv6, UDP) is right.
        fn udp_checksum_right(frame: &[u8]) -> bool {
            let (at, pseudo) = if frame[12..14] == [0x86, 0xdd] {
                (
                    54,
                    [&frame[22..54], &[0, 0], &frame[58..60], &[0, 0, 0, 17]].concat(),
                )
            } else {
                (34, [&frame[26..34], &[0, 17], &frame[38..40]].concat())
            };
            let len = usize::from(u16::from_be_bytes([frame[at + 4], frame[at + 5]]));
            let Some(udp) = frame.get(at..at + len) else {
                return false;
            };
            let mut sum: u32 = pseudo
                .chunks(2)
                .chain(udp.chunks(2))
                .map(|c| u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)])))
                .sum();
            while sum > 0xffff {
                sum = (sum & 0xffff) + (sum >> 16);
            }
            sum == 0xffff
        }

        /// Where `out` is a part of the split of `frame`, a datagram that
        /// was no fragment (IPv4 without options in both, `frame` no
        /// fragment, `out` one): whether the ID the split gave it (random,
        /// see [`crate::sys::frag`]) is not 0 and its header checksum
        /// right; the ID and the header checksum are zeroed in `out` (they
        /// differ from run to run). Else `None`, `out` as it was.
        fn new_id_masked(frame: &[u8], out: &mut [u8]) -> Option<bool> {
            let ipv4 = |f: &[u8]| f.len() >= 34 && f[12..14] == [8, 0] && f[14] == 0x45;
            let fragment = |f: &[u8]| u16::from_be_bytes([f[20], f[21]]) & 0x3fff != 0;
            if !(ipv4(frame) && ipv4(out) && !fragment(frame) && fragment(out)) {
                return None;
            }
            let mut sum: u32 = out[14..34]
                .chunks(2)
                .map(|c| u32::from(u16::from_be_bytes([c[0], c[1]])))
                .sum();
            while sum > 0xffff {
                sum = (sum & 0xffff) + (sum >> 16);
            }
            let right = out[18..20] != [0, 0] && sum == 0xffff;
            out[18..20].fill(0);
            out[24..26].fill(0);
            Some(right)
        }

        /// Both variants of every program give the same verdict and the same
        /// frame for every frame of [`frames`], as forwarded from a trunk
        /// port, from a port of a breakout and from the box itself. The first
        /// part of a split
        /// datagram that was no fragment (the frame a test run gives back)
        /// has an ID of its own, random, in each: the same but for the ID
        /// and the header checksum, each ID not 0 and each header checksum
        /// right (one ID in all parts: the tests of [`crate::sys::frag`]).
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn both_variants_give_the_same_verdict_and_frame() {
            let maps = restricted(DaemonMaps::new);
            let frames = frames();
            let mut differ = Vec::new();
            let mut runs = 0;
            for spec in specs() {
                let loaded: Vec<OwnedFd> = Access::ALL
                    .iter()
                    .map(|&access| {
                        let spec = HookSpec {
                            access,
                            ..spec.clone()
                        };
                        restricted(|| load(&spec, maps.of(&spec, 0)).unwrap())
                    })
                    .collect();
                for (what, frame) in &frames {
                    for came_in_on in [7, 21, 0] {
                        let run = |prog: &OwnedFd| test_run_from(prog, frame, came_in_on);
                        let (mut helper, mut direct) = (run(&loaded[0]), run(&loaded[1]));
                        runs += 1;
                        for (variant, result) in [("helper", &mut helper), ("direct", &mut direct)]
                        {
                            if let Ok((_, out)) = result
                                && new_id_masked(frame, out) == Some(false)
                            {
                                differ.push(format!(
                                    "{} / {what} / from {came_in_on}: {variant}: a part with ID 0 or a wrong header checksum",
                                    spec.name()
                                ));
                            }
                        }
                        if helper != direct {
                            differ.push(format!(
                                "{} / {what} / from {came_in_on}:\n  helper {helper:?}\n  direct {direct:?}",
                                spec.name()
                            ));
                        }
                        if what.ends_with(WITH_UDP_CHECKSUM)
                            && let Ok((_, out)) = &helper
                            && !udp_checksum_right(out)
                        {
                            differ.push(format!(
                                "{} / {what} / from {came_in_on}: a wrong UDP checksum",
                                spec.name()
                            ));
                        }
                    }
                }
            }
            assert!(
                differ.is_empty(),
                "{} of {runs}:\n{}",
                differ.len(),
                differ.join("\n")
            );
        }

        /// A refused program: the error says why, in the verifier's words,
        /// and that the verifier refused it.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn a_refused_program_says_why() {
            let mut a = Asm::default();
            a.exit();
            let e =
                crate::sys::bpf::load_program(&a.finish().unwrap(), "test_refused").unwrap_err();
            assert!(e.message.contains("R0 !read_ok"), "{e}");
            assert!(e.refused(), "{e:?}");
        }
    }

    /// What the blocks cost on the running kernel: programs with more and
    /// more blocks, run on typical frames (`BPF_PROG_TEST_RUN`). A
    /// measurement, not one of the kernel tests: `scripts/bpf-cost.sh`
    /// (pinned to a core, nothing else running).
    mod cost {
        use super::*;
        use crate::sys::bpf::{Map, restricted, test_run_repeat};
        use crate::sys::hook::{LEARN_MAP, LEARN_MAP_SIZE, ROUTERS6_MAP, ROUTERS6_MAP_SIZE};

        /// The map of the learned endpoints, with the capabilities of the
        /// service.
        fn learn_map() -> Map {
            restricted(|| Map::lru_hash(LEARN_MAP, LEARN_KEY_SIZE, 8, LEARN_MAP_SIZE).unwrap())
        }

        /// Runs per call, the kernel's mean of them one value.
        const REPEAT: u32 = 1_000_000;
        /// Calls of [`REPEAT`] runs per program and frame (their median).
        const CALLS: usize = 3;
        /// Calls of one run each, every one on a fresh frame (their median).
        const SINGLE: usize = 1001;
        /// Where the frames out of a tunnel or trunk port came in: a trunk
        /// port (the bridge forwards them).
        const TRUNK: u32 = 7;

        const MACS: [u8; 12] = [2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1];
        const SRC4: [u8; 4] = [10, 20, 0, 1];
        const DST4: [u8; 4] = [10, 20, 0, 2];
        const SRC6: [u8; 16] = [0xfd, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        const DST6: [u8; 16] = [0xfd, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        const TCP: u8 = 6;
        const UDP: u8 = 17;
        const SYN: u8 = 0x02;
        const ACK: u8 = 0x10;
        /// The timestamps of every segment of Linux.
        const TS: [u8; 12] = [1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2];

        /// The checksum of the Internet over `parts` (each but the last of
        /// an even length).
        fn checksum(parts: &[&[u8]]) -> u16 {
            let mut sum: u64 = parts
                .iter()
                .flat_map(|p| p.chunks(2))
                .map(|c| u64::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)])))
                .sum();
            while sum > 0xffff {
                sum = (sum & 0xffff) + (sum >> 16);
            }
            match !(sum as u16) {
                0 => 0xffff,
                c => c,
            }
        }

        /// TCP from port 40000 to 5201: `flags`, `options` (a multiple of 4
        /// bytes), `payload` bytes.
        pub(super) fn tcp(flags: u8, options: &[u8], payload: usize) -> Vec<u8> {
            let mut t = vec![0u8; 20];
            t[0..2].copy_from_slice(&40000u16.to_be_bytes());
            t[2..4].copy_from_slice(&5201u16.to_be_bytes());
            t[4..8].copy_from_slice(&1u32.to_be_bytes());
            t[8..12].copy_from_slice(&1u32.to_be_bytes());
            t[12] = u8::try_from((20 + options.len()) / 4).unwrap() << 4;
            t[13] = flags;
            t[14..16].copy_from_slice(&64240u16.to_be_bytes());
            t.extend_from_slice(options);
            t.resize(t.len() + payload, 0x5a);
            t
        }

        /// UDP from port 40000 to 5201 with `payload` bytes.
        pub(super) fn udp(payload: usize) -> Vec<u8> {
            let mut u = [40000u16, 5201, u16::try_from(8 + payload).unwrap(), 0]
                .iter()
                .flat_map(|v| v.to_be_bytes())
                .collect::<Vec<u8>>();
            u.resize(8 + payload, 0x5a);
            u
        }

        /// `l4` with its checksum over `pseudo` (the header of IP for it).
        fn summed(proto: u8, pseudo: &[u8], mut l4: Vec<u8>) -> Vec<u8> {
            let at = if proto == TCP { 16 } else { 6 };
            let sum = checksum(&[pseudo, &l4]);
            l4[at..at + 2].copy_from_slice(&sum.to_be_bytes());
            l4
        }

        /// `frame` to this host in a test run (the frames of [`v4`] and
        /// [`v6`] are for another host: the blocks of an uplink leave a
        /// tunnel packet to it alone).
        pub(super) fn for_this_host(mut frame: Vec<u8>) -> Vec<u8> {
            frame[..6].copy_from_slice(&TEST_RUN_HOST);
            frame
        }

        /// An Ethernet frame with IPv4 (DF, no options) and `l4`.
        pub(super) fn v4(proto: u8, l4: Vec<u8>) -> Vec<u8> {
            let len = u16::try_from(l4.len()).unwrap();
            let pseudo = [&SRC4[..], &DST4, &[0, proto], &len.to_be_bytes()].concat();
            let l4 = summed(proto, &pseudo, l4);
            let mut ip = vec![0x45, 0];
            ip.extend_from_slice(&(len + 20).to_be_bytes());
            ip.extend_from_slice(&[0x12, 0x34, 0x40, 0, 64, proto, 0, 0]);
            ip.extend_from_slice(&SRC4);
            ip.extend_from_slice(&DST4);
            let sum = checksum(&[&ip]);
            ip[10..12].copy_from_slice(&sum.to_be_bytes());
            [&MACS[..], &[8, 0], &ip, &l4].concat()
        }

        /// An Ethernet frame with IPv6 and `l4`.
        pub(super) fn v6(proto: u8, l4: Vec<u8>) -> Vec<u8> {
            let len = u16::try_from(l4.len()).unwrap();
            let pseudo = [
                &SRC6[..],
                &DST6,
                &u32::from(len).to_be_bytes(),
                &[0, 0, 0, proto],
            ]
            .concat();
            let l4 = summed(proto, &pseudo, l4);
            let mut ip = vec![0x60, 0, 0, 0];
            ip.extend_from_slice(&len.to_be_bytes());
            ip.extend_from_slice(&[proto, 64]);
            ip.extend_from_slice(&SRC6);
            ip.extend_from_slice(&DST6);
            [&MACS[..], &[0x86, 0xdd], &ip, &l4].concat()
        }

        /// The frames: an ACK, a SYN (MSS 1460, SACK, timestamps, window
        /// scale), a small datagram, an IPv4 packet too large for a path of
        /// 1500 bytes (1446 inside the tunnel), a full IPv6 segment that
        /// fits it, and tunnel packets as an uplink gets them (for this
        /// host, UDP to port 51822, VXLAN, a full frame inside, over IPv4
        /// and IPv6; one with CE outside around a tagged IPv4 ECT(0) frame,
        /// which the first run writes).
        pub(super) fn frames() -> Vec<(&'static str, Vec<u8>)> {
            let syn = [
                2, 4, 0x05, 0xb4, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 3, 3, 7,
            ];
            let mut tunnel = udp(1472);
            tunnel[2..4].copy_from_slice(&51822u16.to_be_bytes());
            tunnel[8..16].copy_from_slice(&[8, 0, 0, 0, 0x12, 0x34, 0x56, 0]);
            let mut tunnel6 = tunnel.clone();
            tunnel6.truncate(8 + 1452);
            tunnel6[4..6].copy_from_slice(&(8u16 + 1452).to_be_bytes());
            // The ECN bits of the IPv4 header at `ip`, its checksum anew.
            let ecn = |f: &mut Vec<u8>, ip: usize, ecn: u8| {
                f[ip + 1] = (f[ip + 1] & !3) | ecn;
                f[ip + 10..ip + 12].fill(0);
                let sum = checksum(&[&f[ip..ip + 20]]);
                f[ip + 10..ip + 12].copy_from_slice(&sum.to_be_bytes());
            };
            let mut inner = v4(UDP, udp(1400));
            ecn(&mut inner, 14, 2);
            inner.splice(12..12, [0x81, 0, 0, 30]);
            let mut marked = udp(0);
            marked[2..4].copy_from_slice(&51822u16.to_be_bytes());
            marked.extend_from_slice(&[8, 0, 0, 0, 0x12, 0x34, 0x56, 0]);
            marked.extend(inner);
            let len = u16::try_from(marked.len()).unwrap();
            marked[4..6].copy_from_slice(&len.to_be_bytes());
            let mut marked = v4(UDP, marked);
            marked[40..42].fill(0);
            ecn(&mut marked, 14, 3);
            vec![
                ("TCP ACK", v4(TCP, tcp(ACK, &TS, 0))),
                ("TCP SYN, options", v4(TCP, tcp(SYN, &syn, 0))),
                ("UDP 64 B", v4(UDP, udp(64))),
                ("IPv4 1500 B (UDP)", v4(UDP, udp(1472))),
                ("IPv6 TCP 1446 B", v6(TCP, tcp(ACK, &TS, 1374))),
                ("tunnel packet 1500 B", for_this_host(v4(UDP, tunnel))),
                (
                    "tunnel packet over IPv6 1500 B",
                    for_this_host(v6(UDP, tunnel6)),
                ),
                ("tunnel packet, CE", for_this_host(marked)),
            ]
        }

        /// The programs, from none to many blocks: those of a tunnel
        /// (outgoing as it gets more blocks), of an uplink, of a trunk port.
        fn programs() -> Vec<(&'static str, HookSpec)> {
            let egress = HookSpec::new(Direction::Egress);
            let ingress = HookSpec::new(Direction::Ingress);
            let mss_frag = HookSpec {
                mss: Some(MSS),
                frag: Some(1446),
                ..egress.clone()
            };
            let many: Vec<(u16, TcAction)> = (1..=300)
                .map(|v| (v, TcAction::Translate(v + 1000)))
                .collect();
            vec![
                ("empty", egress.clone()),
                (
                    "MSS (tunnel, in)",
                    HookSpec {
                        mss: Some(MSS),
                        ..ingress.clone()
                    },
                ),
                (
                    "MSS (tunnel, out)",
                    HookSpec {
                        mss: Some(MSS),
                        ..egress.clone()
                    },
                ),
                ("MSS + frag (tunnel, out)", mss_frag.clone()),
                (
                    "MSS + frag + NAT (tunnel, out)",
                    HookSpec {
                        nat: Some(51822),
                        ..mss_frag.clone()
                    },
                ),
                (
                    "+ split horizon, DHCP, breakout (tunnel, out)",
                    HookSpec {
                        split: split(false),
                        dhcp: dhcp(),
                        nat: Some(51822),
                        breakout: tunnel_out(),
                        ..mss_frag.clone()
                    },
                ),
                (
                    "NAT (tunnel, out)",
                    HookSpec {
                        nat: Some(51822),
                        ..egress.clone()
                    },
                ),
                (
                    "learn, 1 client (uplink, in)",
                    HookSpec {
                        learn: Some(learn(false, false)),
                        ..ingress.clone()
                    },
                ),
                (
                    "learn, 4 ports of 300 clients (uplink, in)",
                    HookSpec {
                        learn: Some(learn(false, true)),
                        ..ingress.clone()
                    },
                ),
                (
                    "rehash, 1 port (uplink, in)",
                    HookSpec {
                        rehash: Some(rehash(false, false)),
                        ..ingress.clone()
                    },
                ),
                (
                    "learn + rehash, 1 client (uplink, in)",
                    HookSpec {
                        learn: Some(learn(false, false)),
                        rehash: Some(rehash(false, false)),
                        ..ingress.clone()
                    },
                ),
                (
                    "ECN, 1 port (uplink, in)",
                    HookSpec {
                        ecn: Some(rehash(false, false)),
                        ..ingress.clone()
                    },
                ),
                (
                    "learn + rehash + ECN, 1 client (uplink, in)",
                    HookSpec {
                        learn: Some(learn(false, false)),
                        rehash: Some(rehash(false, false)),
                        ecn: Some(rehash(false, false)),
                        ..ingress.clone()
                    },
                ),
                (
                    "learn + rehash + ECN, IPv6 too, 1 client (uplink, in)",
                    HookSpec {
                        learn: Some(Learn {
                            v6: true,
                            ..learn(false, false)
                        }),
                        rehash: Some(TunnelPackets {
                            v6: true,
                            ..rehash(false, false)
                        }),
                        ecn: Some(TunnelPackets {
                            v6: true,
                            ..rehash(false, false)
                        }),
                        ..ingress.clone()
                    },
                ),
                (
                    "VLAN, 300 rules (trunk, in)",
                    HookSpec {
                        vlan: many,
                        ..ingress.clone()
                    },
                ),
                (
                    "VLAN + breakout, 2 exceptions (trunk, in)",
                    HookSpec {
                        vlan: vec![(130, TcAction::Translate(30)), (30, TcAction::Drop)],
                        breakout: trunk_in(2),
                        ..ingress.clone()
                    },
                ),
                (
                    "VLAN + breakout, 256 exceptions (trunk, in)",
                    HookSpec {
                        vlan: vec![(130, TcAction::Translate(30)), (30, TcAction::Drop)],
                        breakout: trunk_in(crate::breakout::MAX_EXCEPT as u32),
                        ..ingress
                    },
                ),
                (
                    "VLAN + DHCP + breakout, 6 routers (trunk, out)",
                    HookSpec {
                        vlan: vec![(30, TcAction::Translate(130))],
                        dhcp: dhcp(),
                        breakout: trunk_out(6),
                        ..egress.clone()
                    },
                ),
                (
                    "breakout (port of a router, out)",
                    HookSpec {
                        breakout: to_router(true),
                        ..egress
                    },
                ),
                (
                    "devices (trunk or tunnel, in)",
                    HookSpec {
                        neigh: Some(Neigh {
                            untagged_vid: None,
                            claims: None,
                        }),
                        ..HookSpec::new(Direction::Ingress)
                    },
                ),
                (
                    "devices + broadcast count (trunk or tunnel, in)",
                    HookSpec {
                        neigh: Some(Neigh {
                            untagged_vid: None,
                            claims: None,
                        }),
                        count: true,
                        ..HookSpec::new(Direction::Ingress)
                    },
                ),
            ]
        }

        /// The median of `values`.
        fn median(mut values: Vec<u32>) -> u32 {
            values.sort_unstable();
            values[values.len() / 2]
        }

        /// Loads `spec` (both maps it may need, made here) with the
        /// capabilities of the service.
        fn load_measured(spec: &HookSpec, maps: Maps<'_>) -> OwnedFd {
            restricted(|| load(spec, maps)).unwrap()
        }

        /// Only the frames through a veth pair ([`through_veth`]):
        /// `scripts/bpf-cost.sh --veth`, to repeat it.
        #[test]
        #[ignore = "a measurement: scripts/bpf-cost.sh --veth"]
        fn veth_only() {
            let learn = learn_map();
            let routers =
                restricted(|| Map::lru_hash(ROUTERS6_MAP, 8, 8, ROUTERS6_MAP_SIZE).unwrap());
            let maps = Maps {
                learn: Some(learn.fd()),
                routers6: Some(routers.fd()),
                count: None,
                storm: None,
                neigh: None,
                claims: None,
                pacer: None,
                lanes: None,
                reseq: None,
                relay: None,
                check: None,
                table: None,
                headers: None,
                bundle: None,
                limit: None,
            };
            let veth = through_veth(&maps);
            println!("--- bpf-cost begin ---");
            println!("{veth}");
            println!("--- bpf-cost end ---");
        }

        /// ns per run of each program on each frame, in both variants
        /// (the direct one where the kernel takes it): the mean of
        /// [`REPEAT`] runs on one skb (the frame as the first run left it),
        /// and the first run on a fresh frame (single runs: their median;
        /// with the kernel's timer around it); whether the first run
        /// changed the frame or did not let it pass. Then frames through a
        /// veth pair ([`through_veth`]).
        #[test]
        #[ignore = "a measurement: scripts/bpf-cost.sh"]
        fn per_block() {
            use crate::sys::hook::{
                COUNT_MAP, COUNT_MAP_SIZE, DHCP_KEY_SIZE, DHCP_MAP, DHCP_MAP_SIZE,
                DHCP_SCRATCH_MAP, DHCP_VALUE_SIZE, NEIGH_KEY_SIZE, NEIGH_MAP, NEIGH_MAP_SIZE,
                NEIGH_VALUE_SIZE,
            };
            let learn = learn_map();
            let routers =
                restricted(|| Map::lru_hash(ROUTERS6_MAP, 8, 8, ROUTERS6_MAP_SIZE).unwrap());
            // The counters and the maps of the devices (their programs).
            let (count, addresses, requests, scratch) = restricted(|| {
                (
                    Map::percpu_hash(COUNT_MAP, 8, 8, COUNT_MAP_SIZE).unwrap(),
                    Map::lru_hash(NEIGH_MAP, NEIGH_KEY_SIZE, NEIGH_VALUE_SIZE, NEIGH_MAP_SIZE)
                        .unwrap(),
                    Map::lru_hash(DHCP_MAP, DHCP_KEY_SIZE, DHCP_VALUE_SIZE, DHCP_MAP_SIZE).unwrap(),
                    Map::percpu_array(DHCP_SCRATCH_MAP, DHCP_VALUE_SIZE, 1).unwrap(),
                )
            });
            let maps = Maps {
                learn: Some(learn.fd()),
                routers6: Some(routers.fd()),
                count: Some(count.fd()),
                storm: None,
                claims: None,
                neigh: Some(NeighMaps {
                    addresses: addresses.fd(),
                    requests: requests.fd(),
                    scratch: scratch.fd(),
                }),
                pacer: None,
                lanes: None,
                reseq: None,
                relay: None,
                check: None,
                table: None,
                headers: None,
                bundle: None,
                limit: None,
            };
            let specs: Vec<(String, HookSpec, OwnedFd)> = programs()
                .into_iter()
                .flat_map(|(what, spec)| {
                    Access::ALL.map(|access| {
                        let what = match access {
                            Access::Helper => what.to_string(),
                            Access::Direct => format!("{what}, direct"),
                        };
                        (
                            what,
                            HookSpec {
                                access,
                                ..spec.clone()
                            },
                        )
                    })
                })
                .map(|(what, spec)| {
                    let prog = load_measured(&spec, maps);
                    (what, spec, prog)
                })
                .collect();
            let frames = frames();
            let unspec = TC_ACT_UNSPEC as u32;
            let mut repeated = Vec::new();
            let mut first = Vec::new();
            for (what, spec, prog) in &specs {
                let came_in_on = if spec.direction == Direction::Egress {
                    TRUNK
                } else {
                    0
                };
                let (mut row, mut row1) = (Vec::new(), Vec::new());
                for (frame_is, frame) in &frames {
                    let run = |repeat| test_run_repeat(prog, frame, came_in_on, repeat).unwrap();
                    let once = run(1);
                    let changed = once.ret != unspec || once.out != *frame;
                    let mark = if changed { "*" } else { "" };
                    let ns = median((0..CALLS).map(|_| run(REPEAT).ns).collect());
                    let ns1 = median((0..SINGLE).map(|_| run(1).ns).collect());
                    row.push(format!("{ns}{mark}"));
                    row1.push(format!("{ns1}{mark}"));
                    // What the measurement stands on: the SYN clamped, the
                    // packet too large split (the frame keeps its first
                    // part), the rest passed as it is.
                    if spec.mss.is_some() && spec.direction == Direction::Ingress {
                        assert_eq!(
                            changed,
                            *frame_is == "TCP SYN, options",
                            "{what}: {frame_is}"
                        );
                    }
                    if spec.frag.is_some() && *frame_is == "IPv4 1500 B (UDP)" {
                        assert!(once.out.len() < frame.len(), "{what}: not split");
                    }
                }
                let insns = program(spec).len();
                repeated.push(format!("| {what} | {insns} | {} |", row.join(" | ")));
                first.push(format!("| {what} | {insns} | {} |", row1.join(" | ")));
            }
            let names: Vec<&str> = frames.iter().map(|(n, _)| *n).collect();
            let head = format!("| Program | Instructions | {} |", names.join(" | "));
            let line = format!("|---|---:|{}", "---:|".repeat(names.len()));
            let veth = through_veth(&maps);
            println!("--- bpf-cost begin ---");
            println!(
                "ns per run, the mean of {REPEAT} runs on one frame (median of {CALLS} calls):"
            );
            println!();
            println!("{head}\n{line}\n{}", repeated.join("\n"));
            println!();
            println!(
                "The first run on a fresh frame, ns (median of {SINGLE} calls of one run each; \
                 the kernel's timer and a softirq the run raised included):"
            );
            println!();
            println!("{head}\n{line}\n{}", first.join("\n"));
            println!();
            println!("{veth}");
            println!("--- bpf-cost end ---");
        }

        /// Frames per block: one measurement of one way.
        const VETH_BLOCK: usize = 4_000;
        /// Rounds per program and tap: each way one block, in an order
        /// turned every round.
        const VETH_ROUNDS: usize = 151;

        /// How a measured program hangs on the far end of the veth pair.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        enum Way {
            /// No program: no clsact qdisc, no TCX link (the floor of the
            /// receive path).
            None,
            /// A filter of `cls_bpf` on a clsact qdisc, at the place of the
            /// programs of wanderlan.
            ClsBpf,
            /// A TCX link, no clsact qdisc.
            Tcx,
        }

        /// The median of `values` and a 95 % confidence interval for it
        /// (order statistics: the ranks of a binomial at 1.96 standard
        /// deviations around the middle).
        fn median_ci(mut values: Vec<i64>) -> (i64, i64, i64) {
            values.sort_unstable();
            let n = values.len();
            #[allow(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                clippy::cast_precision_loss
            )]
            let k = ((n as f64 - 1.96 * (n as f64).sqrt()) / 2.0)
                .floor()
                .max(0.0) as usize;
            (values[n / 2], values[k], values[n - 1 - k])
        }

        /// The program of a trunk port with a local breakout (incoming: its
        /// VLAN rules and breakouts), in both variants, and the empty
        /// program, on the ingress of the far end of a veth pair, as a
        /// filter of `cls_bpf` and through a TCX link (where the kernel
        /// has TCX): ns per frame sent (an AF_PACKET send through the
        /// pair, the receive path of the far end in the same call), the
        /// frames for an address the breakout keeps (it does not write
        /// them), without and with a tap there (a packet socket that takes
        /// every frame: the frames are clones). A program that writes the
        /// frame directly gets a prologue from the verifier that copies a
        /// cloned frame first; the one with helpers copies it only where it
        /// writes. Every round sends a block through each way of a program
        /// right after each other (with the empty program also through no
        /// program at all), in an order turned every round, so that what
        /// the box does meanwhile (other load, its clock) shows in every
        /// way alike; the difference of two ways is taken per round, and
        /// its median with a 95 % confidence interval tells whether one is
        /// faster beyond the noise. As a table (markdown).
        #[allow(unsafe_code)]
        fn through_veth(maps: &Maps<'_>) -> String {
            use std::os::fd::{AsFd as _, AsRawFd as _, FromRawFd as _};

            use crate::sys::NetOps as _;
            use crate::sys::netlink::Netlink;
            use crate::sys::tc::TcOps as _;
            const PROG: &str = "VLAN + breakout, 2 exceptions (trunk, in)";
            /// A packet socket on interface `index` (all protocols).
            fn socket(index: u32) -> OwnedFd {
                // SAFETY: plain socket calls; results checked.
                unsafe {
                    let all = i32::from((libc::ETH_P_ALL as u16).to_be());
                    let fd = libc::socket(libc::AF_PACKET, libc::SOCK_RAW, all);
                    assert!(fd >= 0, "socket");
                    let mut addr: libc::sockaddr_ll = std::mem::zeroed();
                    addr.sll_family = libc::AF_PACKET as u16;
                    addr.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
                    addr.sll_ifindex = i32::try_from(index).unwrap();
                    let len = std::mem::size_of::<libc::sockaddr_ll>() as u32;
                    assert_eq!(libc::bind(fd, (&raw const addr).cast(), len), 0, "bind");
                    // Room for every frame of a block, so that each is
                    // cloned (a full socket takes none).
                    let size: libc::c_int = 64 << 20;
                    libc::setsockopt(
                        fd,
                        libc::SOL_SOCKET,
                        libc::SO_RCVBUFFORCE,
                        (&raw const size).cast(),
                        4,
                    );
                    OwnedFd::from_raw_fd(fd)
                }
            }
            /// Reads every frame waiting on the tap.
            fn drain(fd: &OwnedFd) {
                let mut buf = [0u8; 2048];
                // SAFETY: `buf` lives for the call, with its length.
                while unsafe {
                    libc::recv(
                        fd.as_raw_fd(),
                        buf.as_mut_ptr().cast(),
                        buf.len(),
                        libc::MSG_DONTWAIT,
                    )
                } > 0
                {}
            }
            let spec = programs()
                .into_iter()
                .find(|(what, _)| *what == PROG)
                .map(|(_, spec)| spec)
                .unwrap();
            // To an address the breakout keeps, in its untagged VLAN (30).
            let frame = frames()
                .into_iter()
                .find(|(what, _)| *what == "UDP 64 B")
                .map(|(_, f)| f)
                .unwrap();
            // The empty program (the floor of a program), then the program
            // in both variants.
            let empty = restricted(|| load(&HookSpec::new(Direction::Ingress), *maps)).unwrap();
            let mut progs: Vec<(String, OwnedFd)> = vec![("empty program".into(), empty)];
            progs.extend(Access::ALL.into_iter().map(|access| {
                let spec = HookSpec {
                    access,
                    ..spec.clone()
                };
                let what = match access {
                    Access::Helper => format!("{PROG}, helpers"),
                    Access::Direct => format!("{PROG}, direct"),
                };
                (what, load_measured(&spec, *maps))
            }));
            let tcx = crate::sys::tcx::kernel_has_tcx();
            let rows = crate::sys::bpf::restricted_async_out(|| async {
                let net = Netlink::connect().unwrap();
                net.create_veth("wlcosta", "wlcostb", [2, 0, 0, 0, 0xc0, 1])
                    .await
                    .unwrap();
                let index = |name: &'static str| {
                    let net = &net;
                    async move {
                        net.links()
                            .await
                            .unwrap()
                            .into_iter()
                            .find(|l| l.name == name)
                            .unwrap()
                            .index
                    }
                };
                let (a, b) = (index("wlcosta").await, index("wlcostb").await);
                for link in [a, b] {
                    let up = crate::sys::LinkUpdate {
                        up: Some(true),
                        ..crate::sys::LinkUpdate::default()
                    };
                    net.update_link(link, &up).await.unwrap();
                }
                let tx = socket(a);
                let mut clsact = false;
                let mut rows = Vec::new();
                for (k, (what, prog)) in progs.iter().enumerate() {
                    let mut ways = vec![Way::ClsBpf];
                    if tcx.is_ok() {
                        ways.push(Way::Tcx);
                    }
                    if k == 0 {
                        ways.insert(0, Way::None);
                    }
                    for tap in [false, true] {
                        // ns per frame of each way, by round.
                        let mut ns = vec![Vec::new(); ways.len()];
                        for round in 0..VETH_ROUNDS {
                            let mut order: Vec<usize> = (0..ways.len()).collect();
                            order.rotate_left(round % ways.len());
                            if (round / ways.len()) % 2 == 1 {
                                order.reverse();
                            }
                            for w in order {
                                // Only what this way has on the far end.
                                if ways[w] != Way::ClsBpf && clsact {
                                    net.del_clsact(b).await.unwrap();
                                    clsact = false;
                                }
                                let mut link = None;
                                match ways[w] {
                                    Way::ClsBpf => {
                                        if !clsact {
                                            net.add_clsact(b).await.unwrap();
                                            clsact = true;
                                        }
                                        let fd = u32::try_from(prog.as_raw_fd()).unwrap();
                                        net.set_bpf(
                                            "attach the measured program",
                                            b,
                                            Direction::Ingress,
                                            (
                                                crate::sys::hook::HOOK_PRIO,
                                                crate::sys::hook::HOOK_HANDLE,
                                            ),
                                            fd,
                                            "wl measured".into(),
                                        )
                                        .await
                                        .unwrap();
                                    }
                                    Way::Tcx => {
                                        link = Some(
                                            crate::sys::tcx::link_create(
                                                b,
                                                Direction::Ingress,
                                                prog.as_fd(),
                                                None,
                                            )
                                            .unwrap(),
                                        );
                                    }
                                    Way::None => {}
                                }
                                let tap_fd = tap.then(|| socket(b));
                                let start = std::time::Instant::now();
                                for _ in 0..VETH_BLOCK {
                                    // SAFETY: `frame` lives for the call.
                                    let n = unsafe {
                                        libc::send(
                                            tx.as_raw_fd(),
                                            frame.as_ptr().cast(),
                                            frame.len(),
                                            0,
                                        )
                                    };
                                    assert_eq!(usize::try_from(n).ok(), Some(frame.len()));
                                }
                                let per = start.elapsed().as_nanos() / VETH_BLOCK as u128;
                                ns[w].push(i64::try_from(per).unwrap_or(i64::MAX));
                                if let Some(tap) = &tap_fd {
                                    drain(tap);
                                }
                                // (Detached as its descriptor closes.)
                                drop(link);
                            }
                        }
                        let tap = if tap { "with a tap" } else { "without a tap" };
                        for (w, way) in ways.iter().enumerate() {
                            let (median, low, high) = median_ci(ns[w].clone());
                            let way = match way {
                                Way::None => "no program",
                                Way::ClsBpf => "cls_bpf",
                                Way::Tcx => "TCX",
                            };
                            let what = if way == "no program" {
                                "–"
                            } else {
                                what.as_str()
                            };
                            rows.push(format!(
                                "| {what} | {tap} | {way} | {median} ({low}–{high}) |"
                            ));
                        }
                        // The differences, round by round.
                        let diff = |x: usize, y: usize| {
                            let d: Vec<i64> =
                                ns[x].iter().zip(&ns[y]).map(|(p, q)| p - q).collect();
                            let (median, low, high) = median_ci(d);
                            format!("{median} ({low} to {high})")
                        };
                        let at = |way| ways.iter().position(|w| *w == way);
                        if let (Some(c), Some(t)) = (at(Way::ClsBpf), at(Way::Tcx)) {
                            rows.push(format!(
                                "| {what} | {tap} | cls_bpf − TCX | {} |",
                                diff(c, t)
                            ));
                        }
                        if let Some(z) = at(Way::None) {
                            for (way, name) in [(Way::ClsBpf, "cls_bpf"), (Way::Tcx, "TCX")] {
                                if let Some(w) = at(way) {
                                    rows.push(format!(
                                        "| {what} | {tap} | {name} − no program | {} |",
                                        diff(w, z)
                                    ));
                                }
                            }
                        }
                    }
                }
                net.delete_link(a).await.unwrap();
                rows
            });
            let no_tcx = match tcx {
                Ok(()) => String::new(),
                Err(why) => format!(" ({why}: only cls_bpf)"),
            };
            format!(
                "Frames through a veth pair{no_tcx}, ns per frame sent: an AF_PACKET send of the UDP frame of 64 bytes to an address the breakout keeps, the program on the ingress of the far end as a filter of cls_bpf on a clsact qdisc or through a TCX link without a qdisc, its receive path in the same call; without and with a tap on the far end (a packet socket that takes every frame: they arrive cloned). {VETH_ROUNDS} rounds of a block of {VETH_BLOCK} frames per way, the ways of a program right after each other in an order turned every round: the median of the rounds and, in brackets, its 95 % confidence interval; a difference is taken round by round (a confidence interval that does not hold 0 says one way is faster beyond the noise):\n\n| Program | Tap | Attached | ns per frame |\n|---|---|---|---:|\n{}",
                rows.join("\n")
            )
        }
    }
}
