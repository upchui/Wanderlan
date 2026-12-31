//! The bridge part of the local breakouts, in eBPF.
//!
//! A local breakout sends the frames of a VLAN that leave the network to a
//! router of the box instead (its veth pair, [`crate::breakout`]): the
//! destination MAC of such a frame is rewritten to that of the router, and
//! the bridge delivers it to the router's port. Nothing of a router reaches
//! a tunnel, nor a router anything but its own frames. Older versions did
//! that with the table `bridge wanderlan-breakout` of nftables (`nft_body`
//! in [`super::breakout`] of 1.1.x); these blocks ([`emit_ingress`],
//! [`emit_egress`]) of the programs of the ports ([`super::hook`]) do what
//! its rules did, as nftables 1.0 and 1.1 compile them and the kernel
//! evaluates them (`nft_do_chain_bridge`, `nft_set_pktinfo_ipv4_validate`,
//! `nft_set_pktinfo_ipv6_validate`, `ipv6_find_hdr`, `nft_payload_eval`,
//! `nft_meta_get_eval`, `nft_meta_bridge_get_eval`, `nft_dynset`):
//!
//! * incoming frames of a trunk port, after the VLAN rules (the prerouting
//!   hook of the bridge, priority -200, ran after tc ingress): the IPv6
//!   routers of the VLAN are learned (`learn6`), then the unicast frames
//!   that leave the network go to the router (`divert`);
//! * incoming frames of a tunnel: the routers are learned;
//! * outgoing frames of a tunnel, of a trunk port and of the port of a
//!   router, before the VLAN rules (the forward hook saw the VLAN of the
//!   bridge): the drops of the chains `forward`, `from_port` and
//!   `to_port`. Only frames the bridge forwards (they came in on an
//!   interface, `ingress_ifindex`): the forward hook never saw those of the
//!   box itself, which it sends through its local output.
//!
//! The VLAN of a frame (`vlan id V`, `ether type != 8021q meta ibrpvid V`):
//! where the frame has a tag in its metadata (the receive path takes it out
//! of the frame before tc ingress), nftables reads the tag in the place of
//! the Ethernet type (`nft_payload_copy_vlan`): a tag of 802.1Q is the VLAN
//! of its ID; one of another protocol (802.1ad) is no 802.1Q, so the frame
//! counts as untagged, in the VLAN of the port's PVID (`untagged_vid`).
//! Without one the Ethernet type in the frame decides, which for an IP
//! frame is never 802.1Q: the PVID. The IPv6 rules learn routers only from
//! frames of a tag of 802.1Q and from untagged ones (`vlan type ip6`, `ether
//! type ip6`: in the place of the Ethernet type nftables reads the tag's
//! protocol, never IPv6).
//!
//! The transport header (`meta l4proto`, `tcp dport`, `udp sport`, `icmpv6
//! type`, `@th`) is there only where the Ethernet type in the frame is IPv4
//! or IPv6 and the header valid, as the bridge family validates it: IPv4
//! version 4, a header of at least 20 bytes, the length of the packet not
//! below it and within the frame (no checksum), the fragment offset kept;
//! IPv6 version 6, the payload within the frame, the extension headers
//! walked as `ipv6_find_hdr` walks them for nftables (hop-by-hop, routing,
//! destination options and fragment headers of offset 0 skipped wherever
//! they are; an authentication header ends the walk as the protocol; a
//! later fragment gives the protocol after its header, unless that is an
//! extension header: none). A field of it is read only from a first
//! fragment and within the frame. The protocol of a later fragment counts
//! for `meta l4proto` alone. `meta protocol` is the protocol of the frame
//! (`__sk_buff.protocol`, behind a tag in the metadata); `ip daddr` and
//! `ip6 daddr` are read from the network header without any validation.
//!
//! Incoming, on a trunk port and a tunnel (prerouting):
//!
//! * learning (`icmpv6 type nd-router-advert add @gw6_<id> { ether saddr
//!   }`, the same for `nd-neighbor-advert @th,32,1 1`): IPv6 in a VLAN of
//!   `learn6`, a router advertisement or a neighbour advertisement with the
//!   router flag (the top bit of byte 4 of ICMPv6), valid as RFC 4861 wants
//!   it (7.1.2, 6.1.2: a hop limit of 255, code 0, the length of its
//!   fields; a router advertisement from a link-local address, a neighbour
//!   advertisement to a group not solicited; the checksum, the options and
//!   the target are not looked at); its source MAC under the number of the
//!   VLAN into [`super::hook::ROUTERS6_MAP`] with the time, where it is not
//!   there or older than half of [`super::hook::ROUTERS6_TIMEOUT_SECS`]
//!   (unlike `add` to a set with a timeout, which left an element that
//!   counts as it was: a router that keeps advertising never drops out), a
//!   new one only within the share of its VLAN
//!   ([`super::hook::ROUTERS6_PER_VLAN`] in half the timeout). Not from a
//!   source MAC the bridge drops before prerouting (multicast, zero);
//! * only unicast frames go on (`meta pkttype { broadcast, multicast }
//!   accept`: `skb->pkt_type`, the same at tc ingress), and only of a trunk
//!   port (`iifname != @trunks accept`: only its program diverts);
//! * per VLAN (`jump bo_<id>`), the first rule that matches rewrites the
//!   destination MAC (`ether daddr set`: `bpf_skb_store_bytes`, no checksum)
//!   and the frame passes on: IPv4 (`meta protocol ip`) to 192.0.0.8 TCP
//!   port 2869 (UPnP), UDP to port 5351 (NAT-PMP, any address), anything to
//!   192.0.0.8 with port forwards (the answers to the box); IPv4 to
//!   any address outside `keep4`; IPv6 to a router learned in the VLAN (its
//!   destination MAC in the map, not older than the timeout) and to any
//!   address outside `keep6` and outside the /48 of its source (the
//!   prefixes of the network itself: its other VLANs, the server site; a
//!   neighbour in the same /48 of a provider stays in the tunnel too; 1.1.x
//!   sent all of it out). All of them write the same MAC: the cheapest is
//!   looked at first.
//!
//! Outgoing, frames the bridge forwards (forward), each condition a drop:
//!
//! * a tunnel: from a breakout port (`from_port`: `oifname != @trunks
//!   drop`); from a trunk port tagged (802.1Q) in a VLAN with UPnP of its own
//!   with UDP to port 1900 (`iifname {trunks} vlan id V udp dport 1900
//!   oifname != @trunks oifname != @ports drop`); to a router MAC (`ether
//!   daddr @routermacs oifname != @ports drop`);
//! * a trunk port: to a router MAC; tagged (802.1Q) in such a VLAN with UDP
//!   from port 1900, from neither a trunk port nor a breakout port (`inner`);
//!   from a breakout port (`from_port`): a frame to the SSDP group
//!   (`01:00:5e:7f:ff:fa`) with UDP from port 1900 passes where its router
//!   answers UPnP; a broadcast that is no ARP, a multicast frame with a
//!   transport protocol other than ICMPv6, a multicast ICMPv6 frame (first
//!   fragment) whose type is neither 135 nor 136 is dropped. That last
//!   rule reads `ether type ip6` in the place nftables reads the protocol
//!   of a tag in the metadata: where the frame leaves the trunk tagged, it
//!   never matches. Broadcast and multicast as `meta pkttype` says them,
//!   from the destination MAC (`eth_type_trans` set `skb->pkt_type` from it
//!   where the frame came in);
//! * the port of a router (`to_port`): from a port other than a trunk port;
//!   to a MAC other than the router's, but SSDP to the group with UDP to
//!   port 1900 where the router answers UPnP.
//!
//! Incoming, on the port of a router ([`BreakoutHook::tag`]), which the
//! table had nothing for: its frames, untagged, get the tag of the VLAN of
//! the port in their metadata, as the bridge gives it to them by the PVID a
//! moment later (`__allowed_ingress`). In between is the prerouting hook of
//! the bridge: with `br_netfilter` and `bridge-nf-call-iptables` it takes
//! every untagged IP frame through connection tracking and all prerouting
//! chains of the box, also those of connections on the fast path, which the
//! box is through with. A tagged one passes it as it is (`br_nf_pre_routing`,
//! `bridge-nf-filter-vlan-tagged` 0), as the frames of the devices do on a
//! tagged trunk. Only where the bridge does that: elsewhere there is no
//! program for it. The port of a box interface ([`crate::boxif`]) has the
//! same one: connection tracking put the fragments of a large packet of the
//! box together there, and the bridge cuts a packet that has a tag by then
//! no more (`br_nf_post_routing`), so it was too large for every port.
//!
//! Incoming, on a trunk port ([`super::hook::HookSpec::tag_fragments`],
//! also without any breakout): the same for the untagged fragments of the
//! devices ([`emit_fragments`]), again only where the bridge hands untagged
//! frames to netfilter. Connection tracking puts them together there, the
//! bridge gives the whole the tag of the PVID, and `br_nf_post_routing`
//! cuts only untagged frames again: too large for every port, lost. The
//! other untagged frames of the devices go through netfilter as before.
//!
//! Where it differs, harmless: the map holds
//! [`super::hook::ROUTERS6_MAP_SIZE`] routers of all VLANs, the oldest go
//! when it is full (the sets held 64 per VLAN, and took no more), and a
//! VLAN learns a few new ones in half the timeout (the devices of one VLAN
//! push the routers of the others out no more); only an advertisement RFC
//! 4861 takes teaches a router (the rules took any); IPv6 with
//! more than 8 extension headers, IPv4 of a length 0 (BIG TCP) have no
//! transport header here; the frames the box routes into the bridge keep
//! the interface they came in on, so they count as forwarded; a router
//! advertisement the bridge would not pass to prerouting for another reason
//! (a port that does not forward, a link-local destination) still teaches
//! its router; the Ethernet type in the frame and `__sk_buff.protocol`
//! agree (`eth_type_trans` set one from the other).
//!
//! What it costs (the test `what_frames_cost` counts it): incoming, a frame
//! that is no IP leaves after 3 or 4 instructions, an IP frame of another
//! VLAN after 12 to 18, an IPv4 broadcast or multicast frame of the VLAN
//! after 9, all from the metadata. A frame of a VLAN of a breakout costs
//! one `bpf_skb_load_bytes` of its headers (Ethernet, IP and 8 bytes after
//! it; where the frame is shorter, a second one of less) and a tree over
//! the ranges kept (IPv4: comparisons of 32 bits; IPv6: of the upper 64
//! bits, then the lower ones where a range ends within them), IPv6 to a
//! public address the lookup of its router: 33 to 90 instructions. Only
//! ICMPv6, extension headers and IP options load more. Outgoing, a frame
//! of the box itself leaves after 2 instructions, one from a breakout port
//! into a tunnel after 3; a forwarded one costs a load of its destination
//! MAC (where router MACs are dropped) and the comparisons of its interface
//! and tag (15 to 29 instructions); a frame that may be SSDP (by its
//! interface and VLAN) or comes from a breakout port loads its headers
//! instead, in the same one load (60 to 80). The direct variant (see
//! [`super::hookgen`]) reads the headers in the frame (r8 points to them,
//! where the helper loaded them where the frame is not linear that far);
//! the extension headers and the transport header behind IP options stay
//! with the helper, and so does the rewrite of the destination MAC of a
//! frame for the router, in both variants.

use std::collections::BTreeMap;

use super::bpf::*;
use super::fwcheck_hook;
use super::hook::{BreakoutHook, Divert, ROUTERS6_PER_VLAN, ROUTERS6_TIMEOUT_SECS, ToPort};
use crate::breakout::ROUTER_ADDRESS;
use crate::fwcheck::{FAMILY_V4, FAMILY_V6};
use crate::upnp::{IGD_PORT, NATPMP_PORT, SSDP_PORT};

/// The IPv4 header without options, the IPv6 header.
const IP: i32 = 20;
const IP6: i32 = 40;
/// What the first load takes of the transport header.
const TH: i32 = 8;
const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86dd;
const ETH_P_ARP: u16 = 0x0806;
const ETH_P_8021Q: u16 = 0x8100;
const PROTO_TCP: i32 = 6;
const PROTO_ICMPV6: i32 = 58;
/// The IPv6 extension headers `ipv6_find_hdr` walks (no next header, 59,
/// ends it as a protocol).
const HOP: i32 = 0;
const ROUTING: i32 = 43;
const FRAGMENT: i32 = 44;
const AUTH: i32 = 51;
const DEST: i32 = 60;
const EXT: [i32; 5] = [HOP, ROUTING, FRAGMENT, AUTH, DEST];
/// At most this many extension headers before the transport header.
const EXT_MAX: usize = 8;
/// ICMPv6: neighbour solicitation and advertisement, the router flag and
/// the solicited flag (byte 4) of an advertisement.
const ND_NEIGHBOR_SOLICIT: i32 = 135;
const ND_NEIGHBOR_ADVERT: i32 = 136;
const NA_ROUTER: i32 = 0x80;
const NA_SOLICITED: i32 = 0x40;
/// A router and a neighbour advertisement by their type and code (0) as
/// they are on the wire, and the shortest of each (RFC 4861, 4.2 and 4.4).
const RA_CODE_0: u16 = 134 << 8;
const NA_CODE_0: u16 = 136 << 8;
const RA_LEN: i32 = 16;
const NA_LEN: i32 = 24;
/// The MAC under which the map of the routers counts the share of a VLAN
/// ([`share`]): broadcast, which no frame teaches and none goes to as to a
/// router.
const SHARE_MAC: u64 = 0xffff_ffff_ffff;
/// The MAC address of the SSDP group (239.255.255.250).
const SSDP_MAC: [u8; 6] = [0x01, 0x00, 0x5e, 0x7f, 0xff, 0xfa];

/// The transport protocol as [`l4`] leaves it: the protocol, with this bit
/// for a fragment after the first (`meta l4proto` reads it, no field of the
/// header is there),
const LATER: i32 = 0x100;
/// or this where nftables finds no transport header.
const NO_L4: i32 = 0x200;
/// The VLAN of an incoming frame as [`vlan`] leaves it in r7: its ID, with
/// this bit where it is the PVID behind a tag of another protocol (for the
/// jumps, not for learning),
const OTHER_TAG: i32 = 0x1000;
/// or this where it has none of a breakout (and a mask for the jumps).
const NO_VLAN: i32 = 0x2000;
const DIVERT_MASK: i32 = 0x2fff;

// The stack. The start of the frame (62 bytes): there the IPv6 addresses
// (bytes 38 and 46) are aligned for loads of 8 bytes, the parts of the MACs
// read (0, 2, 6, 10) for theirs. Only helpers write it, away from the slots
// the blocks before spill into (`mss` at -16, `learn` from -512).
const S_HDR: i16 = -102;
/// What a helper loads of an extension header or the transport header.
const S_OPT: i16 = -24;
/// The key and the value of the map, the MAC of a rewrite: written with
/// stores of 8 bytes (spills, see `st8` in [`super::frag`]), then only
/// read, by helpers; no helper writes there after.
const S_KEY: i16 = -112;
const S_VAL: i16 = -120;
const S_MAC: i16 = -128;

/// How long a learned router counts, in nanoseconds.
const TIMEOUT_NS: u64 = ROUTERS6_TIMEOUT_SECS * 1_000_000_000;

/// True if the spec of a program needs the map of the IPv6 routers
/// ([`super::hook::ROUTERS6_MAP`]): it learns them or diverts IPv6.
pub fn uses_routers6(bo: &BreakoutHook) -> bool {
    !bo.learn6.is_empty() || bo.divert.iter().any(|d| d.keep6.is_some())
}

/// Interface indexes as sorted ranges (0 is none: the box itself; one that
/// is no `int` is no interface).
fn ifindexes(list: &[u32]) -> Vec<(i32, i32)> {
    ranges(
        list.iter()
            .filter_map(|&i| i32::try_from(i).ok())
            .filter(|&i| i > 0),
    )
}

/// VLAN IDs as sorted ranges (larger ones are none).
fn vids(list: &[u16]) -> Vec<(i32, i32)> {
    ranges(list.iter().map(|&v| i32::from(v)).filter(|&v| v <= 0x0fff))
}

/// `values` as sorted ranges of consecutive ones.
fn ranges(values: impl Iterator<Item = i32>) -> Vec<(i32, i32)> {
    let mut values: Vec<i32> = values.collect();
    values.sort_unstable();
    values.dedup();
    let mut out: Vec<(i32, i32)> = Vec::new();
    for v in values {
        match out.last_mut() {
            Some((_, last)) if v == *last + 1 => *last = v,
            _ => out.push((v, v)),
        }
    }
    out
}

/// `ranges` sorted, overlapping and touching ones joined.
fn merged<T: Copy + Ord>(mut ranges: Vec<(T, T)>, next: impl Fn(T) -> Option<T>) -> Vec<(T, T)> {
    ranges.retain(|(from, to)| from <= to);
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

/// To `to` for every value in `ranges`, the rest to `none`.
fn tree_to(a: &mut Asm, reg: u8, ranges: &[(i32, i32)], to: Label, none: Label) {
    let leaves: Vec<(i32, i32, Label)> = ranges.iter().map(|&(f, t)| (f, t, to)).collect();
    a.tree(reg, &leaves, none);
}

/// Reads the start of the frame: Ethernet, the IP header (IPv6 where `v6`,
/// else IPv4 without options) and [`TH`] bytes after it; where the frame is
/// shorter, Ethernet and the IP header, onto the stack ([`th`] tells them
/// apart by the length of the frame). On to `failed` where not even those
/// are there. (The longer load first: where it fails, the helper clears its
/// bytes, so for the verifier all of them are written on every way on, see
/// [`emit_egress`].) Directly ([`read`]): r8 points to them, in the frame
/// or on the stack.
fn load_ip(a: &mut Asm, access: Access, v6: bool, failed: Label) -> Bytes {
    let ip = if v6 { IP6 } else { IP };
    let short = a.label();
    let got = a.label();
    let h = read(a, access, (0, ETH + ip + TH), S_HDR, R8, short);
    a.ja(got);
    a.bind(short);
    load_bytes(a, 0, ETH + ip, S_HDR, failed);
    h.now_on_stack(a, S_HDR);
    a.bind(got);
    h
}

/// Reads the destination MAC of the frame (as [`load_ip`]); on to
/// `failed` where the frame is shorter.
fn load_mac(a: &mut Asm, access: Access, failed: Label) -> Bytes {
    read(a, access, (0, 6), S_HDR, R8, failed)
}

/// The transport header as nftables finds it for the bridge family (see
/// the module doc), of IPv6 where `v6`, else of IPv4 (by the Ethernet type
/// in the frame, loaded by [`load_ip`] of that family): r2 = its protocol
/// (with [`LATER`]), r9 = where it starts in the frame; on to `none` where
/// there is none (r9 set all the same, see [`emit_egress`]).
fn l4(a: &mut Asm, h: Bytes, v6: bool, none: Label) {
    let done = a.label();
    a.movi(R9, 0);
    h.ldx(a, Size::H, R2, 12);
    if v6 {
        a.jmpi(JNE, R2, be16(ETH_P_IPV6), none);
        // Version 6, the payload within the frame.
        h.ldx(a, Size::B, R2, 14);
        a.alui(RSH, R2, 4);
        a.jmpi(JNE, R2, 6, none);
        h.ldx(a, Size::H, R3, 18);
        a.swap16(R3);
        a.alui(ADD, R3, ETH + IP6);
        a.ldx(Size::W, R4, R6, SKB_LEN);
        a.jmp(JGT, R3, R4, none);
        walk(a, h, done, none);
    } else {
        // Version 4, a header of 20 bytes at least (r2: its length), the
        // length of the packet within the frame and not below it.
        a.jmpi(JNE, R2, be16(ETH_P_IP), none);
        h.ldx(a, Size::B, R2, 14);
        a.mov(R3, R2);
        a.alui(RSH, R3, 4);
        a.jmpi(JNE, R3, 4, none);
        a.alui(AND, R2, 0x0f);
        a.jmpi(JLT, R2, 5, none);
        a.alui(LSH, R2, 2);
        h.ldx(a, Size::H, R3, 16);
        a.swap16(R3);
        a.mov(R4, R3);
        a.alui(ADD, R4, ETH);
        a.ldx(Size::W, R5, R6, SKB_LEN);
        a.jmp(JGT, R4, R5, none);
        a.jmp(JLT, R3, R2, none);
        a.mov(R9, R2);
        a.alui(ADD, R9, ETH);
        // The protocol; the fragment offset.
        h.ldx(a, Size::H, R3, 20);
        a.swap16(R3);
        a.alui(AND, R3, 0x1fff);
        h.ldx(a, Size::B, R2, 23);
        a.jmpi(JEQ, R3, 0, done);
        a.alui(OR, R2, LATER);
    }
    a.bind(done);
}

/// [`l4`] into r7 ([`NO_L4`] where there is none).
fn l4_r7(a: &mut Asm, h: Bytes, v6: bool) {
    let none = a.label();
    let done = a.label();
    l4(a, h, v6, none);
    a.mov(R7, R2);
    a.ja(done);
    a.bind(none);
    a.movi(R7, NO_L4);
    a.bind(done);
}

/// The extension headers of IPv6 (the header on the stack) as
/// `ipv6_find_hdr` walks them for nftables: on to `done` with r2 the
/// protocol (with [`LATER`]) and r9 where its header starts, to `none`
/// where there is none. Each header is loaded as far as the kernel reads it
/// (2 bytes, 4 of a routing or fragment header): where they are not in the
/// frame, there is none.
fn walk(a: &mut Asm, h: Bytes, done: Label, none: Label) {
    h.ldx(a, Size::B, R2, 20);
    a.movi(R9, ETH + IP6);
    for _ in 0..EXT_MAX {
        let opt = a.label();
        let routing = a.label();
        let length = a.label();
        let fragment = a.label();
        let first = a.label();
        let auth = a.label();
        let next = a.label();
        a.jmpi(JEQ, R2, HOP, opt);
        a.jmpi(JEQ, R2, DEST, opt);
        a.jmpi(JEQ, R2, ROUTING, routing);
        a.jmpi(JEQ, R2, FRAGMENT, fragment);
        a.jmpi(JEQ, R2, AUTH, auth);
        // No extension header (also no next header, 59): the protocol.
        a.ja(done);
        // Hop-by-hop and destination options, routing: skipped by their
        // length.
        a.bind(opt);
        a.mov(R2, R9);
        load_at(a, S_OPT, 2, none);
        a.ja(length);
        a.bind(routing);
        a.mov(R2, R9);
        load_at(a, S_OPT, 4, none);
        a.bind(length);
        a.ldx(Size::B, R3, R10, S_OPT + 1);
        a.alui(ADD, R3, 1);
        a.alui(LSH, R3, 3);
        a.alu(ADD, R9, R3);
        a.ldx(Size::B, R2, R10, S_OPT);
        a.ja(next);
        // A fragment header: of the first fragment skipped; of a later one
        // the protocol after it (none behind it where that is an extension
        // header).
        a.bind(fragment);
        a.mov(R2, R9);
        load_at(a, S_OPT, 4, none);
        a.ldx(Size::H, R3, R10, S_OPT + 2);
        a.swap16(R3);
        a.alui(AND, R3, 0xfff8);
        a.ldx(Size::B, R2, R10, S_OPT);
        a.jmpi(JEQ, R3, 0, first);
        for ext in EXT {
            a.jmpi(JEQ, R2, ext, none);
        }
        a.alui(OR, R2, LATER);
        a.ja(done);
        a.bind(first);
        a.alui(ADD, R9, 8);
        a.ja(next);
        // An authentication header ends the walk as the protocol.
        a.bind(auth);
        a.mov(R2, R9);
        load_at(a, S_OPT, 2, none);
        a.movi(R2, AUTH);
        a.ja(done);
        a.bind(next);
    }
    // (Further extension headers: none, see the module doc.)
    for ext in EXT {
        a.jmpi(JEQ, R2, ext, none);
    }
    a.ja(done);
}

/// `size` bytes of the transport header at `off` (r9 where it starts; `off`
/// and the bytes within [`TH`]) of a frame of IPv6 where `v6`, else IPv4,
/// into `dst`, as nftables reads them: from the first load where it took
/// them ([`load_ip`]: the frame is that long), else loaded; on to `none`
/// where the frame ends before.
fn th(a: &mut Asm, h: Bytes, v6: bool, off: i32, size: Size, dst: u8, none: Label) {
    let n = match size {
        Size::B => 1,
        Size::H => 2,
        Size::W => 4,
        Size::DW => 8,
    };
    let ip = if v6 { IP6 } else { IP };
    let slow = a.label();
    let got = a.label();
    a.ldx(Size::W, R2, R6, SKB_LEN);
    a.jmpi(JLT, R2, ETH + ip + TH, slow);
    a.jmpi(JNE, R9, ETH + ip, slow);
    h.ldx(a, size, dst, (ETH + ip + off) as i16);
    a.ja(got);
    a.bind(slow);
    a.mov(R2, R9);
    a.alui(ADD, R2, off);
    load_at(a, S_OPT, n, none);
    a.ldx(size, dst, R10, S_OPT);
    a.bind(got);
}

/// To `hit` where the transport header (of IPv6 where `v6`) is UDP (r7, no
/// later fragment) and its port at `off` (0: source, 2: destination) is
/// `port`, else to `miss`.
fn udp_port(a: &mut Asm, h: Bytes, v6: bool, off: i32, port: u16, hit: Label, miss: Label) {
    a.jmpi(JNE, R7, PROTO_UDP, miss);
    th(a, h, v6, off, Size::H, R2, miss);
    a.jmpi(JEQ, R2, be16(port), hit);
    a.ja(miss);
}

/// The two parts of a MAC as the destination MAC of the frame read
/// is read below: its first 2 bytes, its last 4 (as they are in memory).
fn mac_parts(mac: [u8; 6]) -> (i32, u32) {
    let [m0, m1, m2, m3, m4, m5] = mac;
    (
        i32::from(u16::from_le_bytes([m0, m1])),
        u32::from_le_bytes([m2, m3, m4, m5]),
    )
}

/// To `hit` where the destination MAC of the frame (read: `h`) is one
/// of `macs`, else on.
fn mac_in(a: &mut Asm, h: Bytes, macs: &[[u8; 6]], hit: Label) {
    h.ldx(a, Size::H, R2, 0);
    h.ldx(a, Size::W, R3, 2);
    if macs.len() <= 4 {
        for &mac in macs {
            let other = a.label();
            let (first, rest) = mac_parts(mac);
            a.jmpi(JNE, R2, first, other);
            a.jmp32i(JEQ, R3, rest, hit);
            a.bind(other);
        }
        return;
    }
    // Many: a tree over both parts as one number.
    let miss = a.label();
    a.alui(LSH, R2, 32);
    a.alu(OR, R2, R3);
    let mut values: Vec<u64> = macs
        .iter()
        .map(|&m| {
            let (first, rest) = mac_parts(m);
            (u64::from(first.unsigned_abs()) << 32) | u64::from(rest)
        })
        .collect();
    values.sort_unstable();
    values.dedup();
    let leaves: Vec<(u64, u64, Label)> = values.iter().map(|&v| (v, v, hit)).collect();
    a.tree64(R2, R4, &leaves, miss);
    a.bind(miss);
}

/// r2 = the VLAN ID of the tag of 802.1Q in the metadata of the frame; on
/// to `none` where it has no such tag (nftables reads the tag there; a tag
/// in the frame would make no transport header).
fn tag_vid(a: &mut Asm, none: Label) {
    a.ldx(Size::W, R2, R6, SKB_VLAN_PRESENT);
    a.jmpi(JEQ, R2, 0, none);
    a.ldx(Size::W, R2, R6, SKB_VLAN_PROTO);
    a.jmpi(JNE, R2, be16(ETH_P_8021Q), none);
    a.ldx(Size::W, R2, R6, SKB_VLAN_TCI);
    a.alui(AND, R2, 0x0fff);
}

/// The VLAN of an incoming frame for the rules (see the module doc) into r7
/// ([`OTHER_TAG`], [`NO_VLAN`]); `untagged` the PVID of the port.
fn vlan(a: &mut Asm, untagged: Option<i32>) {
    let untagged_l = a.label();
    let other = a.label();
    let done = a.label();
    a.ldx(Size::W, R2, R6, SKB_VLAN_PRESENT);
    a.jmpi(JEQ, R2, 0, untagged_l);
    a.ldx(Size::W, R2, R6, SKB_VLAN_PROTO);
    a.jmpi(JNE, R2, be16(ETH_P_8021Q), other);
    a.ldx(Size::W, R7, R6, SKB_VLAN_TCI);
    a.alui(AND, R7, 0x0fff);
    a.ja(done);
    a.bind(other);
    a.movi(R7, untagged.map_or(NO_VLAN, |v| v | OTHER_TAG));
    a.ja(done);
    a.bind(untagged_l);
    a.movi(R7, untagged.unwrap_or(NO_VLAN));
    a.bind(done);
}

/// On to `next` unless the frame is unicast (`skb->pkt_type`).
fn unicast(a: &mut Asm, next: Label) {
    a.ldx(Size::W, R2, R6, SKB_PKT_TYPE);
    a.jmpi(JEQ, R2, PACKET_BROADCAST, next);
    a.jmpi(JEQ, R2, PACKET_MULTICAST, next);
}

/// The key of a router into its place on the stack: the number `id` << 48
/// (from r7 where `None`: there above bit 16), the MAC of the frame at 0
/// (destination) or 6 (source) in the lower 48 bits.
fn key(a: &mut Asm, h: Bytes, id: Option<u16>, source: bool) {
    match id {
        Some(id) => a.movi(R2, i32::from(id)),
        None => {
            a.mov(R2, R7);
            a.alui(RSH, R2, 16);
        }
    }
    a.alui(LSH, R2, 48);
    if source {
        // Bytes 6 to 10, then 10 and 11.
        h.ldx(a, Size::W, R3, 6);
        a.swap32(R3);
        a.alui(LSH, R3, 16);
        a.alu(OR, R2, R3);
        h.ldx(a, Size::H, R3, 10);
        a.swap16(R3);
    } else {
        // Bytes 0 and 1, then 2 to 6.
        h.ldx(a, Size::H, R3, 0);
        a.swap16(R3);
        a.alui(LSH, R3, 32);
        a.alu(OR, R2, R3);
        h.ldx(a, Size::W, R3, 2);
        a.swap32(R3);
    }
    a.alu(OR, R2, R3);
    a.stx(Size::DW, R10, S_KEY, R2);
}

/// r0 = the value of the key on the stack in the map of the routers, or 0.
fn lookup(a: &mut Asm) {
    a.ld_map_fd(R1, MAP_ROUTERS6);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(S_KEY));
    a.call(MAP_LOOKUP_ELEM);
}

/// The value on the stack under the key on the stack into the map of the
/// routers.
fn update(a: &mut Asm) {
    a.ld_map_fd(R1, MAP_ROUTERS6);
    a.mov(R2, R10);
    a.alui(ADD, R2, i32::from(S_KEY));
    a.mov(R3, R10);
    a.alui(ADD, R3, i32::from(S_VAL));
    a.movi(R4, 0);
    a.call(MAP_UPDATE_ELEM);
}

/// The share of the map of the routers of the VLAN in r7 (its number above
/// bit 16), r9 now: on to `full` where it learned [`ROUTERS6_PER_VLAN`] new
/// routers in half the timeout already, else one more is counted. The
/// count is in the map too, under the number and [`SHARE_MAC`]: when its
/// time began in the upper bits of the value, the count in the lower 16.
/// Its key is on the stack after it.
fn share(a: &mut Asm, full: Label) {
    let anew = a.label();
    let count = a.label();
    a.mov(R2, R7);
    a.alui(RSH, R2, 16);
    a.alui(LSH, R2, 48);
    a.ld_imm64(R3, SHARE_MAC);
    a.alu(OR, R2, R3);
    a.stx(Size::DW, R10, S_KEY, R2);
    lookup(a);
    a.jmpi(JEQ, R0, 0, anew);
    a.ldx(Size::DW, R2, R0, 0);
    a.mov(R3, R2);
    a.alui(RSH, R3, 16);
    a.alui(LSH, R3, 16);
    a.mov(R4, R9);
    a.alu(SUB, R4, R3);
    a.jmp64(JGE, R4, TIMEOUT_NS / 2, R5, anew);
    a.mov(R3, R2);
    a.alui(AND, R3, 0xffff);
    a.jmpi(JGE, R3, i32::from(ROUTERS6_PER_VLAN), full);
    a.alui(ADD, R2, 1);
    a.ja(count);
    a.bind(anew);
    a.mov(R2, R9);
    a.alui(RSH, R2, 16);
    a.alui(LSH, R2, 16);
    a.alui(OR, R2, 1);
    a.bind(count);
    a.stx(Size::DW, R10, S_VAL, R2);
    update(a);
}

/// On to `short` where the ICMPv6 message of a frame read (`h`, r9 where
/// it starts) is shorter than `len` bytes, by the length of the payload.
fn icmp_len(a: &mut Asm, h: Bytes, len: i32, short: Label) {
    h.ldx(a, Size::H, R2, 18);
    a.swap16(R2);
    a.alui(ADD, R2, ETH + IP6);
    a.mov(R3, R9);
    a.alui(ADD, R3, len);
    a.jmp(JGT, R3, R2, short);
}

/// Rewrites the destination MAC of the frame to `mac` and goes on to
/// `next` (nftables: accept; where it cannot write, nothing else could):
/// with the helper in both variants ([`write_mac`]).
fn rewrite(a: &mut Asm, mac: [u8; 6], next: Label) {
    write_mac(a, mac, S_MAC, next);
}

/// To `inside` where the IPv6 address in r2 (its upper 64 bits) and r3
/// (the lower) is in one of `ranges` (merged), else to `outside`: a tree
/// over the upper halves, then over the lower ones where a range begins or
/// ends within one (r4 for constants).
fn tree128(a: &mut Asm, ranges: &[(u128, u128)], inside: Label, outside: Label) {
    let mut whole: Vec<(u64, u64)> = Vec::new();
    let mut parts: BTreeMap<u64, Vec<(u64, u64)>> = BTreeMap::new();
    for &(from, to) in ranges {
        let (fh, fl) = ((from >> 64) as u64, from as u64);
        let (th, tl) = ((to >> 64) as u64, to as u64);
        if fh == th {
            if fl == 0 && tl == u64::MAX {
                whole.push((fh, fh));
            } else {
                parts.entry(fh).or_default().push((fl, tl));
            }
            continue;
        }
        let mut start = fh;
        if fl != 0 {
            parts.entry(fh).or_default().push((fl, u64::MAX));
            start = fh + 1;
        }
        let mut end = th;
        if tl != u64::MAX {
            parts.entry(th).or_default().push((0, tl));
            end = th - 1;
        }
        if start <= end {
            whole.push((start, end));
        }
    }
    let mut leaves: Vec<(u64, u64, Label)> = whole.iter().map(|&(f, t)| (f, t, inside)).collect();
    let mut lower = Vec::new();
    for (high, lows) in parts {
        let leaf = a.label();
        leaves.push((high, high, leaf));
        lower.push((leaf, lows));
    }
    leaves.sort_unstable_by_key(|&(from, _, _)| from);
    a.tree64(R2, R4, &leaves, outside);
    for (leaf, lows) in lower {
        a.bind(leaf);
        let leaves: Vec<(u64, u64, Label)> = lows.iter().map(|&(f, t)| (f, t, inside)).collect();
        a.tree64(R3, R4, &leaves, outside);
    }
}

/// The tag of 802.1Q with the VLAN `vid` (no priority) for the frame, r6
/// the skb, as the bridge gives it by the PVID a moment later; on to `next`.
/// (Where it fails the frame has no tag, and the bridge gives it the same
/// one.)
fn push_tag(a: &mut Asm, vid: u16, next: Label) {
    a.mov(R1, R6);
    a.movi(R2, be16(ETH_P_8021Q));
    a.movi(R3, i32::from(vid));
    a.call(SKB_VLAN_PUSH);
    a.ja(next);
}

/// The untagged fragments that come in on a trunk port get the tag of its
/// PVID `vid` (see the module doc), r6 the skb: on to `next`, always. IPv4:
/// more fragments or an offset. IPv6: the fragment header right after the
/// fixed one (no sender puts another in front of it but hop-by-hop options,
/// which no fragmented packet needs). Nothing is left in the registers.
pub(super) fn emit_fragments(a: &mut Asm, access: Access, vid: u16, next: Label) {
    if !(1..=0x0fff).contains(&vid) {
        return;
    }
    let v6 = a.label();
    let tag = a.label();
    a.ldx(Size::W, R2, R6, SKB_VLAN_PRESENT);
    a.jmpi(JNE, R2, 0, next);
    // Flags and offset of IPv4; the next header of IPv6 is the first byte
    // at the same place.
    let h = read(a, access, (ETH + 6, 2), S_HDR, R8, next);
    a.ldx(Size::W, R2, R6, SKB_PROTOCOL);
    a.jmpi(JEQ, R2, be16(ETH_P_IPV6), v6);
    a.jmpi(JNE, R2, be16(ETH_P_IP), next);
    h.ldx(a, Size::H, R2, 0);
    a.alui(AND, R2, be16(0x3fff));
    a.jmpi(JNE, R2, 0, tag);
    a.ja(next);
    a.bind(v6);
    h.ldx(a, Size::B, R2, 0);
    a.jmpi(JNE, R2, FRAGMENT, next);
    a.bind(tag);
    push_tag(a, vid, next);
}

/// The incoming part of the breakouts of `bo` (learning the IPv6 routers,
/// the frames that go to a router), r6 the skb: on to `next` with the frame
/// (rewritten or as it was). It never drops a frame. Nothing is left in the
/// registers.
pub(super) fn emit_ingress(a: &mut Asm, access: Access, bo: &BreakoutHook, next: Label) {
    if let Some(vid) = bo.tag.filter(|v| (1..=0x0fff).contains(v)) {
        // (Such a port has nothing else to do for its frames.)
        a.ldx(Size::W, R2, R6, SKB_VLAN_PRESENT);
        a.jmpi(JNE, R2, 0, next);
        push_tag(a, vid, next);
        return;
    }
    // The VLANs that learn, with their numbers (the first of a VLAN).
    let mut learn: Vec<(i32, u16)> = Vec::new();
    for v in &bo.learn6 {
        let vid = i32::from(v.vid);
        if vid <= 0x0fff && !learn.iter().any(|(other, _)| *other == vid) {
            learn.push((vid, v.id));
        }
    }
    learn.sort_unstable();
    let divert: Vec<&Divert> = bo.divert.iter().filter(|d| d.vlan.vid <= 0x0fff).collect();
    let div4: Vec<&Divert> = divert
        .iter()
        .copied()
        .filter(|d| d.keep4.is_some() || d.upnp || d.router_addr)
        .collect();
    let div6: Vec<&Divert> = divert
        .iter()
        .copied()
        .filter(|d| d.keep6.is_some())
        .collect();
    if learn.is_empty() && div4.is_empty() && div6.is_empty() {
        return;
    }
    let untagged = bo.untagged_vid.map(i32::from).filter(|&v| v <= 0x0fff);
    let v4 = a.label();
    let v6 = a.label();
    a.ldx(Size::W, R2, R6, SKB_PROTOCOL);
    if !learn.is_empty() || !div6.is_empty() {
        a.jmpi(JEQ, R2, be16(ETH_P_IPV6), v6);
    }
    if !div4.is_empty() {
        a.jmpi(JEQ, R2, be16(ETH_P_IP), v4);
    }
    a.ja(next);

    if !learn.is_empty() || !div6.is_empty() {
        a.bind(v6);
        vlan(a, untagged);
        // Which frames are looked at: those of a VLAN that learns, and the
        // unicast ones of a VLAN that diverts IPv6.
        let headers = a.label();
        let unicast6 = a.label();
        if !learn.is_empty() {
            let vids: Vec<(i32, i32)> = learn.iter().map(|&(v, _)| (v, v)).collect();
            tree_to(a, R7, &vids, headers, unicast6);
        }
        a.bind(unicast6);
        if div6.is_empty() {
            a.ja(next);
        } else {
            unicast(a, next);
            a.mov(R2, R7);
            a.alui(AND, R2, DIVERT_MASK);
            let vids = ranges(div6.iter().map(|d| i32::from(d.vlan.vid)));
            tree_to(a, R2, &vids, headers, next);
        }
        a.bind(headers);
        let h = load_ip(a, access, true, next);
        let diverts = a.label();
        if !learn.is_empty() {
            learn6(a, h, &learn, diverts);
        }
        a.bind(diverts);
        if div6.is_empty() {
            a.ja(next);
        } else {
            divert6(a, h, &div6, next);
        }
    }

    if !div4.is_empty() {
        a.bind(v4);
        vlan(a, untagged);
        unicast(a, next);
        let headers = a.label();
        a.mov(R2, R7);
        a.alui(AND, R2, DIVERT_MASK);
        let vids = ranges(div4.iter().map(|d| i32::from(d.vlan.vid)));
        tree_to(a, R2, &vids, headers, next);
        a.bind(headers);
        let h = load_ip(a, access, false, next);
        divert4(a, h, &div4, next);
    }
}

/// Learning the routers of the VLANs `learn` (VLAN ID, number; sorted)
/// from an IPv6 frame read (`h`), its VLAN in r7: on to `next`
/// either way.
fn learn6(a: &mut Asm, h: Bytes, learn: &[(i32, u16)], next: Label) {
    let valid = a.label();
    let ra = a.label();
    let router = a.label();
    // The number of the VLAN into r7, above bit 16.
    let leaves: Vec<(i32, i32, Label)> = learn.iter().map(|&(v, _)| (v, v, a.label())).collect();
    a.tree(R7, &leaves, next);
    for (&(_, _, leaf), &(_, id)) in leaves.iter().zip(learn) {
        a.bind(leaf);
        a.movi(R2, i32::from(id));
        a.alui(LSH, R2, 16);
        a.alu(OR, R7, R2);
        a.ja(valid);
    }
    // Only behind ICMPv6 or an extension header can there be one (a first
    // look; the rest below).
    a.bind(valid);
    let icmp = a.label();
    h.ldx(a, Size::B, R2, 20);
    a.jmpi(JEQ, R2, PROTO_ICMPV6, icmp);
    for ext in EXT {
        a.jmpi(JEQ, R2, ext, icmp);
    }
    a.ja(next);
    // IPv6 by the Ethernet type in the frame, from a valid source MAC (the
    // bridge drops frames from others before prerouting).
    a.bind(icmp);
    h.ldx(a, Size::H, R2, 12);
    a.jmpi(JNE, R2, be16(ETH_P_IPV6), next);
    h.ldx(a, Size::B, R2, 6);
    a.alui(AND, R2, 1);
    a.jmpi(JNE, R2, 0, next);
    h.ldx(a, Size::W, R2, 6);
    h.ldx(a, Size::H, R3, 10);
    a.alu(OR, R2, R3);
    a.jmpi(JEQ, R2, 0, next);
    // ICMPv6 (no later fragment): a router advertisement, a neighbour
    // advertisement with the router flag, as RFC 4861 takes them (7.1.2,
    // 6.1.2): sent on the link (a hop limit of 255), code 0, as long as its
    // fields; one of a router from a link-local address, one of a
    // neighbour to a group not solicited.
    l4(a, h, true, next);
    a.jmpi(JNE, R2, PROTO_ICMPV6, next);
    h.ldx(a, Size::B, R2, 21);
    a.jmpi(JNE, R2, 255, next);
    th(a, h, true, 0, Size::H, R2, next);
    a.jmpi(JEQ, R2, be16(RA_CODE_0), ra);
    a.jmpi(JNE, R2, be16(NA_CODE_0), next);
    icmp_len(a, h, NA_LEN, next);
    th(a, h, true, 4, Size::B, R2, next);
    a.mov(R3, R2);
    a.alui(AND, R3, NA_ROUTER);
    a.jmpi(JEQ, R3, 0, next);
    a.alui(AND, R2, NA_SOLICITED);
    a.jmpi(JEQ, R2, 0, router);
    h.ldx(a, Size::B, R2, 38);
    a.jmpi(JEQ, R2, 0xff, next);
    a.ja(router);
    a.bind(ra);
    icmp_len(a, h, RA_LEN, next);
    h.ldx(a, Size::H, R2, 22);
    a.alui(AND, R2, be16(0xffc0));
    a.jmpi(JNE, R2, be16(0xfe80), next);
    // Into the map, unless it is there and still counts; a new one within
    // the share of its VLAN.
    a.bind(router);
    let new = a.label();
    let put = a.label();
    key(a, h, None, true);
    a.call(KTIME_GET_NS);
    a.mov(R9, R0);
    lookup(a);
    a.jmpi(JEQ, R0, 0, new);
    a.ldx(Size::DW, R2, R0, 0);
    a.mov(R3, R9);
    a.alu(SUB, R3, R2);
    a.jmp64(JLT, R3, TIMEOUT_NS / 2, R4, next);
    a.ja(put);
    a.bind(new);
    share(a, next);
    key(a, h, None, true);
    a.bind(put);
    a.stx(Size::DW, R10, S_VAL, R9);
    update(a);
    a.ja(next);
}

/// The diverts of IPv6 (`keep6` set) for a unicast frame read (`h`), its
/// VLAN in r7: the destination MAC rewritten where it goes to a router of
/// the VLAN and leaves the network; on to `next`.
fn divert6(a: &mut Asm, h: Bytes, divert: &[&Divert], next: Label) {
    unicast(a, next);
    a.mov(R2, R7);
    a.alui(AND, R2, DIVERT_MASK);
    let by_vid = by_vid(a, divert, R2, next);
    for (leaf, entries) in by_vid {
        a.bind(leaf);
        for d in entries {
            let Some(keep) = &d.keep6 else { continue };
            let skip = a.label();
            let out = a.label();
            // The destination address outside the ranges kept,
            h.ldx(a, Size::DW, R2, 38);
            a.swap64(R2);
            h.ldx(a, Size::DW, R3, 46);
            a.swap64(R3);
            let keep = merged(keep.clone(), |v: u128| v.checked_add(1));
            tree128(a, &keep, skip, out);
            // not in the /48 of the source (the network's own prefixes),
            a.bind(out);
            h.ldx(a, Size::DW, R3, 22);
            a.swap64(R3);
            a.alu(XOR, R3, R2);
            a.alui(RSH, R3, 16);
            a.jmpi(JEQ, R3, 0, skip);
            // the destination MAC a router of the VLAN that still counts.
            key(a, h, Some(d.vlan.id), false);
            lookup(a);
            a.jmpi(JEQ, R0, 0, skip);
            a.ldx(Size::DW, R9, R0, 0);
            a.call(KTIME_GET_NS);
            a.alu(SUB, R0, R9);
            a.jmp64(JGE, R0, TIMEOUT_NS, R4, skip);
            if d.check {
                fwcheck_hook::learn_gateway(a, h, d.vlan.id, FAMILY_V6);
            }
            rewrite(a, d.mac, next);
            a.bind(skip);
        }
        a.ja(next);
    }
}

/// The diverts of IPv4 (`keep4` set, UPnP, port forwards) for a unicast frame
/// (read: `h`), its VLAN in r7: on to `next`.
fn divert4(a: &mut Asm, h: Bytes, divert: &[&Divert], next: Label) {
    a.mov(R2, R7);
    a.alui(AND, R2, DIVERT_MASK);
    let by_vid = by_vid(a, divert, R2, next);
    for (leaf, entries) in by_vid {
        a.bind(leaf);
        for d in entries {
            let skip = a.label();
            let to_router = a.label();
            let gateway = a.label();
            // (The breakout itself, where the check learns the gateway; not
            // what goes to the router for UPnP or its address.)
            let learns = d.check && d.keep4.is_some();
            let leaves_network = if learns { a.label() } else { to_router };
            // The destination address outside the ranges kept.
            if let Some(keep) = &d.keep4 {
                h.ldx(a, Size::W, R2, 30);
                a.swap32(R2);
                let keep = merged(keep.clone(), |v: u32| v.checked_add(1));
                let leaves: Vec<(u32, u32, Label)> =
                    keep.iter().map(|&(f, t)| (f, t, gateway)).collect();
                a.tree32(R2, &leaves, leaves_network);
            }
            // Its own gateway: TCP to the router address port 2869 (UPnP),
            // UDP to port 5351 (NAT-PMP). First what that needs of the
            // headers as they are, before the transport header is looked
            // for (`l4` only adds `LATER` to the protocol): the protocol,
            // the address of TCP, the port of UDP where the header has no
            // options and the first load took it.
            a.bind(gateway);
            // Anything to its address, where it stands in for the senders
            // of its port forwards.
            if d.router_addr {
                h.ldx(a, Size::W, R2, 30);
                a.jmp32i(
                    JEQ,
                    R2,
                    u32::from_le_bytes(ROUTER_ADDRESS.octets()),
                    to_router,
                );
            }
            if d.upnp {
                let tcp = a.label();
                let udp = a.label();
                let valid = a.label();
                let tcp_first = a.label();
                h.ldx(a, Size::B, R2, 23);
                a.jmpi(JEQ, R2, PROTO_TCP, tcp_first);
                if d.natpmp {
                    a.jmpi(JNE, R2, PROTO_UDP, skip);
                    h.ldx(a, Size::B, R2, 14);
                    a.jmpi(JNE, R2, 0x45, valid);
                    a.ldx(Size::W, R3, R6, SKB_LEN);
                    a.jmpi(JLT, R3, ETH + IP + TH, valid);
                    h.ldx(a, Size::H, R2, 36);
                    a.jmpi(JNE, R2, be16(NATPMP_PORT), skip);
                    a.ja(valid);
                } else {
                    a.ja(skip);
                }
                a.bind(tcp_first);
                h.ldx(a, Size::W, R2, 30);
                a.jmp32i(JNE, R2, u32::from_le_bytes(ROUTER_ADDRESS.octets()), skip);
                a.bind(valid);
                l4(a, h, false, skip);
                a.jmpi(JEQ, R2, PROTO_TCP, tcp);
                if d.natpmp {
                    a.jmpi(JEQ, R2, PROTO_UDP, udp);
                }
                a.ja(skip);
                // (TCP to the router address: looked at above.)
                a.bind(tcp);
                th(a, h, false, 2, Size::H, R2, skip);
                a.jmpi(JEQ, R2, be16(IGD_PORT), to_router);
                a.ja(skip);
                if d.natpmp {
                    a.bind(udp);
                    th(a, h, false, 2, Size::H, R2, skip);
                    a.jmpi(JEQ, R2, be16(NATPMP_PORT), to_router);
                    a.ja(skip);
                }
            } else {
                // (Only here: the verifier takes no instruction that is
                // never reached.)
                a.ja(skip);
            }
            if learns {
                a.bind(leaves_network);
                fwcheck_hook::learn_gateway(a, h, d.vlan.id, FAMILY_V4);
            }
            a.bind(to_router);
            rewrite(a, d.mac, next);
            a.bind(skip);
        }
        a.ja(next);
    }
}

/// A tree over the VLANs of `divert` (in `reg`) to a leaf per VLAN, the
/// rest to `none`: the leaves with their entries, in order.
fn by_vid<'d>(
    a: &mut Asm,
    divert: &[&'d Divert],
    reg: u8,
    none: Label,
) -> Vec<(Label, Vec<&'d Divert>)> {
    let mut by: BTreeMap<u16, Vec<&Divert>> = BTreeMap::new();
    for d in divert {
        by.entry(d.vlan.vid).or_default().push(d);
    }
    let out: Vec<(Label, Vec<&Divert>)> = by.values().map(|e| (a.label(), e.clone())).collect();
    let leaves: Vec<(i32, i32, Label)> = by
        .keys()
        .zip(&out)
        .map(|(&vid, (leaf, _))| (i32::from(vid), i32::from(vid), *leaf))
        .collect();
    a.tree(reg, &leaves, none);
    out
}

/// To `hit` where a frame came in through a trunk port of `ssdp_in` tagged
/// (802.1Q) with its VLAN, else to `miss`.
fn from_ssdp_trunk(a: &mut Asm, ssdp_in: &BTreeMap<i32, Vec<(i32, i32)>>, hit: Label, miss: Label) {
    let leaves: Vec<(i32, i32, Label)> = ssdp_in.keys().map(|&t| (t, t, a.label())).collect();
    a.ldx(Size::W, R2, R6, SKB_INGRESS_IFINDEX);
    a.tree(R2, &leaves, miss);
    for (&(_, _, leaf), vids) in leaves.iter().zip(ssdp_in.values()) {
        a.bind(leaf);
        tag_vid(a, miss);
        tree_to(a, R2, vids, hit, miss);
    }
}

/// To `hit` where a frame is tagged (802.1Q) with one of `vids` and came in
/// through neither a trunk port nor a breakout port (`inner`), else to
/// `miss`.
fn from_outside(a: &mut Asm, vids: &[(i32, i32)], inner: &[(i32, i32)], hit: Label, miss: Label) {
    let outside = a.label();
    tag_vid(a, miss);
    tree_to(a, R2, vids, outside, miss);
    a.bind(outside);
    a.ldx(Size::W, R2, R6, SKB_INGRESS_IFINDEX);
    tree_to(a, R2, inner, miss, hit);
}

/// What the outgoing part looks at, per group of its rules (see
/// [`emit_egress`]).
struct Out<'b> {
    macs: Vec<[u8; 6]>,
    ssdp_in: BTreeMap<i32, Vec<(i32, i32)>>,
    ssdp_out: Vec<(i32, i32)>,
    inner: Vec<(i32, i32)>,
    ports: Vec<(i32, bool)>,
    to_port: Option<&'b ToPort>,
}

/// The outgoing part of the breakouts of `bo` (what the forward hook
/// dropped; after it the catcher of the breakout check,
/// [`fwcheck_hook::emit_catch`]), r6 the skb: a frame it drops goes to
/// `drop`, every other one on to `next` (as it was). Nothing is left in the
/// registers.
pub(super) fn emit_egress(
    a: &mut Asm,
    access: Access,
    bo: &BreakoutHook,
    next: Label,
    drop: Label,
) {
    if bo.catch.is_empty() {
        drops(a, access, bo, next, drop);
        return;
    }
    let passed = a.label();
    drops(a, access, bo, passed, drop);
    a.bind(passed);
    fwcheck_hook::emit_catch(a, &bo.catch, next, drop);
}

/// The drops of [`emit_egress`].
///
/// Without `CAP_PERFMON` the verifier of kernels up to 6.12 also follows
/// a branch the other way than a constant decides it (as a speculative
/// execution might), the register compared unknown there: every way
/// through the code must be safe, whatever the registers compared hold. So
/// what reads the headers comes after their load only, once per family
/// (IPv4, IPv6, neither: the destination MAC alone), and [`load_ip`] writes
/// all its bytes on every way.
fn drops(a: &mut Asm, access: Access, bo: &BreakoutHook, next: Label, drop: Label) {
    let from_ports = ifindexes(&bo.from_ports);
    let mut ssdp_in: BTreeMap<i32, Vec<(i32, i32)>> = BTreeMap::new();
    for &(trunk, vid) in &bo.ssdp_from_trunks {
        let (Some(&(t, _)), Some(&(v, _))) = (ifindexes(&[trunk]).first(), vids(&[vid]).first())
        else {
            continue;
        };
        ssdp_in.entry(t).or_default().push((v, v));
    }
    for v in ssdp_in.values_mut() {
        *v = ranges(v.iter().map(|&(v, _)| v));
    }
    let mut ports: Vec<(i32, bool)> = bo
        .port_filter
        .iter()
        .filter_map(|&(p, upnp)| Some((i32::try_from(p).ok().filter(|&p| p > 0)?, upnp)))
        .collect();
    ports.sort_unstable();
    ports.dedup_by_key(|(p, _)| *p);
    let mut macs = bo.router_macs.clone();
    macs.sort_unstable();
    macs.dedup();
    let out = Out {
        macs,
        ssdp_in,
        ssdp_out: vids(&bo.ssdp_replies),
        inner: ifindexes(&bo.inner),
        ports,
        to_port: bo.to_port.as_ref(),
    };
    let cands = !out.ssdp_in.is_empty() || !out.ssdp_out.is_empty() || !out.ports.is_empty();
    let macs = !out.macs.is_empty() || out.to_port.is_some();
    if from_ports.is_empty() && !cands && !macs {
        return;
    }

    // Forwarded frames only.
    a.ldx(Size::W, R2, R6, SKB_INGRESS_IFINDEX);
    a.jmpi(JEQ, R2, 0, next);
    // From a breakout port into a tunnel.
    if !from_ports.is_empty() {
        let other = a.label();
        tree_to(a, R2, &from_ports, drop, other);
        a.bind(other);
    }
    // To a router: from a trunk port only.
    if let Some(to_port) = out.to_port {
        let trunks = ifindexes(&to_port.trunks);
        if trunks.is_empty() {
            a.ja(drop);
            return;
        }
        let trunk = a.label();
        tree_to(a, R2, &trunks, trunk, drop);
        a.bind(trunk);
    }
    if !cands && !macs {
        // (Nothing more: on, right after the block.)
        return;
    }

    // What is looked at: the headers of the frames that may be SSDP or come
    // from a breakout port, of the others the destination MAC.
    let headers = a.label();
    let mac_only = a.label();
    if cands {
        let not_in = a.label();
        let not_out = a.label();
        if !out.ssdp_in.is_empty() {
            from_ssdp_trunk(a, &out.ssdp_in, headers, not_in);
        }
        a.bind(not_in);
        if !out.ssdp_out.is_empty() {
            from_outside(a, &out.ssdp_out, &out.inner, headers, not_out);
        }
        a.bind(not_out);
        if !out.ports.is_empty() {
            let leaves = ranges(out.ports.iter().map(|&(p, _)| p));
            a.ldx(Size::W, R2, R6, SKB_INGRESS_IFINDEX);
            let other = a.label();
            tree_to(a, R2, &leaves, headers, other);
            a.bind(other);
        }
    }
    if cands {
        // (The others: below, or on.)
        a.ja(if macs { mac_only } else { next });
        let v6 = a.label();
        a.bind(headers);
        a.ldx(Size::W, R2, R6, SKB_PROTOCOL);
        a.jmpi(JEQ, R2, be16(ETH_P_IPV6), v6);
        a.jmpi(JNE, R2, be16(ETH_P_IP), mac_only);
        let h = load_ip(a, access, false, mac_only);
        l4_r7(a, h, false);
        rules(a, (access, h), &out, Some(false), next, drop);
        a.bind(v6);
        let h = load_ip(a, access, true, mac_only);
        l4_r7(a, h, true);
        rules(a, (access, h), &out, Some(true), next, drop);
    }
    // Neither IPv4 nor IPv6 (or too short for it): the destination MAC.
    a.bind(mac_only);
    let h = load_mac(a, access, next);
    rules(a, (access, h), &out, None, next, drop);
}

/// The rules of the outgoing part for a frame read (`h`): with its
/// headers of IPv6 (`Some(true)`) or IPv4 (`Some(false)`) and its
/// transport protocol in r7 ([`l4_r7`]), or its destination MAC only
/// (`None`: no transport header). On to `next` or `drop`.
fn rules(
    a: &mut Asm,
    (access, h): (Access, Bytes),
    out: &Out<'_>,
    family: Option<bool>,
    next: Label,
    drop: Label,
) {
    // To a router MAC.
    if !out.macs.is_empty() {
        mac_in(a, h, &out.macs, drop);
    }
    if let Some(v6) = family {
        // SSDP of the network into a tunnel, from a trunk port.
        if !out.ssdp_in.is_empty() {
            let check = a.label();
            let other = a.label();
            from_ssdp_trunk(a, &out.ssdp_in, check, other);
            a.bind(check);
            udp_port(a, h, v6, 2, SSDP_PORT, drop, other);
            a.bind(other);
        }
        // SSDP answers of the network to a trunk port.
        if !out.ssdp_out.is_empty() {
            let check = a.label();
            let other = a.label();
            from_outside(a, &out.ssdp_out, &out.inner, check, other);
            a.bind(check);
            udp_port(a, h, v6, 0, SSDP_PORT, drop, other);
            a.bind(other);
        }
    }
    // From a breakout port to a trunk port.
    if !out.ports.is_empty() {
        let other = a.label();
        let leaves: Vec<(i32, i32, Label)> =
            out.ports.iter().map(|&(p, _)| (p, p, a.label())).collect();
        a.ldx(Size::W, R2, R6, SKB_INGRESS_IFINDEX);
        a.tree(R2, &leaves, other);
        for (&(_, _, leaf), &(_, upnp)) in leaves.iter().zip(&out.ports) {
            a.bind(leaf);
            from_port(a, h, family, upnp, drop, other);
        }
        a.bind(other);
    }
    // To the port of a router.
    if let Some(to_port) = out.to_port {
        let own = a.label();
        mac_in(a, h, &[to_port.mac], own);
        if to_port.upnp {
            let ssdp = a.label();
            mac_in(a, h, &[SSDP_MAC], ssdp);
            a.ja(drop);
            a.bind(ssdp);
            match family {
                Some(v6) => udp_port(a, h, v6, 2, SSDP_PORT, own, drop),
                None => ssdp_search(a, access, own, drop),
            }
        } else {
            a.ja(drop);
        }
        a.bind(own);
    }
    a.ja(next);
}

/// A frame to the SSDP group of which only the destination MAC was loaded:
/// to `hit` where it is UDP to port 1900, else to `miss`.
fn ssdp_search(a: &mut Asm, access: Access, hit: Label, miss: Label) {
    let v6 = a.label();
    a.ldx(Size::W, R2, R6, SKB_PROTOCOL);
    a.jmpi(JEQ, R2, be16(ETH_P_IPV6), v6);
    a.jmpi(JNE, R2, be16(ETH_P_IP), miss);
    for family in [false, true] {
        if family {
            a.bind(v6);
        }
        let h = load_ip(a, access, family, miss);
        l4_r7(a, h, family);
        udp_port(a, h, family, 2, SSDP_PORT, hit, miss);
    }
}

/// The chain `from_port` for a frame from a breakout port (its router
/// answers UPnP where `upnp`) to a trunk port, as for [`rules`]: to `drop`
/// or `pass`.
fn from_port(a: &mut Asm, h: Bytes, family: Option<bool>, upnp: bool, drop: Label, pass: Label) {
    let rules = a.label();
    let multicast = a.label();
    if let (true, Some(v6)) = (upnp, family) {
        // Its SSDP announcements.
        let ssdp = a.label();
        mac_in(a, h, &[SSDP_MAC], ssdp);
        a.ja(rules);
        a.bind(ssdp);
        udp_port(a, h, v6, 0, SSDP_PORT, pass, rules);
    }
    a.bind(rules);
    // Unicast passes; a broadcast only of ARP.
    h.ldx(a, Size::B, R2, 0);
    a.alui(AND, R2, 1);
    a.jmpi(JEQ, R2, 0, pass);
    h.ldx(a, Size::H, R2, 0);
    h.ldx(a, Size::W, R3, 2);
    a.jmpi(JNE, R2, 0xffff, multicast);
    a.jmp32i(JNE, R3, u32::MAX, multicast);
    a.ldx(Size::W, R2, R6, SKB_PROTOCOL);
    a.jmpi(JNE, R2, be16(ETH_P_ARP), drop);
    a.ja(pass);
    // Multicast: with a transport protocol, ICMPv6 only; of that (IPv6 by
    // the Ethernet type as nftables reads it, no later fragment) neighbour
    // solicitations and advertisements only. Without a transport header:
    // passes.
    a.bind(multicast);
    let Some(v6) = family else {
        a.ja(pass);
        return;
    };
    a.mov(R2, R7);
    a.alui(AND, R2, NO_L4);
    a.jmpi(JNE, R2, 0, pass);
    a.mov(R2, R7);
    a.alui(AND, R2, 0xff);
    a.jmpi(JNE, R2, PROTO_ICMPV6, drop);
    a.jmpi(JNE, R7, PROTO_ICMPV6, pass);
    a.ldx(Size::W, R2, R6, SKB_VLAN_PRESENT);
    a.jmpi(JNE, R2, 0, pass);
    h.ldx(a, Size::H, R2, 12);
    a.jmpi(JNE, R2, be16(ETH_P_IPV6), pass);
    th(a, h, v6, 0, Size::B, R2, pass);
    a.jmpi(JEQ, R2, ND_NEIGHBOR_SOLICIT, pass);
    a.jmpi(JEQ, R2, ND_NEIGHBOR_ADVERT, pass);
    a.ja(drop);
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::IpAddr;

    use super::*;
    use crate::fwcheck::{
        AnswerKind, GW_HOLD_SECS, GW_KEY_SIZE, GW_VALUE_SIZE, GwKey, PROBE_KEY_SIZE,
        PROBE_VALUE_SIZE, ProbeAnswer, ProbeKey, gw_of,
    };
    use crate::sys::hook::{BreakoutVlan, HookSpec, ToPort};
    use crate::sys::hookgen;
    use crate::sys::tc::Direction;

    /// A device of the VLAN, the gateway of the network (behind the
    /// tunnel), the router of the breakout, an IPv6 router of the VLAN.
    const DEVICE: [u8; 6] = [2, 0, 0, 0, 0xd0, 1];
    const GATEWAY: [u8; 6] = [2, 0, 0, 0, 0x9a, 1];
    const ROUTER: [u8; 6] = [2, 0, 0, 0, 0xb0, 30];
    const ROUTER6: [u8; 6] = [2, 0, 0, 0, 0x96, 1];
    /// The number of the VLAN of the breakout.
    const ID: u16 = 3;
    const PUBLIC4: [u8; 4] = [8, 8, 8, 8];
    const PUBLIC6: [u8; 16] = [0x26, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    const ALL_NODES: [u8; 16] = [0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    const ALL_NODES_MAC: [u8; 6] = [0x33, 0x33, 0, 0, 0, 1];

    fn eth(to: [u8; 6], from: [u8; 6], ethertype: u16) -> Vec<u8> {
        [&to[..], &from, &ethertype.to_be_bytes()].concat()
    }

    /// An IPv4 frame from the device: `options` in the header, `frag` its
    /// flags and offset, then `l4` (protocol `proto`).
    fn v4(to: [u8; 6], daddr: [u8; 4], proto: u8, options: &[u8], frag: u16, l4: &[u8]) -> Vec<u8> {
        let header = 20 + options.len();
        let mut f = eth(to, DEVICE, 0x0800);
        f.push(0x40 | u8::try_from(header / 4).unwrap());
        f.push(0);
        f.extend_from_slice(&u16::try_from(header + l4.len()).unwrap().to_be_bytes());
        f.extend_from_slice(&[0, 1]);
        f.extend_from_slice(&frag.to_be_bytes());
        f.extend_from_slice(&[64, proto, 0, 0, 10, 30, 0, 2]);
        f.extend_from_slice(&daddr);
        f.extend_from_slice(options);
        f.extend_from_slice(l4);
        f
    }

    /// An IPv6 frame from `from`: the extension headers `ext` (type and
    /// header; its first byte becomes the type of the next), then `l4`
    /// (protocol `proto`).
    fn v6(
        to: [u8; 6],
        from: [u8; 6],
        daddr: [u8; 16],
        ext: &[(u8, Vec<u8>)],
        proto: u8,
        l4: &[u8],
    ) -> Vec<u8> {
        let mut rest = Vec::new();
        for (k, (_, header)) in ext.iter().enumerate() {
            rest.push(ext.get(k + 1).map_or(proto, |e| e.0));
            rest.extend_from_slice(&header[1..]);
        }
        rest.extend_from_slice(l4);
        let mut f = eth(to, from, 0x86dd);
        f.extend_from_slice(&[0x60, 0, 0, 0]);
        f.extend_from_slice(&u16::try_from(rest.len()).unwrap().to_be_bytes());
        f.extend_from_slice(&[ext.first().map_or(proto, |e| e.0), 255]);
        f.extend_from_slice(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        f.extend_from_slice(&daddr);
        f.extend(rest);
        f
    }

    /// A UDP header and 4 bytes after it.
    fn udp(sport: u16, dport: u16) -> Vec<u8> {
        [
            &sport.to_be_bytes()[..],
            &dport.to_be_bytes(),
            &[0, 12, 0, 0, 1, 2, 3, 4],
        ]
        .concat()
    }

    fn tcp(sport: u16, dport: u16) -> Vec<u8> {
        let mut t = [&sport.to_be_bytes()[..], &dport.to_be_bytes()].concat();
        t.resize(20, 0);
        t[12] = 0x50;
        t
    }

    /// An ICMPv6 message of type `kind`, `flags` its byte 4.
    fn icmp6(kind: u8, flags: u8) -> Vec<u8> {
        let mut m = vec![kind, 0, 0, 0, flags];
        m.resize(24, 0);
        m
    }

    /// A hop-by-hop header of 8 bytes (a router alert).
    fn hop() -> (u8, Vec<u8>) {
        (0, vec![0, 0, 5, 2, 0, 0, 1, 0])
    }

    /// A fragment header of a later fragment.
    fn later() -> (u8, Vec<u8>) {
        (44, vec![0, 0, 0, 0x08, 0, 0, 0, 1])
    }

    /// A router advertisement of `from` to all nodes, behind `ext`.
    fn ra(from: [u8; 6], ext: &[(u8, Vec<u8>)]) -> Vec<u8> {
        v6(ALL_NODES_MAC, from, ALL_NODES, ext, 58, &icmp6(134, 0))
    }

    /// A neighbour advertisement of `from`, `flags` its byte 4.
    fn na(from: [u8; 6], flags: u8) -> Vec<u8> {
        v6(ALL_NODES_MAC, from, ALL_NODES, &[], 58, &icmp6(136, flags))
    }

    /// The key of `mac` in the map of the routers.
    fn key(id: u16, mac: [u8; 6]) -> u64 {
        let [m0, m1, m2, m3, m4, m5] = mac;
        (u64::from(id) << 48) | u64::from_be_bytes([0, 0, m0, m1, m2, m3, m4, m5])
    }

    /// The ranges a breakout keeps in the network, IPv4 and IPv6.
    type Keep = (Vec<(u32, u32)>, Vec<(u128, u128)>);

    /// The ranges kept in the network: those that are not public, and
    /// 203.0.113.0/24 and 2001:db8:1::/48.
    fn keep() -> Keep {
        let mut v4: Vec<(u32, u32)> = crate::breakout::not_public_v4()
            .iter()
            .map(|n| (u32::from(n.network()), u32::from(n.broadcast())))
            .collect();
        v4.push((0xcb00_7100, 0xcb00_71ff));
        let mut v6: Vec<(u128, u128)> = crate::breakout::not_public_v6()
            .iter()
            .map(|n| (u128::from(n.network()), u128::from(n.broadcast())))
            .collect();
        let db8 = 0x2001_0db8_0001_u128 << 80;
        v6.push((db8, db8 | ((1 << 80) - 1)));
        (
            merged(v4, |v: u32| v.checked_add(1)),
            merged(v6, |v: u128| v.checked_add(1)),
        )
    }

    /// The incoming frames of a trunk port whose PVID is 30: VLAN 30 learns
    /// routers and breaks out (with UPnP and NAT-PMP).
    fn trunk_in() -> HookSpec {
        let (keep4, keep6) = keep();
        let vlan = BreakoutVlan { vid: 30, id: ID };
        HookSpec {
            breakout: BreakoutHook {
                untagged_vid: Some(30),
                learn6: vec![vlan],
                divert: vec![Divert {
                    vlan,
                    mac: ROUTER,
                    keep4: Some(keep4),
                    keep6: Some(keep6),
                    upnp: true,
                    natpmp: true,
                    router_addr: false,
                    check: false,
                }],
                ..BreakoutHook::default()
            },
            ..HookSpec::new(Direction::Ingress)
        }
    }

    /// The incoming frames of a tunnel: learning only.
    fn tunnel_in() -> HookSpec {
        HookSpec {
            breakout: BreakoutHook {
                learn6: trunk_in().breakout.learn6,
                ..BreakoutHook::default()
            },
            ..HookSpec::new(Direction::Ingress)
        }
    }

    /// The outgoing frames of a tunnel: no frame of the breakout port 21,
    /// no SSDP from the trunk port 7 in VLAN 30.
    fn tunnel_out() -> HookSpec {
        HookSpec {
            breakout: BreakoutHook {
                router_macs: vec![ROUTER],
                from_ports: vec![21],
                ssdp_from_trunks: vec![(7, 30)],
                ..BreakoutHook::default()
            },
            ..HookSpec::new(Direction::Egress)
        }
    }

    /// The outgoing frames of a trunk port: VLAN 30 has UPnP of its own;
    /// the breakout ports 21 (UPnP) and 22.
    fn trunk_out() -> HookSpec {
        HookSpec {
            breakout: BreakoutHook {
                router_macs: vec![ROUTER],
                ssdp_replies: vec![30],
                inner: vec![7, 21, 22],
                port_filter: vec![(21, true), (22, false)],
                ..BreakoutHook::default()
            },
            ..HookSpec::new(Direction::Egress)
        }
    }

    /// The outgoing frames of the port of the router (UPnP).
    fn port_out() -> HookSpec {
        HookSpec {
            breakout: BreakoutHook {
                to_port: Some(ToPort {
                    trunks: vec![7],
                    mac: ROUTER,
                    upnp: true,
                }),
                ..BreakoutHook::default()
            },
            ..HookSpec::new(Direction::Egress)
        }
    }

    /// The incoming frames of the port of the router, where the bridge hands
    /// untagged ones to netfilter.
    fn port_in() -> HookSpec {
        HookSpec {
            breakout: BreakoutHook {
                tag: Some(30),
                ..BreakoutHook::default()
            },
            ..HookSpec::new(Direction::Ingress)
        }
    }

    /// The incoming frames of the trunk port with the breakout check on in
    /// VLAN 30.
    fn trunk_in_checked() -> HookSpec {
        let mut spec = trunk_in();
        spec.breakout.divert[0].check = true;
        spec
    }

    /// The tunnel of the segment the tests go through.
    const TUNNEL: u32 = 40;

    /// The outgoing frames of the trunk port with the breakout check: the
    /// answers from [`TUNNEL`] caught.
    fn trunk_out_checked() -> HookSpec {
        let mut spec = trunk_out();
        spec.breakout.catch = vec![TUNNEL];
        spec
    }

    /// The device's addresses, a router on the way, IPv4 and IPv6.
    const DEVICE4: [u8; 4] = [10, 30, 0, 2];
    const HOP4: [u8; 4] = [198, 51, 100, 1];
    const DEVICE6: [u8; 16] = [0x20, 1, 0xd, 0xb8, 0, 0x30, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    const HOP6: [u8; 16] = [0x20, 1, 0xd, 0xb8, 0, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

    /// An IPv4 packet with the header `options`.
    fn ip4(src: [u8; 4], dst: [u8; 4], ttl: u8, proto: u8, options: &[u8], data: &[u8]) -> Vec<u8> {
        let header = 20 + options.len();
        let mut p = vec![0x40 | u8::try_from(header / 4).unwrap(), 0];
        p.extend_from_slice(&u16::try_from(header + data.len()).unwrap().to_be_bytes());
        p.extend_from_slice(&[0, 1, 0x40, 0, ttl, proto, 0, 0]);
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        p.extend_from_slice(options);
        p.extend_from_slice(data);
        p
    }

    /// An IPv6 packet without extension headers.
    fn ip6(src: [u8; 16], dst: [u8; 16], hops: u8, next: u8, data: &[u8]) -> Vec<u8> {
        let mut p = vec![0x60, 0, 0, 0];
        p.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
        p.extend_from_slice(&[next, hops]);
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        p.extend_from_slice(data);
        p
    }

    /// An ICMP message: its type, code, the 4 bytes after the checksum
    /// (an echo's identifier and sequence), what it carries.
    fn icmp(kind: u8, code: u8, word: [u8; 4], data: &[u8]) -> Vec<u8> {
        [&[kind, code, 0, 0][..], &word, data].concat()
    }

    /// The sequence number of [`tcp_flags`], and what it acknowledges.
    const SEQ: u32 = 0x0102_0304;
    const ACK: u32 = 0x0506_0708;

    /// A TCP header with `flags`, [`SEQ`] and [`ACK`].
    fn tcp_flags(sport: u16, dport: u16, flags: u8) -> Vec<u8> {
        let mut t = tcp(sport, dport);
        t[4..8].copy_from_slice(&SEQ.to_be_bytes());
        t[8..12].copy_from_slice(&ACK.to_be_bytes());
        t[13] = flags;
        t
    }

    /// An IP packet to the device, as the gateway sends it.
    fn to_device(packet: &[u8]) -> Vec<u8> {
        let ethertype = if packet[0] >> 4 == 6 { 0x86dd } else { 0x0800 };
        [eth(DEVICE, GATEWAY, ethertype), packet.to_vec()].concat()
    }

    /// The key of the device's test (from `device_port` to `remote_port`
    /// of the public address).
    fn probe(family: u8, proto: u8, device_port: u16, remote_port: u16) -> ProbeKey {
        let (device, remote) = if family == FAMILY_V4 {
            (DEVICE4.into(), PUBLIC4.into())
        } else {
            (DEVICE6.into(), PUBLIC6.into())
        };
        ProbeKey {
            family,
            proto,
            device_port,
            remote_port,
            device,
            remote,
        }
    }

    /// An answer as the program writes it, `at` 1 (the time aside), from
    /// the gateway through the tunnel.
    fn answer(
        kind: AnswerKind,
        icmp_type: u8,
        icmp_code: u8,
        ttl: u8,
        from: IpAddr,
        number: u32,
    ) -> ProbeAnswer {
        ProbeAnswer {
            at: 1,
            kind,
            icmp_type,
            icmp_code,
            ttl,
            from,
            tunnel: TUNNEL,
            mac: GATEWAY,
            number,
        }
    }

    /// Answers to tests of the device as the tunnel brings them back: what
    /// they are, the frame, the key of their test, what the program writes.
    fn answers() -> Vec<(&'static str, Vec<u8>, ProbeKey, ProbeAnswer)> {
        use crate::fwcheck::{PROTO_ICMP, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP};
        let syn4 = &tcp_flags(40000, 443, 0x02)[..8];
        let syn6 = syn4;
        let quoted4 =
            |proto, options: &[u8], l4: &[u8]| ip4(DEVICE4, PUBLIC4, 1, proto, options, l4);
        let quoted6 = |next, l4: &[u8]| ip6(DEVICE6, PUBLIC6, 1, next, l4);
        let echo = |kind, id: u16| {
            icmp(
                kind,
                0,
                [id.to_be_bytes()[0], id.to_be_bytes()[1], 0, 1],
                &[],
            )
        };
        let (hop4, public4, hop6, public6) = (
            IpAddr::from(HOP4),
            IpAddr::from(PUBLIC4),
            IpAddr::from(HOP6),
            IpAddr::from(PUBLIC6),
        );
        let tcp4 = probe(FAMILY_V4, PROTO_TCP, 40000, 443);
        let udp4 = probe(FAMILY_V4, PROTO_UDP, 5000, 53);
        let ping4 = probe(FAMILY_V4, PROTO_ICMP, 0x1234, 0);
        let tcp6 = probe(FAMILY_V6, PROTO_TCP, 40000, 443);
        let udp6 = probe(FAMILY_V6, PROTO_UDP, 5000, 53);
        let ping6 = probe(FAMILY_V6, PROTO_ICMPV6, 0x5678, 0);
        // The second word of UDP's header: its length, its checksum.
        let quoted_udp = 12 << 16;
        vec![
            (
                "IPv4: time exceeded, TCP quoted",
                to_device(&ip4(
                    HOP4,
                    DEVICE4,
                    62,
                    1,
                    &[],
                    &icmp(11, 0, [0; 4], &quoted4(6, &[], syn4)),
                )),
                tcp4,
                answer(AnswerKind::TimeExceeded, 11, 0, 62, hop4, SEQ),
            ),
            (
                "IPv4: unreachable, UDP quoted with IP options",
                to_device(&ip4(
                    PUBLIC4,
                    DEVICE4,
                    60,
                    1,
                    &[],
                    &icmp(
                        3,
                        3,
                        [0; 4],
                        &quoted4(17, &[1, 1, 1, 1], &udp(5000, 53)[..8]),
                    ),
                )),
                udp4,
                answer(AnswerKind::Unreachable, 3, 3, 60, public4, quoted_udp),
            ),
            (
                "IPv4: time exceeded, an echo quoted",
                to_device(&ip4(
                    HOP4,
                    DEVICE4,
                    62,
                    1,
                    &[],
                    &icmp(11, 0, [0; 4], &quoted4(1, &[], &echo(8, 0x1234))),
                )),
                ping4,
                answer(AnswerKind::TimeExceeded, 11, 0, 62, hop4, 0x1234_0001),
            ),
            (
                "IPv4: TCP reset",
                to_device(&ip4(
                    PUBLIC4,
                    DEVICE4,
                    57,
                    6,
                    &[],
                    &tcp_flags(443, 40000, 0x14),
                )),
                tcp4,
                answer(AnswerKind::TcpReset, 0, 0, 57, public4, ACK),
            ),
            (
                "IPv4: SYN-ACK",
                to_device(&ip4(
                    PUBLIC4,
                    DEVICE4,
                    57,
                    6,
                    &[],
                    &tcp_flags(443, 40000, 0x12),
                )),
                tcp4,
                answer(AnswerKind::SynAck, 0, 0, 57, public4, ACK),
            ),
            (
                "IPv4: another TCP segment",
                to_device(&ip4(
                    PUBLIC4,
                    DEVICE4,
                    57,
                    6,
                    &[],
                    &tcp_flags(443, 40000, 0x10),
                )),
                tcp4,
                answer(AnswerKind::Other, 0, 0, 57, public4, ACK),
            ),
            (
                "IPv4: UDP",
                to_device(&ip4(PUBLIC4, DEVICE4, 57, 17, &[], &udp(53, 5000))),
                udp4,
                answer(AnswerKind::Udp, 0, 0, 57, public4, 0),
            ),
            (
                "IPv4: echo reply",
                to_device(&ip4(PUBLIC4, DEVICE4, 57, 1, &[], &echo(0, 0x1234))),
                ping4,
                answer(AnswerKind::EchoReply, 0, 0, 57, public4, 0),
            ),
            (
                "IPv6: time exceeded, TCP quoted",
                to_device(&ip6(
                    HOP6,
                    DEVICE6,
                    61,
                    58,
                    &icmp(3, 0, [0; 4], &quoted6(6, syn6)),
                )),
                tcp6,
                answer(AnswerKind::TimeExceeded, 3, 0, 61, hop6, SEQ),
            ),
            (
                "IPv6: unreachable, UDP quoted",
                to_device(&ip6(
                    PUBLIC6,
                    DEVICE6,
                    55,
                    58,
                    &icmp(1, 4, [0; 4], &quoted6(17, &udp(5000, 53)[..8])),
                )),
                udp6,
                answer(AnswerKind::Unreachable, 1, 4, 55, public6, quoted_udp),
            ),
            (
                "IPv6: packet too big",
                to_device(&ip6(
                    HOP6,
                    DEVICE6,
                    61,
                    58,
                    &icmp(2, 0, [0, 0, 5, 0], &quoted6(6, syn6)),
                )),
                tcp6,
                answer(AnswerKind::Other, 2, 0, 61, hop6, SEQ),
            ),
            (
                "IPv6: time exceeded, an echo quoted",
                to_device(&ip6(
                    HOP6,
                    DEVICE6,
                    61,
                    58,
                    &icmp(3, 0, [0; 4], &quoted6(58, &echo(128, 0x5678))),
                )),
                ping6,
                answer(AnswerKind::TimeExceeded, 3, 0, 61, hop6, 0x5678_0001),
            ),
            (
                "IPv6: TCP reset",
                to_device(&ip6(PUBLIC6, DEVICE6, 55, 6, &tcp_flags(443, 40000, 0x04))),
                tcp6,
                answer(AnswerKind::TcpReset, 0, 0, 55, public6, ACK),
            ),
            (
                "IPv6: UDP",
                to_device(&ip6(PUBLIC6, DEVICE6, 55, 17, &udp(53, 5000))),
                udp6,
                answer(AnswerKind::Udp, 0, 0, 55, public6, 0),
            ),
            (
                "IPv6: echo reply",
                to_device(&ip6(PUBLIC6, DEVICE6, 55, 58, &echo(129, 0x5678))),
                ping6,
                answer(AnswerKind::EchoReply, 129, 0, 55, public6, 0),
            ),
        ]
    }

    /// The maps of the breakout check with `pending` tests waiting and
    /// those of `probes` in it, no answer yet.
    fn check_maps(pending: u32, probes: &[ProbeKey]) -> Others {
        let mut maps =
            BTreeMap::from([((MAP_FW_PEND, vec![0; 4]), pending.to_ne_bytes().to_vec())]);
        for p in probes {
            maps.insert(
                (MAP_FW_PROBE, p.to_bytes().to_vec()),
                vec![0; usize::try_from(PROBE_VALUE_SIZE).unwrap()],
            );
        }
        maps
    }

    /// The answer to the test of `key` in `maps`.
    fn caught(maps: &Others, key: &ProbeKey) -> Option<ProbeAnswer> {
        ProbeAnswer::from_bytes(&maps[&(MAP_FW_PROBE, key.to_bytes().to_vec())])
    }

    /// The entry of the device in the map of the gateways, of the family.
    fn gateways(maps: &Others, family: u8) -> Option<&Vec<u8>> {
        let key = GwKey {
            id: ID,
            family,
            device: DEVICE,
        };
        maps.get(&(MAP_FW_GW, key.to_bytes().to_vec()))
    }

    /// The gateway of the device in the map, of the family, at `now`.
    fn gateway_of(maps: &Others, family: u8, now: u64) -> Option<[u8; 6]> {
        gw_of(gateways(maps, family)?, now)
    }

    /// The gateways in the places of the device's entry, of the family.
    fn places_of(maps: &Others, family: u8) -> Vec<[u8; 6]> {
        let value = gateways(maps, family).cloned().unwrap_or_default();
        (value.as_chunks::<16>().0.iter())
            .map(|place| <[u8; 6]>::try_from(&place[..6]).unwrap())
            .filter(|mac| *mac != [0; 6])
            .collect()
    }

    /// A frame as a program sees it: the interface it came in on, the tag
    /// in its metadata (protocol, TCI), the frame.
    #[derive(Debug, Clone)]
    struct Skb {
        came_in_on: u32,
        tag: Option<(u16, u16)>,
        frame: Vec<u8>,
    }

    /// What a run of [`run`] took and left: instructions, loads of the
    /// frame, the return value, the frame, its tag, updates of the maps of
    /// the breakout check.
    #[derive(Debug)]
    struct Ran {
        insns: usize,
        loads: usize,
        ret: i32,
        frame: Vec<u8>,
        tag: Option<(u16, u16)>,
        updates: usize,
    }

    /// The maps of the breakout check in a run of [`run_maps`]: the value
    /// by placeholder and key.
    type Others = BTreeMap<(i32, Vec<u8>), Vec<u8>>;

    /// The sizes of a key and a value of a map of the breakout check.
    fn sizes(map: i32) -> (usize, usize) {
        let size = |v: u32| usize::try_from(v).unwrap();
        match map {
            MAP_FW_GW => (size(GW_KEY_SIZE), size(GW_VALUE_SIZE)),
            MAP_FW_PROBE => (size(PROBE_KEY_SIZE), size(PROBE_VALUE_SIZE)),
            MAP_FW_PEND => (4, 4),
            other => panic!("map {other}"),
        }
    }

    /// Runs the program `insns` on `skb` at the time `now`, the map of the
    /// routers `routers` (`skb->pkt_type` as `eth_type_trans` sets it).
    fn run(insns: &[Insn], skb: &Skb, routers: &mut BTreeMap<u64, u64>, now: u64) -> Ran {
        run_maps(insns, skb, routers, &mut Others::new(), now)
    }

    /// [`run`] with the maps of the breakout check `others` (an entry of
    /// its array of the tests waiting there, or none: no map).
    fn run_maps(
        insns: &[Insn],
        skb: &Skb,
        routers: &mut BTreeMap<u64, u64>,
        others: &mut Others,
        now: u64,
    ) -> Ran {
        const CTX: u64 = 1 << 40;
        const STACK: u64 = 3 << 40;
        const VALUE: u64 = 5 << 40;
        const MAP: u64 = 7 << 40;
        const OTHER: u64 = 9 << 40;
        let mut frame = skb.frame.clone();
        let mut tag = skb.tag;
        let mut stack = [0u8; 512];
        let mut r = [0u64; 11];
        r[1] = CTX;
        r[10] = STACK;
        let mut found = 0u64;
        // (The values of the others found, by their place after OTHER.)
        let mut handed: Vec<(i32, Vec<u8>)> = Vec::new();
        let mut updates = 0;
        let (mut pc, mut n, mut loads) = (0usize, 0usize, 0usize);
        let bytes = |code: u8| match code & 0x18 {
            0x10 => 1,
            0x08 => 2,
            0x00 => 4,
            _ => 8,
        };
        let on_stack = |a: u64| usize::try_from(a - (STACK - 512)).unwrap();
        let read = |stack: &[u8; 512], at: u64, len: usize| {
            let mut v = [0u8; 8];
            v[..len].copy_from_slice(&stack[on_stack(at)..on_stack(at) + len]);
            u64::from_le_bytes(v)
        };
        loop {
            let i = insns[pc];
            pc += 1;
            n += 1;
            let (dst, src) = (usize::from(i.regs & 0x0f), usize::from(i.regs >> 4));
            let imm = i64::from(i.imm) as u64;
            let at = |base: u64| base.wrapping_add(i64::from(i.off) as u64);
            match i.code & 0x07 {
                LD => {
                    let high = u64::from(insns[pc].imm as u32);
                    pc += 1;
                    r[dst] = if src == usize::from(PSEUDO_MAP_FD) {
                        assert!(
                            [MAP_ROUTERS6, MAP_FW_GW, MAP_FW_PROBE, MAP_FW_PEND].contains(&i.imm),
                            "map {}",
                            i.imm
                        );
                        MAP + u64::try_from(i.imm - MAP_ROUTERS6).unwrap()
                    } else {
                        u64::from(i.imm as u32) | high << 32
                    };
                }
                ALU | ALU64 if i.code & 0xf0 == END => {
                    r[dst] = match i.imm {
                        16 => u64::from((r[dst] as u16).swap_bytes()),
                        32 => u64::from((r[dst] as u32).swap_bytes()),
                        _ => r[dst].swap_bytes(),
                    };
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
                    r[dst] = if (STACK - 512..STACK).contains(&a) {
                        read(&stack, a, bytes(i.code))
                    } else if a == VALUE {
                        routers[&found]
                    } else if a >= OTHER {
                        let (slot, off) = ((a - OTHER) / 4096, (a - OTHER) % 4096);
                        let value = &others[&handed[usize::try_from(slot).unwrap()]];
                        let off = usize::try_from(off).unwrap();
                        let mut v = [0u8; 8];
                        let len = bytes(i.code);
                        v[..len].copy_from_slice(&value[off..off + len]);
                        u64::from_le_bytes(v)
                    } else {
                        assert_eq!(r[src], CTX, "only the skb, the stack, the map read");
                        let (proto, tci) = tag.unwrap_or_default();
                        let to = &frame[..6];
                        let pkt_type = if to == [0xff; 6] {
                            PACKET_BROADCAST
                        } else if to[0] & 1 == 1 {
                            PACKET_MULTICAST
                        } else {
                            3
                        };
                        match i.off {
                            SKB_LEN => frame.len() as u64,
                            SKB_PKT_TYPE => pkt_type as u64,
                            SKB_PROTOCOL => u64::from(u16::from_ne_bytes([frame[12], frame[13]])),
                            SKB_VLAN_PRESENT => u64::from(tag.is_some()),
                            SKB_VLAN_PROTO => u64::from(proto.to_be()),
                            SKB_VLAN_TCI => u64::from(tci),
                            SKB_INGRESS_IFINDEX => u64::from(skb.came_in_on),
                            off => panic!("__sk_buff field {off} at {}", pc - 1),
                        }
                    };
                }
                class @ (ST | STX) => {
                    let a = at(r[dst]);
                    let v = if class == ST { imm } else { r[src] };
                    let len = bytes(i.code);
                    if a >= OTHER {
                        let (slot, off) = ((a - OTHER) / 4096, (a - OTHER) % 4096);
                        let value = others
                            .get_mut(&handed[usize::try_from(slot).unwrap()])
                            .unwrap();
                        let off = usize::try_from(off).unwrap();
                        value[off..off + len].copy_from_slice(&v.to_le_bytes()[..len]);
                        continue;
                    }
                    assert!(
                        (STACK - 512..STACK).contains(&a),
                        "a store not to the stack"
                    );
                    stack[on_stack(a)..on_stack(a) + len].copy_from_slice(&v.to_le_bytes()[..len]);
                }
                class @ (JMP | JMP32) => {
                    let v = if i.code & X != 0 { r[src] } else { imm };
                    let (d, v) = if class == JMP {
                        (r[dst], v)
                    } else {
                        (r[dst] & 0xffff_ffff, v & 0xffff_ffff)
                    };
                    let taken = match i.code & 0xf0 {
                        CALL => {
                            match i.imm {
                                SKB_LOAD_BYTES => {
                                    loads += 1;
                                    let from = usize::try_from(r[2]).unwrap();
                                    let len = usize::try_from(r[4]).unwrap();
                                    if let Some(got) = frame.get(from..from + len) {
                                        let to = on_stack(r[3]);
                                        stack[to..to + len].copy_from_slice(got);
                                        r[0] = 0;
                                    } else {
                                        r[0] = (-14i64) as u64;
                                    }
                                }
                                SKB_STORE_BYTES => {
                                    let to = usize::try_from(r[2]).unwrap();
                                    let len = usize::try_from(r[4]).unwrap();
                                    let from = on_stack(r[3]);
                                    frame[to..to + len].copy_from_slice(&stack[from..from + len]);
                                    r[0] = 0;
                                }
                                SKB_VLAN_PUSH => {
                                    assert_eq!((r[1], tag), (CTX, None), "one tag");
                                    let proto = u16::try_from(r[2]).unwrap();
                                    tag = Some((u16::from_be(proto), r[3] as u16));
                                    r[0] = 0;
                                }
                                KTIME_GET_NS | KTIME_GET_COARSE_NS => r[0] = now,
                                MAP_LOOKUP_ELEM if r[1] == MAP => {
                                    found = read(&stack, r[2], 8);
                                    r[0] = if routers.contains_key(&found) {
                                        VALUE
                                    } else {
                                        0
                                    };
                                }
                                MAP_UPDATE_ELEM if r[1] == MAP => {
                                    assert_eq!(r[4], 0);
                                    routers.insert(read(&stack, r[2], 8), read(&stack, r[3], 8));
                                    r[0] = 0;
                                }
                                MAP_LOOKUP_ELEM => {
                                    let map = MAP_ROUTERS6 + i32::try_from(r[1] - MAP).unwrap();
                                    let (k, _) = sizes(map);
                                    let key = stack[on_stack(r[2])..on_stack(r[2]) + k].to_vec();
                                    r[0] = if others.contains_key(&(map, key.clone())) {
                                        handed.push((map, key));
                                        OTHER + 4096 * u64::try_from(handed.len() - 1).unwrap()
                                    } else {
                                        0
                                    };
                                }
                                MAP_UPDATE_ELEM => {
                                    assert_eq!(r[4], 0);
                                    let map = MAP_ROUTERS6 + i32::try_from(r[1] - MAP).unwrap();
                                    let (k, v) = sizes(map);
                                    let key = stack[on_stack(r[2])..on_stack(r[2]) + k].to_vec();
                                    let value = stack[on_stack(r[3])..on_stack(r[3]) + v].to_vec();
                                    others.insert((map, key), value);
                                    updates += 1;
                                    r[0] = 0;
                                }
                                other => panic!("helper {other} at {}", pc - 1),
                            }
                            r[1..=5].fill(0xdead);
                            false
                        }
                        EXIT => {
                            return Ran {
                                insns: n,
                                loads,
                                ret: r[0] as i32,
                                frame,
                                tag,
                                updates,
                            };
                        }
                        JA => true,
                        JEQ => d == v,
                        JNE => d != v,
                        JGT => d > v,
                        JGE => d >= v,
                        JLT => d < v,
                        JLE => d <= v,
                        op => panic!("jump {op:#x} at {}", pc - 1),
                    };
                    if taken {
                        pc =
                            usize::try_from(i64::try_from(pc).unwrap() + i64::from(i.off)).unwrap();
                    }
                }
                class => panic!("class {class:#x} at {}", pc - 1),
            }
        }
    }

    /// What frames cost per hook (instructions without the 3 of every
    /// program; loads of the frame): those that touch nothing of a
    /// breakout a few instructions from the metadata; one of a VLAN of a
    /// breakout one load of its headers, a forwarded one (where router MACs
    /// are dropped) one of its destination MAC; IPv6 to a public address
    /// the lookup of its router; nothing a second load on the way. The
    /// breakout check: a frame to the router the time and one lookup of its
    /// gateway more (25 instructions; and an update where it is new); out of
    /// a trunk port, a frame from elsewhere than the tunnel 2 instructions
    /// more, one from the tunnel while no test waits one lookup of the array
    /// (12), while one waits a load of its headers (up to three tries: the
    /// longest first, a frame shorter than 70 bytes more) and one lookup of
    /// the tests.
    #[test]
    fn what_frames_cost() {
        let now = 1 << 40;
        let mut routers = BTreeMap::from([(key(ID, ROUTER6), now - 1)]);
        let q = |vid: u16| Some((0x8100, vid));
        // (No test waits; the gateway is learned in the first case that
        // goes to the router with the check.)
        let mut maps = check_maps(0, &[]);
        let mut cost = |spec: &HookSpec, came_in_on, tag, frame: &[u8]| {
            let skb = Skb {
                came_in_on,
                tag,
                frame: frame.to_vec(),
            };
            let ran = run_maps(&hookgen::program(spec), &skb, &mut routers, &mut maps, now);
            (ran.ret, ran.insns - 3, ran.loads)
        };
        let (pass, shot) = (TC_ACT_UNSPEC, TC_ACT_SHOT);
        let arp = [eth([0xff; 6], DEVICE, 0x0806), vec![0; 28]].concat();
        let public = v4(GATEWAY, PUBLIC4, 17, &[], 0, &udp(5000, 53));
        let private = v4(GATEWAY, [10, 1, 2, 3], 17, &[], 0, &udp(5000, 53));
        let mdns = v4(
            [1, 0, 0x5e, 0, 0, 0xfb],
            [224, 0, 0, 251],
            17,
            &[],
            0,
            &udp(5353, 5353),
        );
        let public6 = v6(ROUTER6, DEVICE, PUBLIC6, &[], 6, &tcp(5000, 443));
        let no_router6 = v6(GATEWAY, DEVICE, PUBLIC6, &[], 6, &tcp(5000, 443));
        let ula6 = v6(ROUTER6, DEVICE, [0xfd; 16], &[], 6, &tcp(5000, 443));
        let to_router = v4(ROUTER, PUBLIC4, 17, &[], 0, &udp(5000, 53));

        let (trunk_in, tunnel_in, tunnel_out, trunk_out, port_out) = (
            trunk_in(),
            tunnel_in(),
            tunnel_out(),
            trunk_out(),
            port_out(),
        );
        let (checked_in, checked_out) = (trunk_in_checked(), trunk_out_checked());
        let ra = ra(ROUTER6, &[]);
        let cases = [
            ("trunk in, ARP", &trunk_in, 0, None, &arp, pass, 4, 0),
            (
                "IPv4 of another VLAN",
                &trunk_in,
                0,
                q(99),
                &public,
                pass,
                17,
                0,
            ),
            ("IPv4 multicast", &trunk_in, 0, None, &mdns, pass, 9, 0),
            ("IPv4 kept", &trunk_in, 0, None, &private, pass, 43, 1),
            (
                "IPv4 to the router",
                &trunk_in,
                0,
                None,
                &public,
                pass,
                42,
                1,
            ),
            (
                "IPv6 of another VLAN",
                &trunk_in,
                0,
                q(99),
                &public6,
                pass,
                18,
                0,
            ),
            ("IPv6 kept", &trunk_in, 0, q(30), &ula6, pass, 48, 1),
            (
                "IPv6 to no router",
                &trunk_in,
                0,
                q(30),
                &no_router6,
                pass,
                66,
                1,
            ),
            (
                "IPv6 to the router",
                &trunk_in,
                0,
                q(30),
                &public6,
                pass,
                80,
                1,
            ),
            ("an RA", &trunk_in, 0, q(30), &ra, pass, 97, 1),
            ("tunnel in, IPv4", &tunnel_in, 0, q(30), &public, pass, 3, 0),
            (
                "IPv6 of another VLAN",
                &tunnel_in,
                0,
                q(99),
                &public6,
                pass,
                12,
                0,
            ),
            ("IPv6", &tunnel_in, 0, q(30), &public6, pass, 32, 1),
            (
                "tunnel out, of the box",
                &tunnel_out,
                0,
                q(30),
                &public,
                pass,
                2,
                0,
            ),
            (
                "from a breakout port",
                &tunnel_out,
                21,
                q(30),
                &public,
                shot,
                3,
                0,
            ),
            ("forwarded", &tunnel_out, 9, q(30), &public, pass, 20, 1),
            (
                "from the trunk port",
                &tunnel_out,
                7,
                q(30),
                &public,
                pass,
                72,
                1,
            ),
            (
                "trunk out, forwarded",
                &trunk_out,
                9,
                q(40),
                &public,
                pass,
                29,
                1,
            ),
            ("SSDP may be", &trunk_out, 9, q(30), &public, pass, 76, 1),
            ("from a router", &trunk_out, 21, None, &public, pass, 60, 1),
            (
                "port out, to the router",
                &port_out,
                7,
                None,
                &to_router,
                pass,
                15,
                1,
            ),
            ("from elsewhere", &port_out, 9, None, &public, shot, 4, 0),
            (
                "the check: IPv4 to the router, a new gateway",
                &checked_in,
                0,
                None,
                &public,
                pass,
                72,
                1,
            ),
            (
                "a known gateway",
                &checked_in,
                0,
                None,
                &public,
                pass,
                67,
                1,
            ),
            (
                "IPv6 to the router, a new gateway",
                &checked_in,
                0,
                q(30),
                &public6,
                pass,
                110,
                1,
            ),
            (
                "IPv6, a known gateway",
                &checked_in,
                0,
                q(30),
                &public6,
                pass,
                105,
                1,
            ),
            (
                "trunk out with the check, forwarded",
                &checked_out,
                9,
                q(40),
                &public,
                pass,
                31,
                1,
            ),
            ("of the box", &checked_out, 0, q(40), &public, pass, 4, 0),
            (
                "from the tunnel, no test waits",
                &checked_out,
                TUNNEL,
                q(40),
                &public,
                pass,
                41,
                1,
            ),
        ];
        let mut wrong = Vec::new();
        for (what, spec, came_in_on, tag, frame, ret, insns, loads) in cases {
            let got = cost(spec, came_in_on, tag, frame);
            if got != (ret, insns, loads) {
                wrong.push(format!("{what}: {got:?}, not {:?}", (ret, insns, loads)));
            }
        }
        // A test waits: a frame from the tunnel that answers none, one that
        // does (the first of `answers`).
        let (_, answer, key, _) = answers().swap_remove(0);
        let mut maps = check_maps(1, &[key]);
        for (what, frame, ret, insns, loads) in [
            ("a test waits, a short frame", &public, pass, 154, 4),
            ("its answer", &answer, shot, 189, 3),
        ] {
            let skb = Skb {
                came_in_on: TUNNEL,
                tag: q(30),
                frame: frame.clone(),
            };
            let ran = run_maps(
                &hookgen::program(&checked_out),
                &skb,
                &mut routers,
                &mut maps,
                now,
            );
            let got = (ran.ret, ran.insns - 3, ran.loads);
            if got != (ret, insns, loads) {
                wrong.push(format!("{what}: {got:?}, not {:?}", (ret, insns, loads)));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// A frame of the router gets the tag the bridge would give it: that of
    /// 802.1Q with the VLAN of the port and no priority, whatever it carries.
    /// One that has a tag keeps it.
    #[test]
    fn the_frames_of_the_router_get_the_tag_of_their_vlan() {
        let insns = hookgen::program(&port_in());
        let public = v4(DEVICE, PUBLIC4, 6, &[], 0, &tcp(443, 5000));
        let arp = [eth([0xff; 6], ROUTER, 0x0806), vec![0; 28]].concat();
        for (tag, want, cost) in [
            (None, (0x8100, 30), 7),
            (Some((0x8100, 0x6028)), (0x8100, 0x6028), 2),
            (Some((0x88a8, 30)), (0x88a8, 30), 2),
        ] {
            for frame in [&public, &arp] {
                let skb = Skb {
                    came_in_on: 21,
                    tag,
                    frame: frame.clone(),
                };
                let ran = run(&insns, &skb, &mut BTreeMap::new(), 0);
                assert_eq!((ran.ret, ran.tag), (TC_ACT_UNSPEC, Some(want)));
                assert_eq!(&ran.frame, frame, "as it was");
                assert_eq!((ran.insns - 3, ran.loads), (cost, 0));
            }
        }
        // No VLAN of a bridge: no tag.
        for vid in [0, 0x1000] {
            let mut none = port_in();
            none.breakout.tag = Some(vid);
            assert_eq!(hookgen::program(&none).len(), 3);
        }
    }

    /// An untagged fragment that comes in on a trunk port gets the tag of
    /// its PVID (netfilter would put it together with the others, too large
    /// for every tunnel by then), of either IP version and every part of the
    /// packet. Any other frame stays as it was: a whole packet (the rules of
    /// the box see it as before), one with a tag, one that is no IP.
    #[test]
    fn untagged_fragments_get_the_tag_of_the_port() {
        let spec = HookSpec {
            tag_fragments: Some(30),
            ..HookSpec::new(Direction::Ingress)
        };
        let insns = hookgen::program(&spec);
        let ip4 = |frag| v4(GATEWAY, [10, 30, 0, 9], 17, &[], frag, &udp(5000, 5000));
        let ip6 = |ext: &[(u8, Vec<u8>)]| v6(GATEWAY, DEVICE, PUBLIC6, ext, 17, &udp(5000, 5000));
        let part = |offset: u8, more: u8| (44, vec![0, 0, offset, more, 0, 0, 0, 1]);
        let options = (60, vec![0, 0, 1, 4, 0, 0, 0, 0]);
        let tag = Some((0x8100, 30));
        let cases = [
            ("the first of IPv4", ip4(0x2000), None, tag),
            ("one between", ip4(0x20b9), None, tag),
            ("the last", ip4(0x0172), None, tag),
            ("one far behind", ip4(0x1f00), None, tag),
            ("whole", ip4(0), None, None),
            ("whole, not to be cut", ip4(0x4000), None, None),
            ("the first of IPv6", ip6(&[part(0, 1)]), None, tag),
            ("the last of IPv6", ip6(&[part(5, 0xa8)]), None, tag),
            ("IPv6, whole", ip6(&[]), None, None),
            ("IPv6 with options, whole", ip6(&[options]), None, None),
            (
                "ARP",
                [eth([0xff; 6], DEVICE, 0x0806), vec![44; 28]].concat(),
                None,
                None,
            ),
            ("too short", eth(GATEWAY, DEVICE, 0x0800), None, None),
        ];
        let tagged = [
            ("tagged", ip4(0x2000), Some((0x8100, 0x6028)), 0x6028),
            ("tagged, IPv6", ip6(&[part(0, 1)]), Some((0x8100, 40)), 40),
        ]
        .map(|(what, frame, tag, tci)| (what, frame, tag, Some((0x8100, tci))));
        for (what, frame, tag, want) in cases.into_iter().chain(tagged) {
            let skb = Skb {
                came_in_on: 4,
                tag,
                frame,
            };
            let ran = run(&insns, &skb, &mut BTreeMap::new(), 0);
            assert_eq!((ran.ret, ran.tag), (TC_ACT_UNSPEC, want), "{what}");
            assert_eq!(ran.frame, skb.frame, "{what}: as it was");
        }
        // It knows itself by its name, and does nothing on the way out or
        // for a VLAN no bridge has.
        assert!(spec.name().ends_with(" fragtag=30"), "{}", spec.name());
        for (vid, direction) in [
            (30, Direction::Egress),
            (0, Direction::Ingress),
            (0x1000, Direction::Ingress),
        ] {
            let none = HookSpec {
                tag_fragments: Some(vid),
                ..HookSpec::new(direction)
            };
            assert_eq!(hookgen::program(&none).len(), 3);
        }
    }

    /// The breakout check learns the gateway of a device where its frames
    /// go to the router for the breakout (not for UPnP, not kept in the
    /// network), per family: once, another one besides it, and one in the
    /// place of another only once the device did not send through that one
    /// for [`GW_HOLD_SECS`]. Without the check there is no code for it.
    #[test]
    fn the_check_learns_the_gateway_once_and_holds_it() {
        let now = 1 << 40;
        let s = 1_000_000_000;
        assert_eq!(GW_HOLD_SECS, 30);
        let mut routers = BTreeMap::from([(key(ID, ROUTER6), now - 1)]);
        let mut maps = check_maps(0, &[]);
        let insns = hookgen::program(&trunk_in_checked());
        let mut send = |frame: &[u8], maps: &mut Others, at: u64| {
            let skb = Skb {
                came_in_on: 0,
                tag: None,
                frame: frame.to_vec(),
            };
            let ran = run_maps(&insns, &skb, &mut routers, maps, at);
            assert_eq!(ran.ret, TC_ACT_UNSPEC);
            (ran.frame[..6].try_into().unwrap(), ran.updates)
        };
        let private = v4(GATEWAY, [10, 1, 2, 3], 17, &[], 0, &udp(5000, 53));
        assert_eq!(send(&private, &mut maps, now), (GATEWAY, 0), "kept");
        let upnp = v4(GATEWAY, [192, 0, 0, 8], 6, &[], 0, &tcp(5000, 2869));
        assert_eq!(send(&upnp, &mut maps, now), (ROUTER, 0), "UPnP");
        assert_eq!(gateway_of(&maps, FAMILY_V4, now), None);
        let public = v4(GATEWAY, PUBLIC4, 17, &[], 0, &udp(5000, 53));
        assert_eq!(send(&public, &mut maps, now), (ROUTER, 1), "the first");
        assert_eq!(gateway_of(&maps, FAMILY_V4, now), Some(GATEWAY));
        assert_eq!(send(&public, &mut maps, now), (ROUTER, 0), "known");
        let via = |gateway: [u8; 6]| {
            let mut frame = public.clone();
            frame[..6].copy_from_slice(&gateway);
            frame
        };
        let (other, third) = ([2, 0, 0, 0, 0x9a, 2], [2, 0, 0, 0, 0x9a, 3]);
        // Another one besides it; a third waits while the device uses both.
        assert_eq!(send(&via(other), &mut maps, now + s), (ROUTER, 0));
        assert_eq!(send(&via(third), &mut maps, now + 2 * s), (ROUTER, 0));
        assert_eq!(places_of(&maps, FAMILY_V4), [GATEWAY, other]);
        assert_eq!(gateway_of(&maps, FAMILY_V4, now + 2 * s), Some(GATEWAY));
        // It keeps to the first: the third takes the place of the other
        // once that one was not used for the hold.
        send(&public, &mut maps, now + 20 * s);
        send(&via(third), &mut maps, now + 30 * s);
        assert_eq!(places_of(&maps, FAMILY_V4), [GATEWAY, other]);
        send(&via(third), &mut maps, now + 32 * s);
        assert_eq!(places_of(&maps, FAMILY_V4), [GATEWAY, third]);
        assert_eq!(gateway_of(&maps, FAMILY_V4, now + 32 * s), Some(GATEWAY));
        // It moved on to the third: that one is its gateway once it did
        // not use the first for the hold.
        send(&via(third), &mut maps, now + 49 * s);
        assert_eq!(gateway_of(&maps, FAMILY_V4, now + 49 * s), Some(GATEWAY));
        assert_eq!(gateway_of(&maps, FAMILY_V4, now + 50 * s), Some(third));
        // Neither used for the hold: anew.
        assert_eq!(send(&via(other), &mut maps, now + 90 * s), (ROUTER, 1));
        assert_eq!(places_of(&maps, FAMILY_V4), [other]);
        assert_eq!(gateway_of(&maps, FAMILY_V6, now), None);
        let public6 = v6(ROUTER6, DEVICE, PUBLIC6, &[], 6, &tcp(5000, 443));
        assert_eq!(send(&public6, &mut maps, now), (ROUTER, 1), "IPv6");
        assert_eq!(send(&public6, &mut maps, now), (ROUTER, 0), "IPv6, known");
        assert_eq!(gateway_of(&maps, FAMILY_V6, now), Some(ROUTER6));
        assert_eq!(gateway_of(&maps, FAMILY_V4, now + 90 * s), Some(other));

        let uses = |spec: &HookSpec, map: i32| {
            hookgen::program(spec)
                .iter()
                .any(|i| i.code == LD | IMM | Size::DW as u8 && i.imm == map)
        };
        assert!(uses(&trunk_in_checked(), MAP_FW_GW));
        assert!(!uses(&trunk_in(), MAP_FW_GW), "no check, no code");
        assert!(!uses(&trunk_out(), MAP_FW_PEND), "no check, no code");
        assert!(uses(&trunk_out_checked(), MAP_FW_PEND));
    }

    /// Each answer to a test of the breakout check that comes back through
    /// the tunnel is caught: the first written into the test's entry, it
    /// and every one after it dropped. A frame that answers no test passes
    /// as it was: another test's, one from another port (the router's: the
    /// real connection's), while no test waits, of the box itself.
    #[test]
    fn the_catcher_catches_the_answers_and_drops_them() {
        let now = 1 << 40;
        let mut routers = BTreeMap::new();
        let insns = hookgen::program(&trunk_out_checked());
        let mut send = |frame: &[u8], came_in_on, maps: &mut Others, at| {
            let skb = Skb {
                came_in_on,
                tag: Some((0x8100, 30)),
                frame: frame.to_vec(),
            };
            let ran = run_maps(&insns, &skb, &mut routers, maps, at);
            assert_eq!(ran.frame, frame, "as it was");
            ran
        };
        for (what, frame, key, want) in answers() {
            let mut maps = check_maps(1, &[key]);
            let ran = send(&frame, TUNNEL, &mut maps, now);
            assert_eq!(ran.ret, TC_ACT_SHOT, "{what}");
            let want = ProbeAnswer { at: now, ..want };
            assert_eq!(caught(&maps, &key), Some(want), "{what}");
            let ran = send(&frame, TUNNEL, &mut maps, now + 1000);
            assert_eq!(ran.ret, TC_ACT_SHOT, "{what}: again");
            assert_eq!(caught(&maps, &key), Some(want), "{what}: the first stays");

            // Another test's, from the router's port, while none waits.
            let mut other = key;
            other.device_port ^= 1;
            let mut maps = check_maps(1, &[other]);
            let ran = send(&frame, TUNNEL, &mut maps, now);
            assert_eq!(ran.ret, TC_ACT_UNSPEC, "{what}: another test");
            assert_eq!(caught(&maps, &other), None, "{what}: another test");
            let mut maps = check_maps(1, &[key]);
            for came_in_on in [21, 0] {
                let ran = send(&frame, came_in_on, &mut maps, now);
                assert_eq!(ran.ret, TC_ACT_UNSPEC, "{what}: from {came_in_on}");
            }
            let mut maps = check_maps(0, &[key]);
            assert_eq!(send(&frame, TUNNEL, &mut maps, now).ret, TC_ACT_UNSPEC);
            assert_eq!(caught(&maps, &key), None, "{what}: none waits");
        }
        // What the catcher does not read: IPv4 with options, a later
        // fragment, an ICMP error that quotes no IP header, ARP.
        let (_, rst, key, _) = answers().swap_remove(3);
        let options = to_device(&ip4(
            PUBLIC4,
            DEVICE4,
            57,
            6,
            &[1, 1, 1, 1],
            &tcp_flags(443, 40000, 0x14),
        ));
        let mut later = rst.clone();
        later[ETH as usize + 6] = 0x20;
        later[ETH as usize + 7] = 1;
        let mut bad = to_device(&ip4(
            HOP4,
            DEVICE4,
            62,
            1,
            &[],
            &icmp(11, 0, [0; 4], &[0; 28]),
        ));
        bad[ETH as usize + 28] = 0x65;
        let arp = [eth(DEVICE, GATEWAY, 0x0806), vec![0; 28]].concat();
        for (what, frame) in [
            ("options", options),
            ("later", later),
            ("bad", bad),
            ("ARP", arp),
        ] {
            let mut maps = check_maps(1, &[key]);
            assert_eq!(
                send(&frame, TUNNEL, &mut maps, now).ret,
                TC_ACT_UNSPEC,
                "{what}"
            );
            assert_eq!(caught(&maps, &key), None, "{what}");
        }
    }

    /// IPv6 to the /48 of its source (another VLAN of the network, the
    /// server site) stays in the tunnel, also to a router that counts; from
    /// another prefix (or a link-local address) it goes to the router.
    #[test]
    fn ipv6_to_the_own_prefix_stays_in_the_tunnel() {
        let now = 1 << 40;
        let mut routers = BTreeMap::from([(key(ID, ROUTER6), now - 1)]);
        let insns = hookgen::program(&trunk_in());
        let mut diverted = |source: [u8; 16]| {
            let mut frame = v6(ROUTER6, DEVICE, PUBLIC6, &[], 6, &tcp(5000, 443));
            frame[22..38].copy_from_slice(&source);
            let skb = Skb {
                came_in_on: 0,
                tag: Some((0x8100, 30)),
                frame: frame.clone(),
            };
            run(&insns, &skb, &mut routers, now).frame != frame
        };
        let mut own = PUBLIC6;
        own[15] = 9;
        let mut other = PUBLIC6;
        other[5] = 1;
        assert!(!diverted(own), "the same /48");
        assert!(diverted(other), "another /48");
        let mut link_local = [0; 16];
        link_local[..2].copy_from_slice(&[0xfe, 0x80]);
        link_local[15] = 2;
        assert!(diverted(link_local));
    }

    /// A router that keeps advertising is renewed once its time is older
    /// than half the timeout, so it never drops out; within that, nothing
    /// is written.
    #[test]
    fn a_router_that_keeps_advertising_stays() {
        let now = 1 << 44;
        let insns = hookgen::program(&trunk_in());
        let skb = Skb {
            came_in_on: 0,
            tag: Some((0x8100, 30)),
            frame: ra(ROUTER6, &[]),
        };
        let half = TIMEOUT_NS / 2;
        for (seen, renewed) in [(now - half + 1, false), (now - half - 1, true)] {
            let mut routers = BTreeMap::from([(key(ID, ROUTER6), seen)]);
            run(&insns, &skb, &mut routers, now);
            let at = routers[&key(ID, ROUTER6)];
            assert_eq!(
                at == now,
                renewed,
                "seen {} s ago",
                (now - seen) / 1_000_000_000
            );
        }
    }

    /// The routers in the map of the routers (not the shares of the VLANs).
    fn learned_of(routers: &BTreeMap<u64, u64>) -> Vec<u64> {
        (routers.keys().copied())
            .filter(|k| k & SHARE_MAC != SHARE_MAC)
            .collect()
    }

    /// A router is learned only from an advertisement RFC 4861 takes: sent
    /// on the link (a hop limit of 255), code 0, as long as its fields; one
    /// of a router from a link-local address, one of a neighbour to a group
    /// not solicited.
    #[test]
    fn routers_are_learned_from_valid_advertisements_only() {
        let now = 1 << 40;
        let insns = hookgen::program(&trunk_in());
        let learns = |frame: Vec<u8>| {
            let mut routers = BTreeMap::new();
            let skb = Skb {
                came_in_on: 0,
                tag: Some((0x8100, 30)),
                frame,
            };
            run(&insns, &skb, &mut routers, now);
            !learned_of(&routers).is_empty()
        };
        // (In the frame: the hop limit at 21, the source at 22, ICMPv6 at
        // 54.)
        let with = |mut frame: Vec<u8>, at: usize, bytes: &[u8]| {
            frame[at..at + bytes.len()].copy_from_slice(bytes);
            frame
        };
        let link_local = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let solicited = v6(DEVICE, ROUTER6, link_local, &[], 58, &icmp6(136, 0xe0));
        for (what, frame) in [
            ("a router", ra(ROUTER6, &[])),
            ("a neighbour that routes", na(ROUTER6, 0xa0)),
            ("solicited, to the device", solicited),
        ] {
            assert!(learns(frame), "{what}");
        }
        let routed = with(ra(ROUTER6, &[]), 21, &[64]);
        let code = with(ra(ROUTER6, &[]), 55, &[1]);
        let global = with(ra(ROUTER6, &[]), 22, &[0x20, 0x01, 0x0d, 0xb8]);
        let short = v6(
            ALL_NODES_MAC,
            ROUTER6,
            ALL_NODES,
            &[],
            58,
            &icmp6(134, 0)[..8],
        );
        let na_routed = with(na(ROUTER6, 0x80), 21, &[64]);
        let na_short = v6(
            ALL_NODES_MAC,
            ROUTER6,
            ALL_NODES,
            &[],
            58,
            &icmp6(136, 0x80)[..16],
        );
        for (what, frame) in [
            ("routed", routed),
            ("code 1", code),
            ("from a global address", global),
            ("short", short),
            ("a neighbour, routed", na_routed),
            ("a neighbour, short", na_short),
            ("a neighbour, solicited to a group", na(ROUTER6, 0xe0)),
        ] {
            assert!(!learns(frame), "{what}");
        }
    }

    /// A VLAN learns a few new routers in half the timeout: more of its
    /// devices push no router of another VLAN out of the map. Those it has
    /// are renewed all the same, and after that time it learns more.
    #[test]
    fn a_vlan_learns_a_few_new_routers_at_a_time() {
        let now = 1 << 44;
        let mut spec = trunk_in();
        spec.breakout.learn6.push(BreakoutVlan { vid: 40, id: 4 });
        let insns = hookgen::program(&spec);
        let mut routers = BTreeMap::new();
        let mut send = |vid: u16, mac: [u8; 6], at: u64| {
            let skb = Skb {
                came_in_on: 0,
                tag: Some((0x8100, vid)),
                frame: ra(mac, &[]),
            };
            run(&insns, &skb, &mut routers, at);
            learned_of(&routers)
        };
        let m = |k: u16| {
            let [hi, lo] = k.to_be_bytes();
            [2, 0, 0, 0x96, hi, lo]
        };
        let of =
            |learned: &[u64], id: u16| learned.iter().filter(|k| *k >> 48 == u64::from(id)).count();
        let share = usize::from(ROUTERS6_PER_VLAN);
        for k in 0..100 {
            send(30, m(k), now);
        }
        let learned = send(40, m(500), now);
        assert_eq!((of(&learned, ID), of(&learned, 4)), (share, 1));
        // A router it has is renewed; after half the timeout it learns new
        // ones again.
        let half = TIMEOUT_NS / 2;
        send(30, m(0), now + half);
        let learned = send(30, m(200), now + half);
        assert!(learned.contains(&key(ID, m(200))));
        assert_eq!(of(&learned, ID), share + 1);
    }

    /// The decisions that depend on how nftables read the tag in the
    /// metadata: a tag of 802.1ad makes the PVID for the jumps, but nothing
    /// for learning; a multicast ICMPv6 frame of a router leaves a trunk
    /// port where it leaves tagged.
    #[test]
    fn the_tag_counts_as_nftables_read_it() {
        let now = 1 << 40;
        let mut routers = BTreeMap::new();
        let ad = |vid: u16| Some((0x88a8, vid));
        let go = |spec: &HookSpec, came_in_on, tag, frame: Vec<u8>, routers: &mut _| {
            let skb = Skb {
                came_in_on,
                tag,
                frame,
            };
            run(&hookgen::program(spec), &skb, routers, now)
        };
        let public = v4(GATEWAY, PUBLIC4, 17, &[], 0, &udp(5000, 53));
        let ran = go(&trunk_in(), 0, ad(40), public, &mut routers);
        assert_eq!(ran.frame[..6], ROUTER, "802.1ad: the PVID");
        go(&trunk_in(), 0, ad(30), ra(ROUTER6, &[]), &mut routers);
        go(&trunk_in(), 0, None, ra(GATEWAY, &[]), &mut routers);
        assert_eq!(learned_of(&routers), [key(ID, GATEWAY)]);
        let mld = v6(
            [0x33, 0x33, 0, 0, 0, 0x16],
            ROUTER,
            ALL_NODES,
            &[hop()],
            58,
            &icmp6(143, 0),
        );
        let untagged = go(&trunk_out(), 21, None, mld.clone(), &mut routers);
        let tagged = go(&trunk_out(), 21, Some((0x8100, 30)), mld, &mut routers);
        assert_eq!((untagged.ret, tagged.ret), (TC_ACT_SHOT, TC_ACT_UNSPEC));
    }

    /// The tests that need a real kernel (see the tests of
    /// [`crate::sys::frag`]).
    #[allow(unsafe_code)]
    mod in_kernel {
        use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};

        use super::*;
        use crate::sys::bpf::{Map, restricted, restricted_async, test_run_from};
        use crate::sys::hook::{HOOK_HANDLE, HOOK_PRIO, ROUTERS6_MAP, ROUTERS6_MAP_SIZE};
        use crate::sys::netlink::Netlink;
        use crate::sys::tc::TcOps as _;
        use crate::sys::{BridgeOptions, LinkUpdate, NetOps as _, VlanFlags};

        const PASS: u32 = TC_ACT_UNSPEC as u32;
        const SHOT: u32 = TC_ACT_SHOT as u32;

        fn q(tci: u16) -> Option<(u16, u16)> {
            Some((0x8100, tci))
        }

        fn ad(tci: u16) -> Option<(u16, u16)> {
            Some((0x88a8, tci))
        }

        fn routers() -> Map {
            Map::lru_hash(ROUTERS6_MAP, 8, 8, ROUTERS6_MAP_SIZE).unwrap()
        }

        /// The program for `spec` with the map `routers`, the frame tagged
        /// first (`tag`: protocol and TCI, in its metadata as the receive
        /// path and the bridge leave it; a test run's frame has none there).
        /// With only the capabilities of the service.
        fn load(spec: &HookSpec, tag: Option<(u16, u16)>, routers: &Map) -> OwnedFd {
            let mut a = Asm::default();
            if let Some((proto, tci)) = tag {
                a.mov(R6, R1);
                a.movi(R2, be16(proto));
                a.movi(R3, i32::from(tci));
                a.call(SKB_VLAN_PUSH);
                a.mov(R1, R6);
            }
            let mut insns = a.finish().unwrap();
            insns.extend(hookgen::program(spec));
            set_maps(&mut insns, &[(MAP_ROUTERS6, routers.fd().as_raw_fd())]).unwrap();
            restricted(|| crate::sys::bpf::load(&insns, "test_breakout"))
                .unwrap_or_else(|e| panic!("{}: {e}", spec.name()))
        }

        /// The program for `spec` with the map `routers` and those of the
        /// breakout check `check`, untagged; with only the capabilities of
        /// the service.
        fn load_checked(
            spec: &HookSpec,
            routers: &Map,
            check: &crate::sys::fwcheck_hook::CheckMaps,
        ) -> OwnedFd {
            let mut insns = hookgen::program(spec);
            let mut fds = vec![(MAP_ROUTERS6, routers.fd().as_raw_fd())];
            fds.extend(crate::sys::fwcheck_hook::map_fds(check.fds()));
            set_maps(&mut insns, &fds).unwrap();
            restricted(|| crate::sys::bpf::load(&insns, "test_fwcheck"))
                .unwrap_or_else(|e| panic!("{}: {e}", spec.name()))
        }

        /// The breakout check in the kernel (`BPF_PROG_TEST_RUN`, both
        /// variants): a frame of the device to the router leaves its gateway
        /// in the map, per family; each answer of [`answers`] from the
        /// tunnel is written into the entry of its test and dropped, also
        /// again; it passes as it was once the test is gone, while no test
        /// waits, and from another port.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn the_check_learns_gateways_and_catches_answers() {
            let map = routers();
            set(&map, ROUTER6, now());
            let check = restricted(crate::sys::fwcheck_hook::CheckMaps::create).unwrap();
            let gateway = |family| {
                check
                    .gateway(&GwKey {
                        id: ID,
                        family,
                        device: DEVICE,
                    })
                    .unwrap()
            };
            let public = v4(GATEWAY, PUBLIC4, 17, &[], 0, &udp(5000, 53));
            let public6 = v6(ROUTER6, DEVICE, PUBLIC6, &[], 6, &tcp(5000, 443));
            let other = [2, 0, 0, 0, 0x9a, 2];
            for access in Access::ALL {
                let spec = HookSpec {
                    access,
                    ..trunk_in_checked()
                };
                let prog = load_checked(&spec, &map, &check);
                let mut moved = public.clone();
                moved[..6].copy_from_slice(&other);
                // (Another gateway besides the first: that one is held.)
                for (frame, family, learned) in [
                    (&public, FAMILY_V4, GATEWAY),
                    (&moved, FAMILY_V4, GATEWAY),
                    (&public6, FAMILY_V6, ROUTER6),
                ] {
                    let (ret, out) = test_run_from(&prog, frame, 0).unwrap();
                    assert_eq!((ret, &out[..6]), (PASS, &ROUTER[..]), "{access:?}");
                    assert_eq!(out[6..], frame[6..], "{access:?}");
                    assert_eq!(gateway(family), Some(learned), "{access:?}");
                }
            }

            let start = now();
            for access in Access::ALL {
                let spec = HookSpec {
                    access,
                    ..trunk_out_checked()
                };
                let prog = load_checked(&spec, &map, &check);
                for (what, frame, key, want) in answers() {
                    check.set_pending(1).unwrap();
                    check.add_probe(&key).unwrap();
                    assert_eq!(check.answer(&key).unwrap(), None, "{what}");
                    let run = || test_run_from(&prog, &frame, TUNNEL).unwrap();
                    assert_eq!(run(), (SHOT, frame.clone()), "{what}");
                    let got = check.answer(&key).unwrap().expect(what);
                    assert!((start..=now()).contains(&got.at), "{what}: {got:?}");
                    assert_eq!(ProbeAnswer { at: 1, ..got }, want, "{what}");
                    assert_eq!(run(), (SHOT, frame.clone()), "{what}: again");
                    assert_eq!(check.answer(&key).unwrap(), Some(got), "{what}: the first");
                    let from = |came_in_on| test_run_from(&prog, &frame, came_in_on).unwrap();
                    assert_eq!(from(21), (PASS, frame.clone()), "{what}: from the router");
                    check.set_pending(0).unwrap();
                    check.add_probe(&key).unwrap();
                    assert_eq!(run(), (PASS, frame.clone()), "{what}: none waits");
                    check.set_pending(1).unwrap();
                    check.remove_probe(&key).unwrap();
                    assert_eq!(run(), (PASS, frame.clone()), "{what}: gone");
                    assert_eq!(check.answer(&key).unwrap(), None, "{what}");
                }
            }
        }

        /// The time as `bpf_ktime_get_ns` says it.
        fn now() -> u64 {
            let mut t = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            // SAFETY: `t` lives for the call.
            assert_eq!(
                unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut t) },
                0
            );
            u64::try_from(t.tv_sec).unwrap() * 1_000_000_000 + u64::try_from(t.tv_nsec).unwrap()
        }

        /// The entries of the map of the routers.
        fn learned(map: &Map) -> BTreeMap<u64, u64> {
            let word = |b: Vec<u8>| u64::from_ne_bytes(b.try_into().unwrap());
            map.entries()
                .unwrap()
                .into_iter()
                .map(|(k, v)| (word(k), word(v)))
                .filter(|(k, _)| k & SHARE_MAC != SHARE_MAC)
                .collect()
        }

        fn set(map: &Map, mac: [u8; 6], at: u64) {
            map.update(&key(ID, mac).to_ne_bytes(), &at.to_ne_bytes())
                .unwrap();
        }

        /// IPv4 and IPv6 frames into a trunk port (`BPF_PROG_TEST_RUN`):
        /// their destination MAC rewritten to the router exactly where the
        /// rules of nftables rewrote it, nothing else changed; the program
        /// never ends the classification.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn frames_go_to_the_router_as_nftables_sent_them() {
            let map = routers();
            set(&map, ROUTER6, now());
            let spec = trunk_in();
            let udp4 = |daddr, dport| v4(GATEWAY, daddr, 17, &[], 0, &udp(5000, dport));
            let tcp4 = |daddr, dport| v4(GATEWAY, daddr, 6, &[], 0, &tcp(5000, dport));
            let to6 = |to, daddr| v6(to, DEVICE, daddr, &[], 6, &tcp(5000, 443));
            let mut short = udp4(PUBLIC4, 53);
            short.truncate(ETH as usize + 24);
            short[16..18].copy_from_slice(&24u16.to_be_bytes());
            let mut exception6 = [0u8; 16];
            exception6[..6].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 1]);
            exception6[15] = 5;
            let arp = [eth(GATEWAY, DEVICE, 0x0806), vec![0; 28]].concat();
            for (what, tag, frame, diverted) in [
                ("IPv4, public, untagged", None, udp4(PUBLIC4, 53), true),
                ("tagged", q(30), udp4(PUBLIC4, 53), true),
                ("priority bits", q(0xa000 | 30), udp4(PUBLIC4, 53), true),
                ("another VLAN", q(40), udp4(PUBLIC4, 53), false),
                ("802.1ad: the PVID", ad(40), udp4(PUBLIC4, 53), true),
                ("private", None, udp4([10, 1, 2, 3], 53), false),
                ("CGNAT", None, udp4([100, 64, 0, 1], 53), false),
                ("an exception", None, udp4([203, 0, 113, 9], 53), false),
                ("the IP header and 4 bytes", None, short, true),
                (
                    "broadcast",
                    None,
                    v4([0xff; 6], PUBLIC4, 17, &[], 0, &udp(5000, 53)),
                    false,
                ),
                (
                    "multicast",
                    None,
                    v4([1, 0, 0x5e, 0, 0, 1], PUBLIC4, 17, &[], 0, &udp(5000, 53)),
                    false,
                ),
                ("UPnP", None, tcp4([192, 0, 0, 8], 2869), true),
                (
                    "the router, another port",
                    None,
                    tcp4([192, 0, 0, 8], 80),
                    false,
                ),
                (
                    "UPnP behind IP options",
                    None,
                    v4(
                        GATEWAY,
                        [192, 0, 0, 8],
                        6,
                        &[1, 1, 1, 1],
                        0,
                        &tcp(5000, 2869),
                    ),
                    true,
                ),
                ("NAT-PMP", None, udp4([10, 0, 0, 1], 5351), true),
                (
                    "NAT-PMP behind IP options",
                    None,
                    v4(
                        GATEWAY,
                        [10, 0, 0, 1],
                        17,
                        &[1, 1, 1, 1],
                        0,
                        &udp(5000, 5351),
                    ),
                    true,
                ),
                (
                    "NAT-PMP, a later fragment",
                    None,
                    v4(GATEWAY, [10, 0, 0, 1], 17, &[], 4, &udp(5000, 5351)),
                    false,
                ),
                ("DNS in the network", None, udp4([10, 0, 0, 1], 53), false),
                ("IPv6 to a router", q(30), to6(ROUTER6, PUBLIC6), true),
                ("IPv6, untagged", None, to6(ROUTER6, PUBLIC6), true),
                ("IPv6, 802.1ad", ad(40), to6(ROUTER6, PUBLIC6), true),
                ("IPv6, another VLAN", q(40), to6(ROUTER6, PUBLIC6), false),
                ("IPv6 to a ULA", q(30), to6(ROUTER6, [0xfd; 16]), false),
                ("IPv6, an exception", q(30), to6(ROUTER6, exception6), false),
                ("IPv6 to no router", q(30), to6(GATEWAY, PUBLIC6), false),
                ("ARP", None, arp, false),
            ] {
                let prog = load(&spec, tag, &map);
                let (ret, out) = test_run_from(&prog, &frame, 0).unwrap();
                assert_eq!(ret, PASS, "{what}");
                let mut want = frame.clone();
                if diverted {
                    want[..6].copy_from_slice(&ROUTER);
                }
                assert_eq!(out, want, "{what}");
            }
            // A VLAN with port forwards only: whatever goes to the router's
            // address (the answers of its devices), nothing else.
            let mut forwards = spec.clone();
            forwards.breakout.divert = vec![Divert {
                keep4: None,
                keep6: None,
                upnp: false,
                natpmp: false,
                router_addr: true,
                ..spec.breakout.divert[0].clone()
            }];
            let prog = load(&forwards, None, &map);
            for (what, frame, diverted) in [
                (
                    "forwards: TCP to the router",
                    tcp4([192, 0, 0, 8], 80),
                    true,
                ),
                (
                    "forwards: UDP to the router",
                    udp4([192, 0, 0, 8], 53),
                    true,
                ),
                ("forwards: a public address", udp4(PUBLIC4, 53), false),
                ("forwards: NAT-PMP", udp4([10, 0, 0, 1], 5351), false),
            ] {
                let (ret, out) = test_run_from(&prog, &frame, 0).unwrap();
                assert_eq!(ret, PASS, "{what}");
                let mut want = frame.clone();
                if diverted {
                    want[..6].copy_from_slice(&ROUTER);
                }
                assert_eq!(out, want, "{what}");
            }
        }

        /// Router and neighbour advertisements into a trunk port: their
        /// routers learned where the rules of nftables added them (802.1Q
        /// or untagged in the VLAN, behind extension headers, not from a
        /// later fragment), once: one that counts is not refreshed, one
        /// older than the timeout neither diverts nor stays.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn routers_are_learned_as_nftables_learned_them() {
            let map = routers();
            let spec = trunk_in();
            let send = |tag, frame: Vec<u8>| {
                let prog = load(&spec, tag, &map);
                test_run_from(&prog, &frame, 0).unwrap()
            };
            let m = |k: u8| [2, 0, 0, 0, 0x96, k];
            let start = now();
            for (tag, frame) in [
                (q(30), na(m(1), 0x40)),
                (q(30), na(m(2), 0xa0)),
                (q(30), na(m(9), 0xe0)),
                (None, ra(m(3), &[])),
                (q(40), ra(m(4), &[])),
                (ad(30), ra(m(5), &[])),
                (q(30), ra(m(6), &[hop()])),
                (q(30), ra(m(7), &[later()])),
                (q(30), ra([3, 0, 0, 0, 0x96, 8], &[])),
            ] {
                assert_eq!(send(tag, frame.clone()), (PASS, frame));
            }
            let end = now();
            let got = learned(&map);
            let keys: Vec<u64> = got.keys().copied().collect();
            assert_eq!(keys, [key(ID, m(2)), key(ID, m(3)), key(ID, m(6))]);
            assert!(got.values().all(|t| (start..=end).contains(t)), "{got:?}");

            // One that counts stays as it was.
            let old = now().wrapping_sub(100_000_000_000);
            set(&map, m(2), old);
            send(q(30), na(m(2), 0x80));
            assert_eq!(learned(&map)[&key(ID, m(2))], old);
            // One too old is not used, and is learned again.
            let to_m3 = v6(m(3), DEVICE, PUBLIC6, &[], 17, &udp(5000, 443));
            set(&map, m(3), now().wrapping_sub(TIMEOUT_NS + 1_000_000_000));
            assert_eq!(send(q(30), to_m3.clone()), (PASS, to_m3.clone()));
            let start = now();
            send(None, ra(m(3), &[]));
            assert!(learned(&map)[&key(ID, m(3))] >= start);
            let (_, out) = send(q(30), to_m3);
            assert_eq!(out[..6], ROUTER);
        }

        /// Frames the bridge forwards out of a tunnel, a trunk port and the
        /// port of the router (`BPF_PROG_TEST_RUN`, the interface they came
        /// in on set): dropped exactly where the rules of nftables dropped
        /// them, else passed on as they were.
        #[test]
        #[ignore = "needs CAP_BPF"]
        fn forwarded_frames_are_dropped_as_nftables_dropped_them() {
            let map = routers();
            let frame = |to, daddr, sport, dport| v4(to, daddr, 17, &[], 0, &udp(sport, dport));
            let ssdp4 = |sport, dport| frame(SSDP_MAC, [239, 255, 255, 250], sport, dport);
            let ssdp6 = |ext: &[(u8, Vec<u8>)]| {
                let mut group = [0u8; 16];
                group[..2].copy_from_slice(&[0xff, 2]);
                group[15] = 0x0c;
                v6(
                    [0x33, 0x33, 0, 0, 0, 0x0c],
                    DEVICE,
                    group,
                    ext,
                    17,
                    &udp(5000, 1900),
                )
            };
            let unicast = frame(DEVICE, [10, 30, 0, 9], 5000, 53);
            let to_router = frame(ROUTER, PUBLIC4, 5000, 53);
            let reply = frame(DEVICE, [10, 30, 0, 9], 1900, 5000);
            let multicast6 = |kind: u8, ext: &[(u8, Vec<u8>)]| {
                v6(
                    [0x33, 0x33, 0, 0, 0, 1],
                    ROUTER,
                    ALL_NODES,
                    ext,
                    58,
                    &icmp6(kind, 0),
                )
            };
            let arp = [eth([0xff; 6], ROUTER, 0x0806), vec![0; 28]].concat();
            let lldp = [
                eth([1, 0x80, 0xc2, 0, 0, 0x0e], ROUTER, 0x88cc),
                vec![0; 40],
            ]
            .concat();
            let fragment = v4(
                [1, 0, 0x5e, 0, 0, 0xfb],
                [224, 0, 0, 251],
                17,
                &[],
                4,
                &udp(5353, 5353),
            );
            let cases = [
                // A tunnel.
                (
                    "of the box, to the router",
                    tunnel_out(),
                    0,
                    q(30),
                    to_router.clone(),
                    PASS,
                ),
                (
                    "to the router",
                    tunnel_out(),
                    9,
                    q(30),
                    to_router.clone(),
                    SHOT,
                ),
                ("forwarded", tunnel_out(), 9, q(30), unicast.clone(), PASS),
                (
                    "from a breakout port",
                    tunnel_out(),
                    21,
                    None,
                    unicast.clone(),
                    SHOT,
                ),
                (
                    "SSDP from the trunk port",
                    tunnel_out(),
                    7,
                    q(30),
                    ssdp4(5000, 1900),
                    SHOT,
                ),
                ("SSDP over IPv6", tunnel_out(), 7, q(30), ssdp6(&[]), SHOT),
                (
                    "behind hop-by-hop",
                    tunnel_out(),
                    7,
                    q(30),
                    ssdp6(&[hop()]),
                    SHOT,
                ),
                (
                    "SSDP in VLAN 40",
                    tunnel_out(),
                    7,
                    q(40),
                    ssdp4(5000, 1900),
                    PASS,
                ),
                (
                    "SSDP, 802.1ad",
                    tunnel_out(),
                    7,
                    ad(30),
                    ssdp4(5000, 1900),
                    PASS,
                ),
                (
                    "SSDP from elsewhere",
                    tunnel_out(),
                    12,
                    q(30),
                    ssdp4(5000, 1900),
                    PASS,
                ),
                (
                    "DNS from the trunk port",
                    tunnel_out(),
                    7,
                    q(30),
                    ssdp4(5000, 53),
                    PASS,
                ),
                // A trunk port.
                ("an SSDP answer", trunk_out(), 9, q(30), reply.clone(), SHOT),
                (
                    "from the trunk port",
                    trunk_out(),
                    7,
                    q(30),
                    reply.clone(),
                    PASS,
                ),
                ("in VLAN 40", trunk_out(), 9, q(40), reply.clone(), PASS),
                ("untagged", trunk_out(), 9, None, reply.clone(), PASS),
                (
                    "to the router",
                    trunk_out(),
                    9,
                    q(40),
                    to_router.clone(),
                    SHOT,
                ),
                (
                    "announced (UPnP)",
                    trunk_out(),
                    21,
                    q(30),
                    ssdp4(1900, 1900),
                    PASS,
                ),
                ("announced", trunk_out(), 22, q(30), ssdp4(1900, 1900), SHOT),
                ("broadcast ARP", trunk_out(), 21, None, arp, PASS),
                (
                    "broadcast IPv4",
                    trunk_out(),
                    21,
                    None,
                    frame([0xff; 6], [255; 4], 68, 67),
                    SHOT,
                ),
                (
                    "multicast UDP",
                    trunk_out(),
                    22,
                    None,
                    ssdp4(5000, 5353),
                    SHOT,
                ),
                ("no IP", trunk_out(), 22, None, lldp, PASS),
                ("a later fragment", trunk_out(), 22, None, fragment, SHOT),
                ("NS", trunk_out(), 22, None, multicast6(135, &[]), PASS),
                ("NA", trunk_out(), 22, None, multicast6(136, &[]), PASS),
                ("RA", trunk_out(), 22, None, multicast6(134, &[]), SHOT),
                (
                    "MLD",
                    trunk_out(),
                    22,
                    None,
                    multicast6(143, &[hop()]),
                    SHOT,
                ),
                (
                    "MLD, tagged",
                    trunk_out(),
                    22,
                    q(30),
                    multicast6(143, &[hop()]),
                    PASS,
                ),
                (
                    "ICMPv6, later fragment",
                    trunk_out(),
                    22,
                    None,
                    multicast6(143, &[later()]),
                    PASS,
                ),
                ("unicast", trunk_out(), 22, None, unicast.clone(), PASS),
                // The port of the router.
                (
                    "to the router",
                    port_out(),
                    7,
                    None,
                    to_router.clone(),
                    PASS,
                ),
                (
                    "from elsewhere",
                    port_out(),
                    9,
                    None,
                    to_router.clone(),
                    SHOT,
                ),
                ("to another MAC", port_out(), 7, None, unicast.clone(), SHOT),
                (
                    "an SSDP search",
                    port_out(),
                    7,
                    None,
                    ssdp4(5000, 1900),
                    PASS,
                ),
                (
                    "to the group, not SSDP",
                    port_out(),
                    7,
                    None,
                    ssdp4(5000, 53),
                    SHOT,
                ),
                ("of the box", port_out(), 0, None, unicast, PASS),
            ];
            for (what, spec, came_in_on, tag, frame, want) in cases {
                let prog = load(&spec, tag, &map);
                let (ret, out) = test_run_from(&prog, &frame, came_in_on).unwrap();
                assert_eq!(ret, want, "{what}");
                assert_eq!(out, frame, "{what}: as it was");
            }
        }

        /// An IPv4 frame of `from` to `to` (address `daddr`) with UDP from
        /// port `mark` (which tells it apart).
        fn marked(to: [u8; 6], from: [u8; 6], daddr: [u8; 4], mark: u16) -> Vec<u8> {
            let mut f = v4(to, daddr, 17, &[], 0, &udp(mark, 9));
            f[6..12].copy_from_slice(&from);
            // (With br_netfilter the bridge drops an untagged frame whose
            // header checksum is wrong.)
            let mut sum: u32 = f[14..34]
                .chunks(2)
                .map(|w| u32::from(u16::from_be_bytes([w[0], w[1]])))
                .sum();
            while sum > 0xffff {
                sum = (sum & 0xffff) + (sum >> 16);
            }
            f[24..26].copy_from_slice(&(!(sum as u16)).to_be_bytes());
            f
        }

        /// `frame` with the tag of `vid` in it.
        fn tagged(frame: &[u8], vid: u16) -> Vec<u8> {
            let [high, low] = vid.to_be_bytes();
            [&frame[..12], &[0x81, 0, high, low], &frame[12..]].concat()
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

        /// The marks and destination MACs of the frames of [`marked`] that
        /// arrive within the timeout (the receive path takes the tag off).
        fn marks(fd: &OwnedFd) -> Vec<(u16, [u8; 6])> {
            let mut out = Vec::new();
            loop {
                let mut buf = vec![0u8; 2048];
                // SAFETY: `buf` lives for the call, with its length.
                let n =
                    unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
                let Ok(n) = usize::try_from(n) else { break };
                if n >= 42 && buf[12..14] == [8, 0] && buf[26..30] == [10, 30, 0, 2] {
                    let to: [u8; 6] = buf[..6].try_into().unwrap();
                    out.push((u16::from_be_bytes([buf[34], buf[35]]), to));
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

        /// A veth pair `<a>`/`<b>` (`<a>` with the MAC address `mac`), both
        /// ends up: their indexes.
        async fn pair(net: &Netlink, a: &str, b: &str, mac: [u8; 6]) -> (u32, u32) {
            net.create_veth(a, b, mac).await.unwrap();
            let (a, b) = (index(net, a).await, index(net, b).await);
            up(net, a).await;
            up(net, b).await;
            (a, b)
        }

        /// Runs nft with `rules` (with the rights of the test process).
        fn nft(rules: &str) {
            let out = std::process::Command::new("nft").arg(rules).output();
            let out = out.expect("nft runs");
            let error = String::from_utf8_lossy(&out.stderr);
            assert!(out.status.success(), "nft {rules}: {error}");
        }

        /// A UDP datagram of 2800 bytes (from port 5000) as two frames of
        /// DEVICE to `to`, its fragments: IPv4 (to 10.30.0.9) or IPv6. The
        /// `id` tells it apart from the one before.
        fn parts(to: [u8; 6], six: bool, id: u8) -> [Vec<u8>; 2] {
            let mut whole = udp(5000, 5000)[..8].to_vec();
            whole[4..6].copy_from_slice(&2808u16.to_be_bytes());
            whole.resize(2808, 0x55);
            if six {
                let part = |offset: u16, more: u16, data: &[u8]| {
                    let [high, low] = (offset | more).to_be_bytes();
                    let header = vec![0, 0, high, low, 0, 0, 0, id];
                    v6(to, DEVICE, PUBLIC6, &[(44, header)], 17, data)
                };
                return [part(0, 1, &whole[..1448]), part(1448, 0, &whole[1448..])];
            }
            [(0x2000, &whole[..1480]), (185, &whole[1480..])].map(|(frag, data)| {
                let mut f = v4(to, [10, 30, 0, 9], 17, &[], frag, data);
                f[19] = id;
                let sum: u32 = (f[14..34].chunks(2))
                    .map(|w| u32::from(u16::from_be_bytes([w[0], w[1]])))
                    .sum();
                let sum = (sum & 0xffff) + (sum >> 16);
                f[24..26].copy_from_slice(&(!(sum as u16)).to_be_bytes());
                f
            })
        }

        /// The IP frames of DEVICE to `to` that arrive within the timeout,
        /// without their tags.
        fn arrived(fd: &OwnedFd, to: [u8; 6]) -> Vec<Vec<u8>> {
            let mut out = Vec::new();
            loop {
                let mut buf = vec![0u8; 4096];
                // SAFETY: `buf` lives for the call, with its length.
                let n =
                    unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
                let Ok(n) = usize::try_from(n) else { break };
                if n >= 34 && buf[..6] == to && buf[6..12] == DEVICE {
                    buf.truncate(n);
                    out.push(buf);
                }
            }
            out
        }

        /// A trunk port T with an untagged VLAN and a tunnel U (tagged) on a
        /// bridge that hands its untagged frames to netfilter, with
        /// connection tracking, as on a box with Docker: a large datagram
        /// from T, IPv4 and IPv6, is lost; with the tag for untagged
        /// fragments it reaches U in the parts it came in. The rules of the
        /// box still see the untagged frames that are whole.
        #[test]
        #[ignore = "needs CAP_NET_ADMIN, CAP_NET_RAW, CAP_BPF, nft and br_netfilter"]
        fn untagged_fragments_pass_the_bridge_netfilter() {
            if crate::sys::bridge_netfilter().len() < 2 {
                eprintln!("no br_netfilter here (modprobe br_netfilter): nothing tested");
                return;
            }
            for family in ["ip", "ip6"] {
                nft(&format!(
                    "add table {family} wlkt; \
                     add chain {family} wlkt c {{ type filter hook prerouting priority 0; }}; \
                     add rule {family} wlkt c ct state new counter; \
                     add rule {family} wlkt c udp sport 77 drop"
                ));
            }
            restricted_async(|| async {
                let net = Netlink::connect().unwrap();
                let (t0, t) = pair(&net, "wlkt0", "wlkt", [2, 0, 0, 0, 0xc1, 1]).await;
                let (u0, u) = pair(&net, "wlku0", "wlku", [2, 0, 0, 0, 0xc1, 2]).await;
                let options = BridgeOptions {
                    vlan_filtering: true,
                    stp: false,
                    default_pvid: 0,
                    nf_call: false,
                    vlan_stats: false,
                };
                net.create_bridge("wlkbr", &options).await.unwrap();
                let bridge = index(&net, "wlkbr").await;
                for (port, flags) in [(t, VlanFlags::NATIVE), (u, VlanFlags::TAGGED)] {
                    let update = LinkUpdate {
                        master: Some(Some(bridge)),
                        ..LinkUpdate::default()
                    };
                    net.update_link(port, &update).await.unwrap();
                    net.add_vlans(port, false, &[(30, flags)]).await.unwrap();
                }
                up(&net, bridge).await;
                net.add_clsact(t).await.unwrap();
                let (at_t, at_u) = (socket(t0), socket(u0));
                let somewhere = [2, 0, 0, 0, 0xee, 1];
                // As soon as the ports forward.
                let reaches = |mark| {
                    send(&at_t, &marked(somewhere, DEVICE, [10, 30, 0, 9], mark));
                    marks(&at_u).contains(&(mark, somewhere))
                };
                assert!((0..10).any(|_| reaches(7)), "the ports forward");
                let mut id = 0;
                let mut large = |what: &str, want: bool| {
                    for six in [false, true] {
                        id += 1;
                        let sent = parts(somewhere, six, id);
                        for part in &sent {
                            send(&at_t, part);
                        }
                        let got = arrived(&at_u, somewhere);
                        let want: &[Vec<u8>] = if want { &sent } else { &[] };
                        assert_eq!(got, want, "{what}, IPv6: {six}");
                    }
                };
                large("without the program", false);
                for access in [Access::Helper, Access::Direct] {
                    let spec = HookSpec {
                        tag_fragments: Some(30),
                        access,
                        ..HookSpec::new(Direction::Ingress)
                    };
                    let prog = hookgen::load(&spec, hookgen::Maps::default()).unwrap();
                    net.set_bpf(
                        "put the program in place",
                        t,
                        Direction::Ingress,
                        (HOOK_PRIO, HOOK_HANDLE),
                        u32::try_from(prog.as_raw_fd()).unwrap(),
                        spec.name(),
                    )
                    .await
                    .unwrap();
                    large(&format!("with it ({access:?})"), true);
                    assert!(reaches(8), "a whole frame arrives as before");
                    assert!(!reaches(77), "the box's own rule drops this one");
                }
                for link in [t0, u0, bridge] {
                    net.delete_link(link).await.unwrap();
                }
            });
            for family in ["ip", "ip6"] {
                nft(&format!("delete table {family} wlkt"));
            }
        }

        /// Through a bridge with VLAN filtering, a trunk port T and a tunnel
        /// U (VLAN 30 tagged) and the port P of a router R (30 untagged),
        /// the programs of a breakout on them: a frame of R never reaches
        /// U; one from T to a public address reaches R (its destination
        /// rewritten), one to a private address U and not R; one from U to
        /// R does not reach R; one of the box itself to R leaves U. The same
        /// for the frames of R where they get their tag at P. All with only
        /// the capabilities of the service.
        #[test]
        #[ignore = "needs CAP_NET_ADMIN, CAP_NET_RAW and CAP_BPF"]
        fn the_bridge_sends_frames_to_the_internet_to_the_router() {
            restricted(|| {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                runtime.block_on(async {
                    let net = Netlink::connect().unwrap();
                    // wlkt0 -> wlkt, the trunk port; wlku0 -> wlku, the
                    // tunnel; wlkr, the router, -> wlkp, its port.
                    let (t0, t) = pair(&net, "wlkt0", "wlkt", [2, 0, 0, 0, 0xc1, 1]).await;
                    let (u0, u) = pair(&net, "wlku0", "wlku", [2, 0, 0, 0, 0xc1, 2]).await;
                    let (r, p) = pair(&net, "wlkr", "wlkp", ROUTER).await;
                    let options = BridgeOptions {
                        vlan_filtering: true,
                        stp: false,
                        default_pvid: 0,
                        nf_call: false,
                        vlan_stats: false,
                    };
                    net.create_bridge("wlkbr", &options).await.unwrap();
                    let bridge = index(&net, "wlkbr").await;
                    for (port, flags) in [
                        (t, VlanFlags::TAGGED),
                        (u, VlanFlags::TAGGED),
                        (p, VlanFlags::NATIVE),
                    ] {
                        let update = LinkUpdate {
                            master: Some(Some(bridge)),
                            ..LinkUpdate::default()
                        };
                        net.update_link(port, &update).await.unwrap();
                        net.add_vlans(port, false, &[(30, flags)]).await.unwrap();
                    }
                    up(&net, bridge).await;
                    let map = routers();
                    let attach =
                        async |index: u32, direction: Direction, breakout: BreakoutHook| {
                            let spec = HookSpec {
                                breakout,
                                ..HookSpec::new(direction)
                            };
                            let maps = hookgen::Maps {
                                routers6: Some(map.fd()),
                                ..hookgen::Maps::default()
                            };
                            let prog = hookgen::load(&spec, maps).unwrap();
                            net.set_bpf(
                                "put the program in place",
                                index,
                                direction,
                                (HOOK_PRIO, HOOK_HANDLE),
                                u32::try_from(prog.as_raw_fd()).unwrap(),
                                spec.name(),
                            )
                            .await
                            .unwrap();
                        };
                    let divert = Divert {
                        vlan: BreakoutVlan { vid: 30, id: ID },
                        mac: ROUTER,
                        keep4: Some(keep().0),
                        keep6: None,
                        upnp: false,
                        natpmp: false,
                        router_addr: false,
                        check: false,
                    };
                    let into_trunk = BreakoutHook {
                        divert: vec![divert],
                        ..BreakoutHook::default()
                    };
                    let out_of_trunk = BreakoutHook {
                        router_macs: vec![ROUTER],
                        inner: vec![t, p],
                        port_filter: vec![(p, false)],
                        ..BreakoutHook::default()
                    };
                    let out_of_tunnel = BreakoutHook {
                        router_macs: vec![ROUTER],
                        from_ports: vec![p],
                        ..BreakoutHook::default()
                    };
                    let to_router = BreakoutHook {
                        to_port: Some(ToPort {
                            trunks: vec![t],
                            mac: ROUTER,
                            upnp: false,
                        }),
                        ..BreakoutHook::default()
                    };
                    for port in [t, u, p] {
                        net.add_clsact(port).await.unwrap();
                    }
                    attach(t, Direction::Ingress, into_trunk).await;
                    attach(t, Direction::Egress, out_of_trunk).await;
                    attach(u, Direction::Egress, out_of_tunnel).await;
                    attach(p, Direction::Egress, to_router).await;
                    let (at_t, at_u, at_r) = (socket(t0), socket(u0), socket(r));
                    let somewhere = [2, 0, 0, 0, 0xee, 1];

                    // From the router to a MAC nobody has (flooded): to the
                    // trunk port, not into the tunnel (as soon as the ports
                    // forward). So too with its tag from the port on.
                    for mark in [1, 11] {
                        if mark == 11 {
                            let tag = BreakoutHook {
                                tag: Some(30),
                                ..BreakoutHook::default()
                            };
                            attach(p, Direction::Ingress, tag).await;
                        }
                        let mut got = Vec::new();
                        for _ in 0..10 {
                            send(&at_r, &marked(somewhere, ROUTER, [10, 30, 0, 9], mark));
                            got = marks(&at_t);
                            if !got.is_empty() {
                                break;
                            }
                        }
                        assert!(
                            got.contains(&(mark, somewhere)),
                            "from the router: to the trunk ({mark})"
                        );
                        assert!(
                            !marks(&at_u).iter().any(|(m, _)| *m == mark),
                            "never into the tunnel ({mark})"
                        );
                    }
                    // From the trunk port to a public address: the router.
                    send(&at_t, &tagged(&marked(GATEWAY, DEVICE, PUBLIC4, 2), 30));
                    assert_eq!(marks(&at_r), [(2, ROUTER)], "to the router");
                    assert!(
                        !marks(&at_u).iter().any(|(m, _)| *m == 2),
                        "not into the tunnel"
                    );
                    // To a private one: the tunnel, not the router.
                    send(
                        &at_t,
                        &tagged(&marked(GATEWAY, DEVICE, [10, 1, 2, 3], 3), 30),
                    );
                    assert!(marks(&at_u).contains(&(3, GATEWAY)), "into the tunnel");
                    assert!(
                        !marks(&at_r).iter().any(|(m, _)| *m == 3),
                        "not to the router"
                    );
                    // From the tunnel to the router: not there.
                    send(&at_u, &tagged(&marked(ROUTER, GATEWAY, PUBLIC4, 4), 30));
                    assert!(
                        !marks(&at_r).iter().any(|(m, _)| *m == 4),
                        "only from the trunk"
                    );
                    // The box itself to the router MAC, out of the tunnel.
                    send(&socket(u), &marked(ROUTER, DEVICE, PUBLIC4, 5));
                    assert!(marks(&at_u).contains(&(5, ROUTER)), "of the box: passed on");

                    for link in [t0, u0, r, bridge] {
                        net.delete_link(link).await.unwrap();
                    }
                });
            });
        }
    }
}
