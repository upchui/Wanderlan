//! One BPF program per interface and direction.
//!
//! Every interface wanderlan acts on in the kernel (a trunk port, a tunnel)
//! gets at most one program per direction on its clsact qdisc, at
//! [`HOOK_PRIO`]/[`HOOK_HANDLE`]. The program does all that the desired
//! state asks of that interface and direction (the [`HookSpec`]): the VLAN
//! rules of a trunk ([`super::vlan`]), splitting packets on a tunnel
//! ([`super::frag`]), and so on. Its settings are constants in the code, so
//! a frame no rule concerns leaves after a comparison or two, and a change
//! loads a new program that replaces the old one in place (one atomic
//! replace of the filter).
//!
//! The filter is recognised by its name, which carries the hash of the
//! program (its spec and its code) and, readable for `tc filter show`, what
//! it does: `wl i1a2b3c4d vlan=20x,30x,130>30` (incoming frames of a trunk),
//! `wl e5e6f7a8b frag=1446` (outgoing frames of a tunnel). The program
//! itself is named `wl_i_1a2b3c4d` (`bpftool prog show`).
//!
//! Older versions had a filter per feature: `wl-vlan …` at the same place
//! (replaced in place) and `wl-frag-<limit>` at `0xC100` (removed once the
//! program is in place; it runs before ours, so the two never act on the
//! same frame).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{Mutex, PoisonError};

use super::bpf::Access;
use super::tc::{Direction, TcAction, TcRule};

/// tc priority of the programs (that of the VLAN filters of older
/// versions: an old one is replaced in place).
pub const HOOK_PRIO: u16 = 0xC200;
/// tc handle of the programs.
pub const HOOK_HANDLE: u32 = 1;
/// Start of the filter names.
const NAME_PREFIX: &str = "wl ";
/// Longest filter name (the rest of the tokens is cut off; the hash still
/// identifies the spec).
const NAME_MAX: usize = 255;
/// How many hashes of specs are remembered ([`HookSpec::hash`]): those of
/// all the programs of a box, many times over.
const HASHES_KEPT: usize = 256;
/// The hashes of the specs asked for last, the latest first.
static HASHES: Mutex<VecDeque<(HookSpec, u32)>> = Mutex::new(VecDeque::new());

/// What the program of one interface and direction does. Empty: no program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookSpec {
    /// Incoming or outgoing frames.
    pub direction: Direction,
    /// The VLAN rules of a trunk port in this direction, sorted by VLAN ID
    /// ([`super::vlan::rules_of`]).
    pub vlan: Vec<(u16, TcAction)>,
    /// The split horizon of a site that passes VLANs on between servers:
    /// frames of these VLANs that came in through another tunnel of the
    /// group are not passed on here (outgoing frames of a tunnel,
    /// [`super::split`]), sorted by port.
    pub split: Vec<SplitFrom>,
    /// DHCP requests to the broadcast address that came in through a trunk
    /// port in a VLAN ask for broadcast replies when they leave here
    /// (outgoing frames of the other ports of its bridge, [`super::dhcp`]),
    /// sorted.
    pub dhcp: Vec<DhcpFrom>,
    /// Clamp the MSS of TCP SYNs (frames of a tunnel, both directions;
    /// outgoing: only frames that came in through another interface, not
    /// those the box sends itself, [`super::mss`]).
    pub mss: Option<Mss>,
    /// The source port of the tunnel packets through NAT (outgoing frames
    /// of a tunnel whose range is this port and the one above,
    /// [`super::nat`]): every frame gets a hash from which the kernel picks
    /// this port.
    pub nat: Option<u16>,
    /// Every frame gets the hash of its flow before the kernel puts its
    /// VLAN tag into it (outgoing frames of a tunnel, [`super::flowhash`]):
    /// the tunnel packets of a flow leave from one source port.
    pub flow_hash: bool,
    /// Learning where the clients behind NAT are (incoming frames of an
    /// uplink, [`super::learn`]).
    pub learn: Option<Learn>,
    /// The flow hash of the tunnel packets is cleared as they come in, so
    /// that RPS on the tunnel interfaces spreads them by the flows inside
    /// (incoming frames of an uplink, [`super::rehash`]).
    pub rehash: Option<TunnelPackets>,
    /// The ECN of the outer header of the tunnel packets goes into their
    /// tagged inner frames as they come in, as the kernel does for untagged
    /// ones (incoming frames of an uplink, [`super::ecn`]).
    pub ecn: Option<TunnelPackets>,
    /// The parts of the local breakouts on this interface and direction
    /// ([`super::breakout_hook`]), as the table `bridge wanderlan-breakout`
    /// of nftables did them.
    pub breakout: BreakoutHook,
    /// Split IPv4 packets larger than this many bytes (outgoing frames of a
    /// tunnel, [`super::frag`]).
    pub frag: Option<u16>,
    /// With [`Self::frag`]: the peer takes the tunnel packets in parts, so
    /// a frame of up to a full one goes on whole, its VXLAN packet split
    /// between the two boxes inside WireGuard ([`super::frag`]); only a
    /// larger one is split (IPv4) or answered (IPv6) by the program.
    pub whole: bool,
    /// With [`Self::frag`]: a frame whose checksum the card still has to
    /// compute, or a UDP GSO packet with segments too large, goes through
    /// the daemon's detour first, which completes it ([`super::detour`]),
    /// and is split as it comes back.
    pub detour: Option<Detour>,
    /// With [`Self::whole`] and [`Self::detour`]: the tunnel packets are cut
    /// on the WireGuard device ([`super::bundle`]), not by the kernel, so a
    /// frame whose checksum is still to be computed goes through the detour
    /// before, and the smaller ones of its flow after it.
    pub cut_later: bool,
    /// Limit the broadcast and multicast frames per VLAN (outgoing frames
    /// of a tunnel, [`super::storm`]).
    pub storm: Option<super::storm::StormLimits>,
    /// Drop the frames the bridge forwards out untagged that carry a tag
    /// of 802.1Q (or 0x9100) inside, and count those with one of 802.1ad
    /// (outgoing frames of a trunk port that carries tagged VLANs beside
    /// its untagged one, [`super::vlan::emit_hops`]).
    pub hops: bool,
    /// The classes of VLANs in the shaper, sorted by VLAN: every frame gets
    /// the priority of its class, the others best effort (outgoing frames
    /// of a tunnel with a shaper, [`super::prio`]). Empty: none.
    pub prio: Vec<(u16, crate::config::Priority)>,
    /// Count what the rare ways of the program do (frames split, Packet Too
    /// Big sent, frames the VLAN rules drop) into the map of the daemon
    /// ([`COUNT_MAP`]); the programs of the daemon do. Not in the name: the
    /// code, and with it the hash, differs only where the program counts
    /// something ([`super::hookgen::counts`]).
    pub count: bool,
    /// How the program gets at the bytes of the frames: the variant the
    /// daemon decided at its start ([`super::caps`]), the helpers for a spec
    /// whose direct variant the kernel refused. Not in the name: the code,
    /// and with it the hash, differs where a block reads or writes.
    pub access: Access,
    /// Learning the IP addresses and the DHCP names of the devices
    /// (incoming frames of a trunk port or a tunnel, [`super::neigh`]).
    pub neigh: Option<Neigh>,
    /// The untagged fragments of IPv4 and IPv6 packets get the tag of this
    /// VLAN here, the PVID of the port (incoming frames of a trunk port,
    /// [`super::breakout_hook::emit_fragments`]). Only where the bridge
    /// hands its untagged frames to netfilter
    /// ([`crate::sys::breakout::BreakoutOps::bridge_netfilter`]): that would
    /// put them together again.
    pub tag_fragments: Option<u16>,
    /// The pacer of the tunnels: the TCP connections through a tunnel,
    /// their data as it leaves ([`super::pace`]: counted, given departure
    /// times) and their ACKs as they come back ([`super::win`]: counted,
    /// their windows rewritten), in the maps of the pacer
    /// ([`super::pacer`]) while the daemon asks for it.
    pub pacer: bool,
    /// The lanes of the tunnel, for the pacer (with [`HookSpec::pacer`]):
    /// each connection's lane from the pins of the steering, its in flight
    /// and counters per lane, its allowance the smaller of its lane's and
    /// the tunnel's. `None`: no lane code at all.
    pub pacer_lanes: Option<PacerLanes>,
    /// The hold of the ACKs (an experiment, with [`HookSpec::pacer`] and
    /// [`super::win::HOLD_ENV`] only): outgoing, the data of a connection
    /// teaches its pacer the sender's clock of timestamps
    /// ([`super::pace`]); incoming, its ACKs leave through the device of
    /// the hold at the time the data they ack passed plus the target
    /// ([`super::win`]). `None`: no code of it at all.
    pub pacer_hold: Option<AckHold>,
    /// The steering of the flows of the tunnels with WireGuard lanes to
    /// their lanes (outgoing frames of a network's WireGuard device,
    /// [`super::lanes`]).
    pub steer: Option<Steer>,
    /// Everything to the ingress of the network's WireGuard device with
    /// this index (incoming frames of a lane device, [`super::lanes`]),
    /// only under strict reverse path filtering
    /// ([`super::lanes::rp_strict`]).
    pub to_base: Option<u32>,
    /// With [`Self::to_base`]: TCP of IPv4 from or to a port of this range
    /// (first, last) stays on the lane it came in on, the subflows of the
    /// lane relay's legs ([`crate::relay::kept_ports`]):
    /// their reverse path is their lane. `None`: everything goes.
    pub to_base_keep: Option<(u16, u16)>,
    /// The lanes on an uplink: marked, unmarked, muxed and unmuxed
    /// (both directions of every uplink of a box with lanes,
    /// [`super::lanes`]).
    pub lanes: Option<UplinkLanes>,
    /// The resequencing of the striped lanes (an experiment,
    /// [`super::lanes::reseq`]): the stamped VXLAN packets the WireGuard
    /// lanes decrypt lose their stamp and wait for their time in the
    /// device of the hold (incoming frames of a network's WireGuard device
    /// and of its lane devices).
    pub reseq: Option<Reseq>,
    /// The lane relay's interception ([`super::relay_hook`]):
    /// first in a tunnel's program, outgoing the flows into the relay and
    /// the devices' SYNs it splits (B1), incoming its replies past the
    /// other blocks (B2). `None`: no code of it at all.
    pub relay: Option<super::relay_hook::RelayHook>,
    /// The compression of the VXLAN packets between the WireGuard devices
    /// ([`super::compress`]): outgoing on a network's WireGuard device and
    /// its lane devices, last, the packets to the peers that decode;
    /// incoming on the network's device and its lane devices that hand on
    /// themselves, first, every compressed packet decoded (or dropped).
    /// `None`: no code of it at all.
    pub compress: Option<Compress>,
    /// The packets of the lane relay's legs without the MPTCP option
    /// ([`super::headers`]): first in the programs of a network's WireGuard
    /// device and of its lane devices, also of those that redirect
    /// ([`Self::to_base`]), in both directions. `None`: no code of it at
    /// all.
    pub headers: Option<Headers>,
    /// The bundling of the tunnel packets too large for the path
    /// ([`super::bundle`]), on the same devices: outgoing after the
    /// compression, to the peers that take bundles; incoming before the
    /// decoder, from the peers that may send them. `None`: no code of it at
    /// all.
    pub bundle: Option<Bundle>,
    /// The send limit of the tunnels inside WireGuard ([`super::limit`]):
    /// outgoing on a network's WireGuard device and its lane devices, last
    /// of all, as it counts what leaves; incoming on them, first of all, the
    /// count of what arrives from the peers, for the limits these learn.
    /// `None`: no code of it at all.
    pub limit: Option<super::limit::Limit>,
}

/// The peers whose legs go without the MPTCP option ([`super::headers`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Headers {
    /// The packets are IP packets (a WireGuard device); else they come
    /// after an Ethernet header (the test runs).
    pub l3: bool,
    /// This box's inner address.
    pub own: std::net::Ipv4Addr,
    /// The peers, by their inner address, each with the index this box gave
    /// it ([`super::headers::set_peers`]).
    pub peers: Vec<(std::net::Ipv4Addr, u8)>,
}

/// The bundling of a network's WireGuard device ([`super::bundle`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bundle {
    /// The packets are IP packets (a WireGuard device); else they come
    /// after an Ethernet header (the tests).
    pub l3: bool,
    /// The peers: outgoing those that take bundles, incoming those whose
    /// bundles are taken.
    pub peers: Vec<BundlePeer>,
    /// Outgoing: the device of the timer, where a rest may wait for the next
    /// frame ([`super::bundle::SEND_DEVICE`]); `None`: every rest leaves at
    /// once.
    pub hold: Option<BundleHold>,
}

/// A peer of the bundling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BundlePeer {
    /// Its inner address.
    pub inner: std::net::Ipv4Addr,
    /// The UDP port of its VXLAN tunnels inside (outgoing).
    pub port: u16,
    /// The largest inner packet that goes to it whole: what the path carries
    /// (outgoing).
    pub whole: u16,
    /// The largest one with pieces of those that do not: as many bytes, or
    /// fewer where such packets are to be smaller (outgoing).
    pub room: u16,
}

/// Where a rest waits, and how long at most.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BundleHold {
    /// The index of [`super::bundle::SEND_DEVICE`].
    pub to: u32,
    /// The longest wait (ns).
    pub ns: u32,
}

/// The compression of the VXLAN packets of a network's WireGuard device
/// ([`super::compress`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Compress {
    /// The packets are IP packets (a WireGuard device); else they come
    /// after an Ethernet header (the test runs).
    pub l3: bool,
    /// Incoming: the UDP port of the VXLAN tunnels inside on this box, the
    /// destination port of every packet decoded.
    pub port: u16,
    /// Outgoing: the peers whose packets are compressed (they announced
    /// that they decode), by their inner address, each with the UDP port of
    /// its VXLAN tunnels inside (only packets to it). Incoming: none.
    pub peers: Vec<(std::net::Ipv4Addr, u16)>,
    /// The peers of the table of the compression ([`super::ctable`]), by
    /// their inner address, with their slot: outgoing those of
    /// [`Compress::peers`] that decode it (the rest get the stateless
    /// compression), incoming those whose packets of the table write and
    /// read the entries of their slot (a packet of the table from another
    /// source decodes only where it defines its entry). Empty: no map of
    /// the table in the program.
    pub table: Vec<(std::net::Ipv4Addr, u8)>,
}

/// The resequencing of the striped lanes of a network
/// ([`super::lanes::reseq::emit_receive`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reseq {
    /// The UDP port of the VXLAN tunnels inside.
    pub port: u16,
    /// The index of the network's WireGuard device (`wlg<t>`): with the
    /// source address, the key of a tunnel's clock offset.
    pub base: u32,
    /// How long after the earliest a stamped packet can come it is let on
    /// (ns): the spread of the lanes' one-way delays it evens out.
    pub delay_ns: u32,
    /// The index of the device of the hold (the ifb with fq,
    /// [`super::win::HOLD_DEVICE`]); `None`: the stamps are only cleared
    /// (no hold on this box: the kernel or the device), nothing waits.
    pub hold: Option<u32>,
}

/// The resequencing as the daemon turned it on ([`super::lanes::reseq`]):
/// what the reconcile makes the specs of the lanes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LaneReseq {
    /// [`Reseq::delay_ns`].
    pub delay_ns: u32,
    /// [`Reseq::hold`].
    pub hold: Option<u32>,
}

/// The lanes of a tunnel as its pacer sees them ([`super::pace`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacerLanes {
    /// The index of the network's WireGuard device (`wlg<t>`): the key of
    /// the pins of the steering.
    pub base: u32,
    /// The inner address of the peer (where the tunnel's packets go).
    pub peer: std::net::Ipv4Addr,
    /// The lanes, lane 0 included (2 to [`crate::lanes::LANES_MAX`]).
    pub n: u8,
}

/// The detour of the frames the split cannot cut as they are
/// ([`super::detour`]): the device they leave through (the kernel computes
/// their checksums and cuts GSO packets into segments there) and the one
/// they come back on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Detour {
    /// The index of [`super::detour::SEND_DEVICE`].
    pub to: u32,
    /// The index of [`super::detour::BACK_DEVICE`]: a frame that came in
    /// there came back already and never goes again.
    pub back: u32,
}

/// The hold of the ACKs of the tunnels ([`super::win::HOLD_ENV`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AckHold {
    /// The index of the device the held ACKs go through (the daemon's ifb
    /// with fq as its root qdisc, [`super::win::HOLD_DEVICE`]).
    pub ifindex: u32,
    /// The round-trip time the senders see while their ACKs are held: an
    /// ACK leaves this long after the data it acks passed the box (ns).
    pub target_ns: u32,
    /// How long a connection's ACKs are held, from its first timestamp on
    /// (ns).
    pub window_ns: u64,
}

/// Where the steering of a network's WireGuard device sends the flows of
/// the tunnels with lanes ([`super::lanes::emit_steer`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Steer {
    /// The UDP port of the VXLAN tunnels inside (only their packets are
    /// steered; the box's other traffic to a peer stays on lane 0).
    pub port: u16,
    /// The tunnels with live lanes, by the inner address of the peer.
    pub peers: Vec<SteerPeer>,
    /// The packets of a striped flow of 1000 bytes and more carry the time
    /// they leave in their VXLAN header (an experiment,
    /// [`super::lanes::reseq`]), for the resequencing of the other side;
    /// the smaller ones (pure ACKs) stay on the flow's lane, unstamped.
    pub stamp: bool,
}

/// A tunnel whose flows are steered to its lanes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SteerPeer {
    /// The inner address of the peer (where the flows go).
    pub inner: std::net::Ipv4Addr,
    /// Its live lanes beyond 0, with the index of their device.
    pub lanes: Vec<(u8, u32)>,
    /// The lane a new flow takes where the daemon wrote no weights (one of
    /// `lanes`, or 0).
    pub first: u8,
    /// The stripe of a new flow's pin where the daemon wrote no weights
    /// (an experiment, [`crate::desired::LaneTunnelSpec::stripe`]; with
    /// weights, theirs): the flow goes round the live lanes from `first`
    /// as it would with weights of this stripe. 0: it stays on `first`.
    pub stripe: u8,
}

/// What the programs of an uplink do for the WireGuard lanes
/// ([`super::lanes::emit_ingress`], [`super::lanes::emit_egress`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UplinkLanes {
    /// The interface carries IP packets without an Ethernet header (see
    /// [`Learn::l3`]).
    pub l3: bool,
    /// The blocks look at IPv6 packets too.
    pub v6: bool,
    /// The networks this box is the lane server of, sorted by port.
    pub serve: Vec<LaneServe>,
    /// The tunnels this box is the lane client of.
    pub peers: Vec<LanePeer>,
}

/// A network this box is the lane server of: its WireGuard port, where
/// every lane of its tunnels arrives, and the ports of its lane devices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaneServe {
    /// The WireGuard port (on the wire and on the box).
    pub port: u16,
    /// The port of the device of lane 1, 2, ... on the box.
    pub lanes: Vec<u16>,
}

/// A tunnel this box is the lane client of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanePeer {
    /// Where the server is (the address its WireGuard packets come from).
    pub server: IpAddr,
    /// Its WireGuard port.
    pub port: u16,
    /// The lanes with a port on the wire.
    pub lanes: Vec<LaneWire>,
}

/// A lane of a tunnel this box is the lane client of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LaneWire {
    /// The lane (1 on).
    pub lane: u8,
    /// The port of this box's lane device.
    pub local: u16,
    /// The port of the server's lane device (the endpoint of the lane's
    /// peer).
    pub remote: u16,
    /// The source port on the wire.
    pub wire: u16,
    /// The port before a re-roll, whose replies are still taken.
    pub old: Option<u16>,
}

/// What the block that learns the devices needs to know of its interface
/// ([`super::neigh`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Neigh {
    /// The VLAN of the untagged frames (the PVID of a trunk port); `None`:
    /// they are not looked at (a tunnel, a trunk port without one).
    pub untagged_vid: Option<u16>,
    /// Where the spanning tree messages of the switches are compared
    /// ([`super::spantree`]); `None`: they all go through.
    pub claims: Option<Claims>,
}

/// What the comparison of the spanning tree messages needs to know of the
/// port ([`super::spantree`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Claims {
    /// Its bridge ([`super::spantree::bridge_id`]).
    pub bridge: u32,
    /// A trunk port, not a tunnel.
    pub trunk: bool,
}

/// The keepalives of the clients behind NAT that an uplink watches for, as
/// the rules `wl learn …` of the table `ip wanderlan` did: per tunnel port
/// the VNIs of the clients. A keepalive puts its source address and port
/// into the map [`LEARN_MAP`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Learn {
    /// The interface carries IP packets without an Ethernet header
    /// (WireGuard, PPP, a tunnel of IP): they start at offset 0, not 14.
    pub l3: bool,
    /// The tunnel packets may come over IPv6 too (see
    /// [`TunnelPackets::v6`]).
    pub v6: bool,
    /// The VNIs of the clients by tunnel port.
    pub ports: BTreeMap<u16, BTreeSet<u32>>,
}

/// The tunnel packets a block of an uplink looks at as they come in: IPv4
/// (and IPv6, [`TunnelPackets::v6`]) and UDP to these ports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelPackets {
    /// The interface carries IP packets without an Ethernet header (see
    /// [`Learn::l3`]).
    pub l3: bool,
    /// The tunnel packets may come over IPv6 too (the box has tunnels over
    /// IPv6): the block looks at IPv6 packets as well. Without it, the
    /// code for them is not there; with it, an IPv4 frame costs what it
    /// cost without (the IPv6 code is reached through the comparison of
    /// the protocol only), any other one comparison more.
    pub v6: bool,
    /// The tunnel ports of the box.
    pub ports: BTreeSet<u16>,
}

/// What a program does for the local breakouts of its bridge (see the
/// table `bridge wanderlan-breakout` of 1.1.x, `nft_body` in
/// [`super::breakout`]). Every list sorted; all empty: nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BreakoutHook {
    /// Ingress of a trunk port: the VLAN its untagged frames have in the
    /// bridge (its PVID), for `learn6` and `divert` (`meta ibrpvid`).
    pub untagged_vid: Option<u16>,
    /// Ingress (trunk port, tunnel): the IPv6 routers of these VLANs are
    /// learned into [`ROUTERS6_MAP`]: the source MAC of a router
    /// advertisement, or of a neighbour advertisement with the router
    /// flag, in the VLAN (tagged; untagged where it is `untagged_vid`).
    pub learn6: Vec<BreakoutVlan>,
    /// Ingress of a trunk port: the unicast frames of these VLANs that
    /// leave the network go to the router of the VLAN instead (destination
    /// MAC rewritten), after the VLAN rules and `learn6`.
    pub divert: Vec<Divert>,
    /// Egress of a trunk port or tunnel, forwarded frames: a frame to one
    /// of these router MACs is dropped (it goes to its breakout port
    /// only).
    pub router_macs: Vec<[u8; 6]>,
    /// Egress of a tunnel, forwarded frames: frames that came in through a
    /// breakout port (these interface indexes) are dropped.
    pub from_ports: Vec<u32>,
    /// Egress of a tunnel, forwarded frames: SSDP to UDP port 1900 that
    /// came in through a trunk port in a VLAN with UPnP of its own (trunk
    /// index, VLAN) is dropped.
    pub ssdp_from_trunks: Vec<(u32, u16)>,
    /// Egress of a trunk port, forwarded frames: SSDP from UDP port 1900 in
    /// these VLANs (with UPnP of their own) that came in through neither a
    /// trunk port nor a breakout port (`inner`) is dropped.
    pub ssdp_replies: Vec<u16>,
    /// The interface indexes of all trunk ports and breakout ports of the
    /// box (for `ssdp_replies`).
    pub inner: Vec<u32>,
    /// Egress of a trunk port, forwarded frames: frames that came in
    /// through a breakout port (index; true: its router answers UPnP, its
    /// SSDP announcements pass) are filtered as the chain `from_port` did.
    pub port_filter: Vec<(u32, bool)>,
    /// Egress of a breakout port: what may reach its router.
    pub to_port: Option<ToPort>,
    /// Ingress of a breakout port or of the port of a box interface: the
    /// frames of its router, or of the box, get the tag of this VLAN (its
    /// PVID) here, before the bridge would give it to them.
    /// Only where the bridge hands its untagged frames to netfilter
    /// ([`crate::sys::breakout::BreakoutOps::bridge_netfilter`]).
    pub tag: Option<u16>,
    /// Egress of a trunk port of a segment with the breakout check
    /// ([`crate::fwcheck`]), forwarded frames: the answers to the tests
    /// that come in through these interfaces (indexes: the tunnels of the
    /// segment, the way the tests went) are caught and dropped
    /// ([`super::fwcheck_hook::emit_catch`]). Empty: no code for it.
    pub catch: Vec<u32>,
}

/// A VLAN of a local breakout: its ID in the bridge and its number
/// ([`crate::breakout::id`], the key of its routers in [`ROUTERS6_MAP`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct BreakoutVlan {
    /// The VLAN in the bridge.
    pub vid: u16,
    /// Its number.
    pub id: u16,
}

/// The frames of a VLAN that go to its router (the chain `bo_<id>`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Divert {
    /// The VLAN.
    pub vlan: BreakoutVlan,
    /// The MAC address of its router.
    pub mac: [u8; 6],
    /// IPv4 breaks out: to every destination outside these ranges (sorted,
    /// neither overlapping nor touching; the private and special ones and
    /// the exceptions). `None`: IPv4 does not break out.
    pub keep4: Option<Vec<(u32, u32)>>,
    /// IPv6 breaks out: frames to a router learned in the VLAN, to every
    /// destination outside these ranges. `None`: IPv6 does not.
    pub keep6: Option<Vec<(u128, u128)>>,
    /// The router answers UPnP (TCP to 192.0.0.8 port 2869 goes to it).
    pub upnp: bool,
    /// And NAT-PMP (UDP port 5351 goes to it).
    pub natpmp: bool,
    /// Every IPv4 frame to the router address (192.0.0.8) goes to it: the
    /// answers of the devices of its port forwards, where it stands in for
    /// the sender.
    pub router_addr: bool,
    /// The breakout check is on ([`crate::fwcheck`]): a frame that goes to
    /// the router leaves the gateway it was sent to (its destination MAC)
    /// in [`crate::fwcheck::GW_MAP`], by its source MAC, where that has no
    /// other one it uses ([`super::fwcheck_hook::learn_gateway`]). Off: no
    /// code for it.
    pub check: bool,
}

/// What may reach the router of a breakout port (the chain `to_port`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToPort {
    /// The interface indexes of all trunk ports of the box: only frames
    /// from them.
    pub trunks: Vec<u32>,
    /// The MAC address of its router: only frames to it,
    pub mac: [u8; 6],
    /// but SSDP searches too where it answers UPnP.
    pub upnp: bool,
}

/// Name of the map of the IPv6 routers learned in the VLANs of the
/// breakouts (LRU hash, owned by the daemon, not pinned): key `(id << 48) |
/// MAC` (u64, the MAC in its 48 low bits as read big-endian from the
/// frame), value the time it was seen (u64, nanoseconds of
/// `CLOCK_MONOTONIC`; renewed by an advertisement once it is older than
/// half of [`ROUTERS6_TIMEOUT_SECS`]); an entry counts for
/// [`ROUTERS6_TIMEOUT_SECS`] from then. (The dynamic sets `gw6_<id>` of
/// 1.1.x added it and never renewed it: a router that kept advertising
/// dropped out every two hours until its next advertisement.) Under the
/// broadcast MAC (no router's) the share of the VLAN: when its time began
/// in the upper bits, the count of the new routers since in the lower 16
/// ([`ROUTERS6_PER_VLAN`]).
pub const ROUTERS6_MAP: &str = "wl_rtr6";
/// Entries of the map.
pub const ROUTERS6_MAP_SIZE: u32 = 1024;
/// How long a learned router counts.
pub const ROUTERS6_TIMEOUT_SECS: u64 = 7200;
/// The new routers a VLAN learns at most in half of
/// [`ROUTERS6_TIMEOUT_SECS`] (those it has are renewed all the same): the
/// devices of one VLAN push the routers of the others out of the map no
/// more.
pub const ROUTERS6_PER_VLAN: u16 = 16;
/// The MAC of a [`super::breakout::Router6`] that stands for the share of
/// its VLAN used up ([`ROUTERS6_PER_VLAN`]): no router has it.
pub const ROUTERS6_FULL: [u8; 6] = [0xff; 6];

/// Name of the map of the learned endpoints (LRU hash, owned by the daemon,
/// not pinned): key [`LearnKey`], value the time of the last keepalive (u64,
/// nanoseconds of `CLOCK_MONOTONIC`, as `bpf_ktime_get_ns`). Every daemon
/// makes its own and loads the programs that learn into it anew, also those
/// a daemon before left in place (see `crate::reconcile::hooks`): no
/// program of another version ever writes into it, so the layout of its key
/// may change from one version to the next (12 bytes up to 1.1.x, IPv4
/// only; 24 since, see [`LearnKey`]), after an upgrade and a downgrade
/// alike.
pub const LEARN_MAP: &str = "wl_learn";
/// Entries of the map (the oldest go first when it is full).
pub const LEARN_MAP_SIZE: u32 = 4096;
/// The size of a key of the map ([`LearnKey`]).
pub const LEARN_KEY_SIZE: u32 = 24;
const _: () = assert!(std::mem::size_of::<LearnKey>() == LEARN_KEY_SIZE as usize);

/// Name of the map of the counters of the programs (a hash with a value per
/// CPU, owned by the daemon, not pinned): key the interface the program runs
/// on (`__sk_buff.ifindex`, u32) and what it counted ([`Count`], u32), both
/// in the byte order of the host; value how often (u64 per CPU, summed when
/// read). Only the programs of the daemon that made it count into it.
pub const COUNT_MAP: &str = "wl_count";
/// Entries of the map (one or two per interface where something was
/// counted, one per VLAN with broadcasts dropped; those of interfaces
/// without a program of the daemon go).
pub const COUNT_MAP_SIZE: u32 = 2048;

/// Name of the map of the IP addresses of the devices (LRU hash, owned by
/// the daemon, not pinned; [`super::neigh`]): key the address (16 bytes as
/// on the wire, IPv4 as `::ffff:a.b.c.d`), the VLAN (u16) and the interface
/// it came in on (u32 at byte 20), in the byte order of the host; value the
/// MAC address (6 bytes, 2 zero) and the time it was seen (u64, nanoseconds
/// of `CLOCK_MONOTONIC`; renewed once it is older than
/// [`NEIGH_REFRESH_SECS`], or at once for another MAC).
pub const NEIGH_MAP: &str = "wl_neigh";
/// Entries of the map (the oldest go first when it is full).
pub const NEIGH_MAP_SIZE: u32 = 8192;
/// The size of a key and of a value of the map.
pub const NEIGH_KEY_SIZE: u32 = 24;
pub const NEIGH_VALUE_SIZE: u32 = 16;
/// How long an entry counts.
pub const NEIGH_TIMEOUT_SECS: u64 = 3600;
/// An entry is written again once it is this old.
pub const NEIGH_REFRESH_SECS: u64 = 60;
/// Name of the map of the DHCP requests of the devices (LRU hash, owned by
/// the daemon, not pinned): key the client's MAC address (6 bytes), the
/// VLAN (u16, host order) and the interface (u32, then 4 zero); value the
/// time (u64), how many bytes of the options follow (u32, then 4 zero) and
/// the options from the magic cookie on, at most [`DHCP_OPTIONS_MAX`]
/// bytes (the daemon reads the name of the device there).
pub const DHCP_MAP: &str = "wl_dhcp_seen";
/// Entries of the map.
pub const DHCP_MAP_SIZE: u32 = 1024;
/// The size of a key of the map.
pub const DHCP_KEY_SIZE: u32 = 16;
/// The most bytes of the options a value holds (the 312 of RFC 2131).
pub const DHCP_OPTIONS_MAX: u32 = 312;
/// The size of a value of the map.
pub const DHCP_VALUE_SIZE: u32 = 16 + DHCP_OPTIONS_MAX;
/// Name of the map the block puts a request together in before it goes
/// into [`DHCP_MAP`] (an array with a value per CPU, one entry of
/// [`DHCP_VALUE_SIZE`] bytes: too large for the stack).
pub const DHCP_SCRATCH_MAP: &str = "wl_dhcp_tmp";

/// What the map [`COUNT_MAP`] counts per interface: the rare ways of the
/// programs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Count {
    /// A frame split into parts (once, not per part; outgoing frames of a
    /// tunnel, [`super::frag`]).
    Split,
    /// An IPv6 packet too large answered with a Packet Too Big (outgoing
    /// frames of a tunnel).
    PacketTooBig,
    /// A frame a VLAN rule dropped as it came in (a trunk port: tagged with
    /// a VLAN it reaches through a mapping, [`super::vlan`]).
    MappedDropIn,
    /// A frame a VLAN rule dropped as it went out.
    MappedDropOut,
    /// A broadcast or multicast frame of this VLAN beyond its limit
    /// (outgoing frames of a tunnel, [`super::storm`]).
    StormDrop(u16),
    /// A marked packet of a WireGuard lane that no lane here took
    /// (incoming frames of an uplink, [`super::lanes`]).
    LaneDrop,
    /// A compressed packet that did not decode, dropped (incoming frames
    /// of a WireGuard device, [`super::compress`]).
    Undecodable,
    /// A packet whose compression failed halfway, dropped (outgoing frames
    /// of a WireGuard device, [`super::compress`]).
    CompressFailed,
    /// A short packet of the table of the compression without its entry
    /// here, dropped (incoming frames of a WireGuard device,
    /// [`super::ctable`]).
    TableMiss,
    /// A frame sent through the detour before its split, because its
    /// checksum was still to be computed or it was a GSO packet whose
    /// segments are too large (outgoing frames of a tunnel,
    /// [`super::detour`]).
    Detoured,
    /// A packet the bundling had half rewritten when a helper failed,
    /// dropped (outgoing frames of a WireGuard device, [`super::bundle`]).
    BundleFailed,
    /// A piece of a frame whose other one never came (incoming frames of a
    /// WireGuard device, [`super::bundle`]).
    BundleLost,
    /// A packet of a leg without its MPTCP option that cannot be restored,
    /// dropped (incoming frames of a WireGuard device,
    /// [`super::headers`]).
    HeadersRefused,
    /// One whose headers were rewritten only halfway, dropped (outgoing
    /// frames of a WireGuard device, [`super::headers`]).
    HeadersFailed,
    /// A forwarded frame that would have left untagged with a tag of
    /// 802.1Q (or 0x9100) inside, dropped: another switch would take it
    /// into that VLAN (outgoing frames of a trunk port,
    /// [`super::vlan::emit_hops`]).
    HopDrop,
    /// One that left untagged with a tag of 802.1ad inside (counted only).
    HopSeen,
    /// A broadcast or multicast frame that came in (incoming frames of a
    /// trunk port or a tunnel, [`super::neigh`]): the loop guard shuts a
    /// port down only while a storm of them comes in there.
    Flood,
}

impl Count {
    /// The kind as the key of the map has it: that of the counts of a VLAN
    /// with the VLAN in its high 16 bits.
    pub fn code(self) -> u32 {
        match self {
            Self::Split => 1,
            Self::PacketTooBig => 2,
            Self::MappedDropIn => 3,
            Self::MappedDropOut => 4,
            Self::StormDrop(vid) => 5 | u32::from(vid) << 16,
            Self::LaneDrop => 6,
            Self::Undecodable => 7,
            Self::CompressFailed => 8,
            Self::TableMiss => 9,
            Self::Detoured => 10,
            Self::BundleFailed => 11,
            Self::BundleLost => 12,
            Self::HeadersRefused => 13,
            Self::HeadersFailed => 14,
            Self::Flood => 15,
            Self::HopDrop => 16,
            Self::HopSeen => 17,
        }
    }

    /// The kind of a key of the map.
    pub fn from_u32(kind: u32) -> Option<Self> {
        if kind & 0xffff == 5 {
            return u16::try_from(kind >> 16).ok().map(Self::StormDrop);
        }
        [
            Self::Split,
            Self::PacketTooBig,
            Self::MappedDropIn,
            Self::MappedDropOut,
            Self::LaneDrop,
            Self::Undecodable,
            Self::CompressFailed,
            Self::TableMiss,
            Self::Detoured,
            Self::BundleFailed,
            Self::BundleLost,
            Self::HeadersRefused,
            Self::HeadersFailed,
            Self::Flood,
            Self::HopDrop,
            Self::HopSeen,
        ]
        .into_iter()
        .find(|c| c.code() == kind)
    }
}

/// The key of the map [`LEARN_MAP`] (24 bytes, [`LEARN_KEY_SIZE`]): the
/// tunnel packets of both families in one map, those over IPv4 by an
/// IPv4-mapped address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(C)]
pub struct LearnKey {
    /// Source address of the tunnel packet (as on the wire): an IPv6
    /// address, one of IPv4 as `::ffff:a.b.c.d` (no IPv6 packet comes from
    /// such an address: `ip6_rcv_core` drops it, and so does the program).
    pub saddr: [u8; 16],
    /// Its source port (as on the wire).
    pub sport: [u8; 2],
    /// Its destination port, the tunnel port (as on the wire).
    pub dport: [u8; 2],
    /// The VNI (in the byte order of the host).
    pub vni: u32,
}

impl LearnKey {
    /// The key of a tunnel packet from `source` to the tunnel port `port`
    /// in VNI `vni` (an address of IPv4 mapped).
    pub fn new(source: SocketAddr, port: u16, vni: u32) -> Self {
        let saddr = match source.ip() {
            IpAddr::V4(a) => a.to_ipv6_mapped(),
            IpAddr::V6(a) => a,
        };
        Self {
            saddr: saddr.octets(),
            sport: source.port().to_be_bytes(),
            dport: port.to_be_bytes(),
            vni,
        }
    }

    /// Where the tunnel packet came from: its source address (IPv4 where
    /// it is mapped) and port.
    pub fn source(&self) -> SocketAddr {
        SocketAddr::new(
            Ipv6Addr::from(self.saddr).to_canonical(),
            u16::from_be_bytes(self.sport),
        )
    }

    /// The tunnel port it went to.
    pub fn port(&self) -> u16 {
        u16::from_be_bytes(self.dport)
    }

    /// The key as the map has it.
    pub fn to_bytes(&self) -> [u8; LEARN_KEY_SIZE as usize] {
        let mut out = [0; LEARN_KEY_SIZE as usize];
        out[..16].copy_from_slice(&self.saddr);
        out[16..18].copy_from_slice(&self.sport);
        out[18..20].copy_from_slice(&self.dport);
        out[20..].copy_from_slice(&self.vni.to_ne_bytes());
        out
    }

    /// A key from its bytes in the map; `None` for any other size (a map of
    /// another layout).
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let b: [u8; LEARN_KEY_SIZE as usize] = bytes.try_into().ok()?;
        let mut saddr = [0; 16];
        saddr.copy_from_slice(&b[..16]);
        Some(Self {
            saddr,
            sport: [b[16], b[17]],
            dport: [b[18], b[19]],
            vni: u32::from_ne_bytes([b[20], b[21], b[22], b[23]]),
        })
    }
}

/// Where frames come from that a tunnel does not pass on (split horizon),
/// as the rules `wl split …` of nftables did (`iifname {ports} oifname
/// {ports} vlan id {vlans} drop`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct SplitFrom {
    /// Name of the other tunnel.
    pub port: String,
    /// Its interface index (what the program compares).
    pub ifindex: u32,
    /// The VLANs, as sorted ranges that neither overlap nor touch.
    pub vlans: Vec<(u16, u16)>,
}

/// Where DHCP requests come from that ask for broadcast replies: a trunk
/// port and the VLAN in the bridge (the source VLAN of a mapping), as the
/// rules `wl dhcp-bcast iif <port> vlan <vid>` of nftables did.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct DhcpFrom {
    /// Name of the trunk port.
    pub port: String,
    /// Its interface index (what the program compares).
    pub ifindex: u32,
    /// The VLAN in the bridge.
    pub vid: u16,
}

/// The largest MSS a TCP SYN (or SYN-ACK) may carry, per IP version: a
/// larger one is lowered to it, as the `maxseg` rules of nftables did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mss {
    /// IPv4.
    pub v4: u16,
    /// IPv6.
    pub v6: u16,
}

impl HookSpec {
    /// A spec that does nothing.
    pub fn new(direction: Direction) -> Self {
        Self {
            direction,
            vlan: Vec::new(),
            split: Vec::new(),
            dhcp: Vec::new(),
            mss: None,
            nat: None,
            flow_hash: false,
            learn: None,
            rehash: None,
            ecn: None,
            breakout: BreakoutHook::default(),
            frag: None,
            whole: false,
            detour: None,
            cut_later: false,
            storm: None,
            hops: false,
            prio: Vec::new(),
            count: false,
            access: Access::Helper,
            neigh: None,
            tag_fragments: None,
            pacer: false,
            pacer_lanes: None,
            pacer_hold: None,
            steer: None,
            to_base: None,
            to_base_keep: None,
            lanes: None,
            reseq: None,
            relay: None,
            compress: None,
            headers: None,
            bundle: None,
            limit: None,
        }
    }

    /// The program of a tunnel that only measures for its pacer: where the
    /// kernel refuses it, it refuses the blocks in any program of that
    /// direction ([`crate::datapath::hooks`] leaves them out of all at
    /// once).
    pub fn measuring(direction: Direction) -> Self {
        Self {
            pacer: true,
            ..Self::new(direction)
        }
    }

    /// True if the spec asks for nothing (no program; counting alone is
    /// nothing).
    pub fn is_empty(&self) -> bool {
        self.vlan.is_empty()
            && self.split.is_empty()
            && self.dhcp.is_empty()
            && self.mss.is_none()
            && self.nat.is_none()
            && !self.flow_hash
            && self.learn.is_none()
            && self.rehash.is_none()
            && self.ecn.is_none()
            && self.breakout == BreakoutHook::default()
            && self.frag.is_none()
            && self.storm.is_none()
            && !self.hops
            && self.prio.is_empty()
            && self.neigh.is_none()
            && self.tag_fragments.is_none()
            && !self.pacer
            && self.steer.as_ref().is_none_or(|s| s.peers.is_empty())
            && self.to_base.is_none()
            && self.reseq.is_none()
            && self.relay.is_none()
            && self.headers.is_none()
            && self
                .compress
                .as_ref()
                .is_none_or(|c| self.direction == Direction::Egress && c.peers.is_empty())
            && self.bundle.as_ref().is_none_or(|b| b.peers.is_empty())
            && self.limit.as_ref().is_none_or(|l| l.peers.is_empty())
            && self
                .lanes
                .as_ref()
                .is_none_or(|l| l.serve.is_empty() && l.peers.is_empty())
    }

    /// The hash identifying the program: FNV-1a over the direction, what
    /// the name says ([`HookSpec::tokens`]) and its instructions. Another
    /// spec or other code (a newer version) gives another hash, so a
    /// program in place is replaced exactly when it differs. Remembered for
    /// the last [`HASHES_KEPT`] specs: a reconcile asks for that of each
    /// spec several times a round, and the code of a spec never changes
    /// ([`super::hookgen::assemble`] depends on nothing else).
    pub fn hash(&self) -> u32 {
        let lock = || HASHES.lock().unwrap_or_else(PoisonError::into_inner);
        {
            let mut kept = lock();
            if let Some(at) = kept.iter().position(|(spec, _)| spec == self)
                && let Some(hit) = kept.remove(at)
            {
                let hash = hit.1;
                kept.push_front(hit);
                return hash;
            }
        }
        // (Assembled without the lock: that of a large spec takes a while.)
        let hash = self.hash_of_code();
        let mut kept = lock();
        if !kept.iter().any(|(spec, _)| spec == self) {
            kept.push_front((self.clone(), hash));
            kept.truncate(HASHES_KEPT);
        }
        hash
    }

    /// [`HookSpec::hash`], computed. A program too large for the jumps of
    /// BPF is never loaded ([`super::hookgen::load`]): its hash is that of
    /// the reason.
    fn hash_of_code(&self) -> u32 {
        let mut h = Fnv::default();
        h.u8(dir_char(self.direction) as u8);
        self.tokens().bytes().for_each(|b| h.u8(b));
        h.u8(0);
        match super::hookgen::assemble(self).finish() {
            Ok(insns) => {
                for insn in insns {
                    insn.bytes().into_iter().for_each(|b| h.u8(b));
                }
            }
            Err(why) => why.bytes().for_each(|b| h.u8(b)),
        }
        h.0
    }

    /// What the program does, as the name of its filter says it after the
    /// hash: the features as tokens, in a fixed order, as many as fit the
    /// name (255 bytes).
    pub fn tokens(&self) -> String {
        // Before them: prefix, direction and hash, a space.
        let head = NAME_PREFIX.len() + 1 + 8 + 1;
        // The tokens after the VLAN rules (short ones).
        let mut rest = Vec::new();
        let bo = &self.breakout;
        if !bo.divert.is_empty() {
            let ids: Vec<String> = bo.divert.iter().map(|d| d.vlan.vid.to_string()).collect();
            rest.push(format!("bo={}", ids.join(",")));
        }
        if !bo.learn6.is_empty() {
            let ids: Vec<String> = bo.learn6.iter().map(|v| v.vid.to_string()).collect();
            rest.push(format!("gw6={}", ids.join(",")));
        }
        if bo.divert.iter().any(|d| d.check) {
            let ids: Vec<String> = bo
                .divert
                .iter()
                .filter(|d| d.check)
                .map(|d| d.vlan.vid.to_string())
                .collect();
            rest.push(format!("bocheck={}", ids.join(",")));
        }
        if !bo.catch.is_empty() {
            rest.push("bocatch".into());
        }
        if !bo.router_macs.is_empty()
            || !bo.from_ports.is_empty()
            || !bo.ssdp_from_trunks.is_empty()
            || !bo.ssdp_replies.is_empty()
            || !bo.port_filter.is_empty()
            || bo.to_port.is_some()
        {
            rest.push("bodrop".into());
        }
        if let Some(vid) = bo.tag {
            rest.push(format!("botag={vid}"));
        }
        if !self.split.is_empty() {
            rest.push(format!("split={}", self.split.len()));
        }
        if !self.dhcp.is_empty() {
            let from: Vec<String> = self
                .dhcp
                .iter()
                .map(|d| format!("{}.{}", d.port, d.vid))
                .collect();
            rest.push(format!("dhcp={}", from.join(",")));
        }
        if let Some(mss) = self.mss {
            rest.push(format!("mss={}/{}", mss.v4, mss.v6));
        }
        if self.pacer {
            rest.push(
                match self.direction {
                    Direction::Egress => "pace",
                    Direction::Ingress => "win",
                }
                .into(),
            );
            if let Some(lanes) = self.pacer_lanes {
                rest.push(format!("planes={}", lanes.n));
            }
            if self.pacer_hold.is_some() {
                rest.push("hold".into());
            }
        }
        if let Some(port) = self.nat {
            rest.push(format!("nat={port}"));
        } else if self.flow_hash {
            rest.push("hash".into());
        }
        if let Some(learn) = &self.learn {
            let ports: Vec<String> = learn.ports.keys().map(ToString::to_string).collect();
            rest.push(format!("learn={}", ports.join(",")));
            if learn.l3 {
                rest.push("l3".into());
            }
        }
        if let Some(rehash) = &self.rehash {
            let ports: Vec<String> = rehash.ports.iter().map(ToString::to_string).collect();
            rest.push(format!("rehash={}", ports.join(",")));
        }
        if self.ecn.is_some() {
            rest.push("ecn".into());
        }
        if self.uplink_v6() {
            rest.push("v6".into());
        }
        if let Some(limit) = self.frag {
            rest.push(format!("frag={limit}"));
            if self.whole {
                rest.push("whole".into());
            }
            if self.detour.is_some() {
                rest.push("detour".into());
            }
            if self.cut_later {
                rest.push("later".into());
            }
        }
        if let Some(storm) = &self.storm {
            rest.push(storm.token());
        }
        if self.hops {
            rest.push("hops".into());
        }
        if !self.prio.is_empty() {
            rest.push(super::prio::token(&self.prio));
        }
        if let Some(neigh) = &self.neigh {
            rest.push("neigh".into());
            if neigh.claims.is_some() {
                rest.push("stp".into());
            }
        }
        if let Some(vid) = self.tag_fragments {
            rest.push(format!("fragtag={vid}"));
        }
        if let Some(steer) = &self.steer {
            let lanes: Vec<String> = steer
                .peers
                .iter()
                .map(|p| {
                    let l: Vec<String> = p.lanes.iter().map(|(l, _)| l.to_string()).collect();
                    format!("{}:{}", p.inner, l.join("+"))
                })
                .collect();
            rest.push(format!("steer={}", lanes.join(",")));
            if steer.stamp {
                rest.push("stamp".into());
            }
        }
        if let Some(r) = &self.reseq {
            rest.push(match r.hold {
                Some(_) => format!("reseq={}us", r.delay_ns / 1000),
                None => "reseq=clear".into(),
            });
        }
        if let Some(base) = self.to_base {
            rest.push(format!("base={base}"));
            if let Some((first, last)) = self.to_base_keep {
                rest.push(format!("keep={first}-{last}"));
            }
        }
        if let Some(relay) = &self.relay {
            rest.push(relay.token());
        }
        if let Some(c) = &self.compress {
            rest.push(match self.direction {
                Direction::Egress => format!("comp={}", c.peers.len()),
                Direction::Ingress => "decomp".into(),
            });
            if !c.table.is_empty() {
                let slots: Vec<String> = c.table.iter().map(|(_, s)| s.to_string()).collect();
                rest.push(format!("tab={}", slots.join(",")));
            }
        }
        if let Some(h) = &self.headers {
            rest.push(format!("hdr={}", h.peers.len()));
        }
        if let Some(b) = &self.bundle {
            rest.push(match self.direction {
                Direction::Egress => {
                    let rooms: Vec<String> = b
                        .peers
                        .iter()
                        .map(|p| match p.whole {
                            whole if whole > p.room => format!("{}/{whole}", p.room),
                            _ => p.room.to_string(),
                        })
                        .collect();
                    format!("bundle={}", rooms.join(","))
                }
                Direction::Ingress => "unbundle".into(),
            });
        }
        if let Some(limit) = &self.limit {
            let slots: Vec<String> = limit.peers.iter().map(|p| p.slot.to_string()).collect();
            rest.push(match self.direction {
                Direction::Egress => format!("limit={}", slots.join(",")),
                Direction::Ingress => format!("got={}", slots.join(",")),
            });
        }
        if let Some(lanes) = &self.lanes {
            if !lanes.serve.is_empty() {
                let ports: Vec<String> = lanes.serve.iter().map(|s| s.port.to_string()).collect();
                rest.push(format!("mux={}", ports.join(",")));
            }
            if !lanes.peers.is_empty() {
                let wire: Vec<String> = lanes
                    .peers
                    .iter()
                    .flat_map(|p| p.lanes.iter().map(|w| w.wire.to_string()))
                    .collect();
                rest.push(format!("mark={}", wire.join(",")));
            }
        }
        let mut tokens = Vec::new();
        if !self.vlan.is_empty() {
            // As many rules as leave room for the other tokens.
            let others: usize = rest.iter().map(|t| t.len() + 1).sum();
            let room = NAME_MAX.saturating_sub(head + others);
            let mut token = String::from("vlan=");
            for (i, (vid, action)) in self.vlan.iter().enumerate() {
                let rule = match action {
                    TcAction::Translate(to) => format!("{vid}>{to}"),
                    TcAction::Drop => format!("{vid}x"),
                };
                if token.len() + usize::from(i > 0) + rule.len() > room {
                    break;
                }
                if i > 0 {
                    token.push(',');
                }
                token.push_str(&rule);
            }
            tokens.push(token);
        }
        tokens.extend(rest);
        // (A token that does not fit any more is left out: the hash still
        // tells the programs apart.)
        let mut out = String::new();
        for token in tokens {
            let sep = usize::from(!out.is_empty());
            if head + out.len() + sep + token.len() <= NAME_MAX {
                if sep == 1 {
                    out.push(' ');
                }
                out.push_str(&token);
            }
        }
        out
    }

    /// A block of an uplink looks at tunnel packets over IPv6 too
    /// ([`TunnelPackets::v6`]).
    fn uplink_v6(&self) -> bool {
        self.learn.as_ref().is_some_and(|l| l.v6)
            || self.rehash.as_ref().is_some_and(|r| r.v6)
            || self.ecn.as_ref().is_some_and(|e| e.v6)
    }

    /// The name of the filter: prefix, direction and hash, then
    /// [`HookSpec::tokens`].
    pub fn name(&self) -> String {
        let mut name = format!(
            "{NAME_PREFIX}{}{:08x}",
            dir_char(self.direction),
            self.hash()
        );
        let tokens = self.tokens();
        if !tokens.is_empty() {
            name.push(' ');
            name.push_str(&tokens);
        }
        name
    }

    /// The name of the program (at most 15 characters): `wl_i_<hash>`.
    pub fn program_name(&self) -> String {
        program_name(self.direction, self.hash())
    }

    /// What the program does, for the log: "VLAN rules: …; IPv4 packets
    /// larger than 1446 bytes are split by this box".
    pub fn describe(&self) -> String {
        let mut parts: Vec<String> = self
            .vlan
            .iter()
            .map(|(vid, action)| {
                TcRule {
                    direction: self.direction,
                    vid: *vid,
                    action: *action,
                }
                .to_string()
            })
            .collect();
        if self.hops {
            parts.push(
                "forwarded frames that would leave untagged with a VLAN tag inside are dropped"
                    .into(),
            );
        }
        for d in &self.breakout.divert {
            parts.push(format!(
                "frames of VLAN {} to the internet go to its router (local breakout)",
                d.vlan.vid
            ));
        }
        for v in &self.breakout.learn6 {
            parts.push(format!("the IPv6 routers of VLAN {} are learned", v.vid));
        }
        for d in self.breakout.divert.iter().filter(|d| d.check) {
            parts.push(format!(
                "the gateways of the devices of VLAN {} are learned for the breakout check",
                d.vlan.vid
            ));
        }
        if !self.breakout.catch.is_empty() {
            let from: Vec<String> = self
                .breakout
                .catch
                .iter()
                .map(ToString::to_string)
                .collect();
            parts.push(format!(
                "the answers to the tests of the breakout check from interface {} are caught",
                from.join(", ")
            ));
        }
        if self.breakout.router_macs.len()
            + self.breakout.from_ports.len()
            + self.breakout.ssdp_from_trunks.len()
            + self.breakout.ssdp_replies.len()
            + self.breakout.port_filter.len()
            + usize::from(self.breakout.to_port.is_some())
            > 0
        {
            parts.push("the frames of the breakout routers stay where they belong".into());
        }
        if let Some(vid) = self.breakout.tag {
            parts.push(format!(
                "the frames of the breakout router get the tag of VLAN {vid} (the bridge hands untagged ones to netfilter)"
            ));
        }
        for from in &self.split {
            let vlans: Vec<String> = from
                .vlans
                .iter()
                .map(|&(a, b)| {
                    if a == b {
                        a.to_string()
                    } else {
                        format!("{a}-{b}")
                    }
                })
                .collect();
            parts.push(format!(
                "VLANs {} from {} not passed on here",
                vlans.join(","),
                from.port
            ));
        }
        for d in &self.dhcp {
            parts.push(format!(
                "DHCP broadcasts from {} in VLAN {} ask for broadcast replies",
                d.port, d.vid
            ));
        }
        if let Some(mss) = self.mss {
            parts.push(format!(
                "TCP SYNs clamped to MSS {} (IPv4) and {} (IPv6)",
                mss.v4, mss.v6
            ));
        }
        if self.pacer {
            parts.push(
                match self.direction {
                    Direction::Egress => "the TCP data into the tunnel is measured for its pacer",
                    Direction::Ingress => "the TCP ACKs from the tunnel are measured for its pacer",
                }
                .into(),
            );
            if let Some(hold) = self.pacer_hold {
                parts.push(match self.direction {
                    Direction::Egress => {
                        "the timestamps of the TCP data teach the hold of the ACKs".into()
                    }
                    Direction::Ingress => format!(
                        "the TCP ACKs are held to a round trip of {} ms for {} ms of a connection (an experiment, through interface {})",
                        hold.target_ns / 1_000_000,
                        hold.window_ns / 1_000_000,
                        hold.ifindex
                    ),
                });
            }
        }
        if let Some(port) = self.nat {
            parts.push(format!(
                "tunnel packets leave from port {port} (through NAT)"
            ));
        } else if self.flow_hash {
            parts.push(
                "the tunnel packets of a flow leave from one source port (the hash of the flow, before the VLAN tag goes into the frame)"
                    .into(),
            );
        }
        if let Some(learn) = &self.learn {
            let ports: Vec<String> = learn.ports.keys().map(ToString::to_string).collect();
            parts.push(format!(
                "keepalives of the clients behind NAT to port {} tell where they are",
                ports.join(", ")
            ));
        }
        if let Some(rehash) = &self.rehash {
            let ports: Vec<String> = rehash.ports.iter().map(ToString::to_string).collect();
            parts.push(format!(
                "tunnel packets to port {} are spread by the flows inside them (RPS of the tunnels)",
                ports.join(", ")
            ));
        }
        if let Some(ecn) = &self.ecn {
            let ports: Vec<String> = ecn.ports.iter().map(ToString::to_string).collect();
            parts.push(format!(
                "the ECN of tunnel packets to port {} reaches their tagged frames",
                ports.join(", ")
            ));
        }
        if self.uplink_v6() {
            parts.push("tunnel packets over IPv6 too".into());
        }
        if let Some(limit) = self.frag {
            if self.whole {
                parts.push(format!(
                    "frames larger than {limit} bytes go whole, their tunnel packets split between the boxes (IPv4 packets larger than a full frame split by this box)"
                ));
            } else {
                parts.push(format!(
                    "IPv4 packets larger than {limit} bytes are split by this box"
                ));
            }
            if self.detour.is_some() {
                parts.push(format!(
                    "those whose checksum is still to be computed and UDP GSO packets go through {} first",
                    super::detour::SEND_DEVICE
                ));
            }
        }
        if let Some(storm) = &self.storm {
            parts.push(storm.describe());
        }
        if !self.prio.is_empty() {
            parts.push(super::prio::describe(&self.prio));
        }
        if self.neigh.is_some() {
            parts.push("the IP addresses and DHCP names of the devices are learned".into());
        }
        if let Some(vid) = self.tag_fragments {
            parts.push(format!(
                "untagged fragments get the tag of VLAN {vid} (the bridge hands untagged frames to netfilter, which would put them together)"
            ));
        }
        if self.neigh.is_some_and(|n| n.claims.is_some()) {
            parts.push(
                "a switch that names a worse spanning tree root than another port waits up to 10 s"
                    .into(),
            );
        }
        if let Some(steer) = self.steer.as_ref().filter(|s| !s.peers.is_empty()) {
            let peers: Vec<String> = steer.peers.iter().map(|p| p.inner.to_string()).collect();
            parts.push(format!(
                "new flows to {} are spread over the WireGuard lanes",
                peers.join(", ")
            ));
            if steer.stamp {
                parts.push(
                    "the large packets of a striped flow carry the time they leave (an experiment)"
                        .into(),
                );
            }
        }
        if let Some(r) = &self.reseq {
            parts.push(match r.hold {
                Some(ifb) => format!(
                    "the stamped packets the WireGuard lanes decrypt wait in interface {ifb} until {} ms after the earliest they could have come (an experiment)",
                    f64::from(r.delay_ns) / 1e6
                ),
                None => "the stamps of the packets the WireGuard lanes decrypt are cleared (an experiment; nothing waits on this box)".into(),
            });
        }
        if self.to_base.is_some() {
            parts.push(
                "what the WireGuard lane decrypts goes on as from its network's device".into(),
            );
            if let Some((first, last)) = self.to_base_keep {
                parts.push(format!(
                    "but TCP of the ports {first} to {last} (the legs of the lane relay), which stays on the lane"
                ));
            }
        }
        if let Some(relay) = &self.relay {
            parts.push(relay.describe());
        }
        if let Some(b) = self.bundle.as_ref().filter(|b| !b.peers.is_empty()) {
            let peers: Vec<String> = b.peers.iter().map(|p| p.inner.to_string()).collect();
            parts.push(match self.direction {
                Direction::Egress => format!(
                    "the tunnel packets to {} too large for the path are cut and bundled",
                    peers.join(", ")
                ),
                Direction::Ingress => format!(
                    "the bundled tunnel packets of {} are put together",
                    peers.join(", ")
                ),
            });
        }
        if let Some(c) = &self.compress {
            match self.direction {
                Direction::Egress if !c.peers.is_empty() => {
                    let peers: Vec<String> = c.peers.iter().map(|(a, _)| a.to_string()).collect();
                    parts.push(format!(
                        "the VXLAN packets to {} are compressed (all but TCP)",
                        peers.join(", ")
                    ));
                }
                Direction::Egress => {}
                Direction::Ingress => parts.push("compressed VXLAN packets are decoded".into()),
            }
            if !c.table.is_empty() {
                let peers: Vec<String> = c.table.iter().map(|(a, _)| a.to_string()).collect();
                parts.push(match self.direction {
                    Direction::Egress => format!(
                        "the frames to {} use the table of the compression",
                        peers.join(", ")
                    ),
                    Direction::Ingress => format!(
                        "the packets of the table from {} are decoded by their entries",
                        peers.join(", ")
                    ),
                });
            }
        }
        if let Some(l) = &self.limit {
            let peers: Vec<String> = l.peers.iter().map(|p| p.inner.to_string()).collect();
            parts.push(match self.direction {
                Direction::Egress => format!(
                    "everything to {} is counted, and leaves at the send limit of its tunnel",
                    peers.join(", ")
                ),
                Direction::Ingress => format!(
                    "what arrives from {} is counted where its send limit is learned",
                    peers.join(", ")
                ),
            });
        }
        if let Some(lanes) = &self.lanes {
            for s in &lanes.serve {
                parts.push(format!(
                    "the WireGuard lanes reach port {} as one port",
                    s.port
                ));
            }
            for p in &lanes.peers {
                parts.push(format!(
                    "the WireGuard lanes to {} reach it on its port {}",
                    p.server, p.port
                ));
            }
        }
        if parts.is_empty() {
            return "nothing".into();
        }
        parts.join("; ")
    }
}

/// A filter of ours as its name tells it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookName {
    /// Incoming or outgoing frames.
    pub direction: Direction,
    /// The hash of the program ([`HookSpec::hash`]; of a `wl-vlan` filter
    /// the hash of its rules, [`super::vlan::hash`]).
    pub hash: u32,
    /// The token `vlan=`: VLAN rules.
    pub vlan: bool,
    /// The token `split=`: the split horizon.
    pub split: bool,
    /// The token `dhcp=`: DHCP requests ask for broadcast replies.
    pub dhcp: bool,
    /// The token `mss=<v4>/<v6>`.
    pub mss: Option<Mss>,
    /// The token `nat=<port>`.
    pub nat: Option<u16>,
    /// The token `learn=`: learning where the clients behind NAT are.
    pub learn: bool,
    /// The tokens `bo=`, `gw6=`, `bodrop`, `bocheck=`, `bocatch`, `botag=`:
    /// parts of a local breakout.
    pub breakout: bool,
    /// The token `frag=`.
    pub frag: Option<u16>,
    /// The token `whole` (after `frag=`).
    pub whole: bool,
}

/// Reads the name of a filter of ours ([`HookSpec::name`]); `None` for any
/// other name (also `wl-vlan …` and `wl-frag-…` of older versions). Tokens
/// it does not know are skipped.
pub fn parse_name(name: &str) -> Option<HookName> {
    let rest = name.trim_end_matches('\0').strip_prefix(NAME_PREFIX)?;
    let mut words = rest.split(' ');
    let head = words.next()?;
    let direction = match head.chars().next()? {
        'i' => Direction::Ingress,
        'e' => Direction::Egress,
        _ => return None,
    };
    let hex = head.get(1..)?;
    if hex.len() != 8 {
        return None;
    }
    let hash = u32::from_str_radix(hex, 16).ok()?;
    let mut out = HookName {
        direction,
        hash,
        vlan: false,
        split: false,
        dhcp: false,
        mss: None,
        nat: None,
        learn: false,
        breakout: false,
        frag: None,
        whole: false,
    };
    for word in words {
        if word.starts_with("vlan=") {
            out.vlan = true;
        } else if word.starts_with("split=") {
            out.split = true;
        } else if word.starts_with("dhcp=") {
            out.dhcp = true;
        } else if let Some(mss) = word.strip_prefix("mss=") {
            out.mss = mss.split_once('/').and_then(|(v4, v6)| {
                Some(Mss {
                    v4: v4.parse().ok()?,
                    v6: v6.parse().ok()?,
                })
            });
        } else if let Some(port) = word.strip_prefix("nat=") {
            out.nat = port.parse().ok();
        } else if word.starts_with("learn=") {
            out.learn = true;
        } else if word.starts_with("bo=")
            || word.starts_with("gw6=")
            || word.starts_with("bocheck=")
            || word.starts_with("botag=")
            || word == "bodrop"
            || word == "bocatch"
        {
            out.breakout = true;
        } else if let Some(limit) = word.strip_prefix("frag=") {
            out.frag = limit.parse().ok();
        } else if word == "whole" {
            out.whole = true;
        }
    }
    Some(out)
}

/// The direction and hash of a program by its name in the kernel
/// ([`HookSpec::program_name`], `wl_i_1a2b3c4d`); `None` for any other.
pub fn parse_program_name(name: &str) -> Option<(Direction, u32)> {
    let rest = name.trim_end_matches('\0').strip_prefix("wl_")?;
    let (d, hex) = rest.split_once('_')?;
    let direction = match d {
        "i" => Direction::Ingress,
        "e" => Direction::Egress,
        _ => return None,
    };
    if hex.len() != 8 {
        return None;
    }
    Some((direction, u32::from_str_radix(hex, 16).ok()?))
}

/// The name of the program of a direction with the hash `hash` in the
/// kernel ([`HookSpec::program_name`]).
pub fn program_name(direction: Direction, hash: u32) -> String {
    format!("wl_{}_{hash:08x}", dir_char(direction))
}

/// The name of a program known only by its hash: the start of
/// [`HookSpec::name`] (`wl i1a2b3c4d`), what it does not told.
pub fn short_name(direction: Direction, hash: u32) -> String {
    format!("{NAME_PREFIX}{}{hash:08x}", dir_char(direction))
}

/// What a filter in the place of the programs does, by its name: one of
/// ours ([`parse_name`]) or the VLAN filter of an older version
/// (`wl-vlan …`: VLAN rules). `None` for any other name.
pub fn parse_filter_name(name: &str) -> Option<HookName> {
    parse_name(name).or_else(|| {
        super::vlan::parse_name(name).map(|(direction, hash)| HookName {
            direction,
            hash,
            vlan: true,
            split: false,
            dhcp: false,
            mss: None,
            nat: None,
            learn: false,
            breakout: false,
            frag: None,
            whole: false,
        })
    })
}

fn dir_char(direction: Direction) -> char {
    match direction {
        Direction::Ingress => 'i',
        Direction::Egress => 'e',
    }
}

/// FNV-1a, 32 bits.
struct Fnv(u32);

impl Default for Fnv {
    fn default() -> Self {
        Self(0x811c_9dc5)
    }
}

impl Fnv {
    fn u8(&mut self, b: u8) {
        self.0 = (self.0 ^ u32::from(b)).wrapping_mul(0x0100_0193);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trunk_in() -> HookSpec {
        HookSpec {
            vlan: vec![
                (20, TcAction::Drop),
                (30, TcAction::Drop),
                (130, TcAction::Translate(30)),
            ],
            ..HookSpec::new(Direction::Ingress)
        }
    }

    #[test]
    fn names_carry_direction_hash_and_features() {
        let spec = trunk_in();
        let name = spec.name();
        assert_eq!(name, format!("wl i{:08x} vlan=20x,30x,130>30", spec.hash()));
        assert_eq!(spec.tokens(), "vlan=20x,30x,130>30");
        let tunnel = HookSpec {
            frag: Some(1446),
            ..HookSpec::new(Direction::Egress)
        };
        assert_eq!(
            tunnel.name(),
            format!("wl e{:08x} frag=1446", tunnel.hash())
        );
        assert_eq!(tunnel.program_name().len(), 13);
        assert!(tunnel.program_name().starts_with("wl_e_"));
        // On TCX the program tells it (its name in the kernel).
        assert_eq!(
            parse_program_name(&tunnel.program_name()),
            Some((Direction::Egress, tunnel.hash()))
        );
        assert_eq!(parse_program_name("wl_speed"), None);
        assert_eq!(parse_program_name("wl_marker"), None);
        assert_eq!(parse_program_name("wl_x_1a2b3c4d"), None);
        let short = short_name(Direction::Egress, tunnel.hash());
        assert!(tunnel.name().starts_with(&short));
        assert_eq!(parse_name(&short).map(|n| n.hash), Some(tunnel.hash()));
    }

    #[test]
    fn names_are_read_back() {
        let spec = HookSpec {
            frag: Some(1446),
            ..trunk_in()
        };
        let parsed = parse_name(&format!("{}\0", spec.name())).unwrap();
        assert_eq!(
            parsed,
            HookName {
                direction: Direction::Ingress,
                hash: spec.hash(),
                vlan: true,
                split: false,
                dhcp: false,
                mss: None,
                nat: None,
                learn: false,
                breakout: false,
                frag: Some(1446),
                whole: false,
            }
        );
        // Tokens of later versions are skipped.
        let later = parse_name(&format!("wl e{:08x} future=1 frag=1300", 7)).unwrap();
        assert_eq!((later.vlan, later.frag), (false, Some(1300)));
        let tunnel = HookSpec {
            mss: Some(Mss { v4: 1406, v6: 1386 }),
            frag: Some(1446),
            ..HookSpec::new(Direction::Egress)
        };
        assert!(tunnel.name().ends_with(" mss=1406/1386 frag=1446"));
        assert_eq!(
            parse_name(&tunnel.name()).unwrap().mss,
            Some(Mss { v4: 1406, v6: 1386 })
        );
        // Split between the boxes: a token of its own, after the limit.
        let whole = HookSpec {
            whole: true,
            ..tunnel.clone()
        };
        assert!(
            whole.name().ends_with(" frag=1446 whole"),
            "{}",
            whole.name()
        );
        assert_ne!(whole.hash(), tunnel.hash());
        let read = parse_name(&whole.name()).unwrap();
        assert_eq!((read.frag, read.whole), (Some(1446), true));
        assert!(!parse_name(&tunnel.name()).unwrap().whole);
        for other in [
            "wl-vlan i1234abcd 130>30",
            "wl-frag-1446",
            "wl x1234abcd",
            "wl i12",
        ] {
            assert_eq!(parse_name(other), None, "{other}");
        }
        // The VLAN filter of an older version in our place: VLAN rules.
        assert_eq!(
            parse_filter_name("wl-vlan e1234abcd 30>130"),
            Some(HookName {
                direction: Direction::Egress,
                hash: 0x1234_abcd,
                vlan: true,
                split: false,
                dhcp: false,
                mss: None,
                nat: None,
                learn: false,
                breakout: false,
                frag: None,
                whole: false,
            })
        );
        assert_eq!(parse_filter_name(&spec.name()), Some(parsed));
        assert_eq!(parse_filter_name("wl-frag-1446"), None);
    }

    #[test]
    fn the_hash_tells_specs_apart() {
        let a = trunk_in();
        let mut b = trunk_in();
        assert_eq!(a.hash(), b.hash());
        b.vlan[2].1 = TcAction::Translate(31);
        assert_ne!(a.hash(), b.hash());
        let mut c = trunk_in();
        c.direction = Direction::Egress;
        assert_ne!(a.hash(), c.hash());
        let d = HookSpec {
            frag: Some(1446),
            ..trunk_in()
        };
        assert_ne!(a.hash(), d.hash());
        assert!(HookSpec::new(Direction::Egress).is_empty());
        assert!(!d.is_empty());
        // What the name cannot say any more (cut off) still counts: the
        // code differs.
        let many = |last: u16| HookSpec {
            vlan: (1..=300)
                .map(|v| {
                    (
                        v,
                        TcAction::Translate(if v == 300 { last } else { v + 1000 }),
                    )
                })
                .collect(),
            ..HookSpec::new(Direction::Ingress)
        };
        assert_eq!(many(1300).tokens(), many(1301).tokens());
        assert_ne!(many(1300).hash(), many(1301).hash());
    }

    #[test]
    fn the_measuring_of_the_pacer_is_named() {
        let mss = Some(Mss { v4: 1406, v6: 1386 });
        for (direction, nat, tokens, says) in [
            (
                Direction::Egress,
                Some(51822),
                "mss=1406/1386 pace nat=51822",
                "the TCP data into the tunnel is measured for its pacer",
            ),
            (
                Direction::Ingress,
                None,
                "mss=1406/1386 win",
                "the TCP ACKs from the tunnel are measured for its pacer",
            ),
        ] {
            let without = HookSpec {
                mss,
                nat,
                ..HookSpec::new(direction)
            };
            let with = HookSpec {
                pacer: true,
                ..without.clone()
            };
            assert_eq!(with.tokens(), tokens);
            assert!(with.describe().contains(says), "{}", with.describe());
            assert_ne!(with.hash(), without.hash());
            assert_eq!(
                parse_name(&with.name()),
                parse_name(&without.name()).map(|n| HookName {
                    hash: with.hash(),
                    ..n
                })
            );
            assert!(!HookSpec::measuring(direction).is_empty());
        }
    }

    #[test]
    fn long_names_are_cut_off() {
        let spec = HookSpec {
            vlan: (1..=300)
                .map(|v| (v, TcAction::Translate(v + 1000)))
                .collect(),
            frag: Some(1446),
            ..HookSpec::new(Direction::Egress)
        };
        let name = spec.name();
        assert!(name.len() <= NAME_MAX, "{}", name.len());
        assert_eq!(parse_name(&name).unwrap().hash, spec.hash());
        assert!(name.contains("vlan=1>1001,2>1002"));
        // The VLAN rules leave room for the other tokens.
        let both = HookSpec {
            dhcp: vec![DhcpFrom {
                port: "ens20".into(),
                ifindex: 7,
                vid: 30,
            }],
            ..spec.clone()
        };
        let name = both.name();
        assert!(name.len() <= NAME_MAX, "{}", name.len());
        assert!(name.ends_with(" dhcp=ens20.30 frag=1446"), "{name}");
        assert!(parse_name(&name).unwrap().dhcp);
    }

    #[test]
    fn the_log_says_what_the_program_does() {
        let spec = HookSpec {
            frag: Some(1446),
            ..HookSpec::new(Direction::Egress)
        };
        assert_eq!(
            spec.describe(),
            "IPv4 packets larger than 1446 bytes are split by this box"
        );
        assert!(
            trunk_in()
                .describe()
                .contains("translate mapped VLAN 130 to source VLAN 30")
        );
    }
}
