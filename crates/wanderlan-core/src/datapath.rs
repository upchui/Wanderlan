//! What the BPF program of each interface and direction does
//! ([`crate::sys::hook`]): derived from the desired state, for the links
//! there are.
//!
//! * A trunk port with VLAN mappings: its rules per direction
//!   ([`crate::sys::vlan`]).
//! * The other ports of the bridge of a trunk port whose DHCP requests ask
//!   for broadcast replies ([`Desired::dhcp`]): the trunk ports and tunnels
//!   there set the broadcast flag of those requests as they leave
//!   ([`crate::sys::dhcp`]). Not the breakout ports: they carry their VLAN
//!   untagged, and only copies that leave tagged ask (as with nftables).
//! * Every tunnel with an MSS: clamping TCP SYNs both ways, to the MSS of
//!   the rules of [`Desired::mss`] ([`crate::sys::mss`]).
//! * A tunnel towards a peer whose path loses fragments: splitting packets
//!   on its egress ([`crate::sys::frag`]), those whose checksum is still to
//!   be computed and UDP GSO packets through the detour of the daemon first
//!   where it is in place ([`Actual::detour`], [`crate::sys::detour`]).
//! * Every tunnel where a VLAN has a limit of its broadcasts (`storm`,
//!   [`TunnelSpec::storm`]): on its egress ([`crate::sys::storm`]).
//! * Every tunnel with a shaper where VLANs have a class
//!   ([`TunnelSpec::priority`]): on its egress, the priority of every frame
//!   ([`crate::sys::prio`]).
//! * The tunnels of a group of the split horizon ([`Desired::split`]): on
//!   its egress, each drops the VLANs of the group that came in through
//!   another tunnel of it ([`crate::sys::split`]).
//! * A tunnel through NAT (in [`Desired::learn`]): on its egress, its
//!   packets leave from the tunnel port ([`crate::sys::nat`]).
//! * On a site with clients behind NAT ([`Desired::learn`]), every uplink
//!   ([`uplinks`]): on its ingress, the keepalives of the clients tell where
//!   they are ([`crate::sys::learn`]).
//! * Where RPS may be on for the tunnel interfaces (`rps_tunnel`,
//!   [`TunnelSpec::rps`]), every uplink: on its ingress, the tunnel packets
//!   lose their flow hash ([`crate::sys::rehash`]).
//! * On a box with tunnels, every uplink: on its ingress, the ECN of the
//!   tunnel packets reaches their tagged inner frames
//!   ([`crate::sys::ecn`]).
//! * The local breakouts ([`Desired::breakout`], [`breakout_of`]), as the
//!   table `bridge wanderlan-breakout` of 1.1.x did it: the trunk ports and
//!   tunnels of a segment with a breakout learn the IPv6 routers of its
//!   VLANs as frames come in; a trunk port sends what leaves the network to
//!   the router of its VLAN ([`routable`]); the trunk ports, tunnels and
//!   breakout ports drop what must not reach a router or come from one as
//!   frames leave.
//! * Every trunk port and tunnel, where the daemon asks for it
//!   ([`Desired::learn_devices`]): on its ingress, the IP addresses and DHCP
//!   names of the devices are learned for the MAC table
//!   ([`crate::sys::neigh`]); untagged frames of a trunk port in its PVID.
//!   The same block compares the spanning tree messages of the switches
//!   ([`Desired::spanning_tree`], [`crate::sys::spantree`]).
//! * Every trunk port with an untagged VLAN, while the bridge hands untagged
//!   frames to netfilter ([`Actual::bridge_netfilter`]): on its ingress,
//!   untagged fragments get the tag of that VLAN
//!   ([`crate::sys::hook::HookSpec::tag_fragments`]).
//!
//! An interface and direction with nothing to do gets no program. Where the
//! kernel runs no BPF programs of wanderlan, nothing gets one. Every program
//! counts its rare ways ([`crate::sys::hook::HookSpec::count`]). The program
//! of a tunnel with the split horizon that the kernel refused gets only
//! that, and the drops of the breakouts ([`reduced`]): without the split
//! horizon a loop could form, the rest it can do without. A program the
//! kernel refused with the learning of the devices loses that first.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use crate::breakout::is_breakout_name;
use crate::config::SpanningTree;
use crate::desired::{Desired, TrunkSpec, TunnelSpec};

/// True for a trunk port that carries tagged VLANs beside an untagged one:
/// its program drops what the bridge would forward out untagged with a
/// VLAN tag inside ([`crate::sys::vlan::emit_hops`]).
pub fn guards_hops(trunk: &TrunkSpec) -> bool {
    trunk.vlans.values().any(|f| f.untagged) && trunk.vlans.values().any(|f| !f.untagged)
}
use crate::reconcile::{Actual, is_owned};
use crate::sys::bpf::Access;
use crate::sys::breakout::{BreakoutSpec, keep_ranges};
use crate::sys::hook::{
    BreakoutHook, BreakoutVlan, Claims, DhcpFrom, Divert, HookSpec, LanePeer, LaneServe, LaneWire,
    Learn, Mss, Neigh, SplitFrom, Steer, SteerPeer, ToPort, TunnelPackets, UplinkLanes,
};
use crate::sys::nft::{MssRule, PortDir};
use crate::sys::nft_ip::FixedRule;
use crate::sys::tc::Direction;
use crate::sys::{ARPHRD_ETHER, ARPHRD_LOOPBACK, LinkKind, LinkState, VlanFlags, spantree, vlan};
use crate::topology::is_tunnel_name;

/// The programs the desired state asks for, by interface and direction;
/// only for interfaces that exist, never an empty one.
pub fn hooks(desired: &Desired, actual: &Actual) -> BTreeMap<(String, Direction), HookSpec> {
    let mut out = hooks_of(desired, actual);
    for spec in out.values_mut() {
        // The compression of the WireGuard devices comes second to all
        // else of their programs: without it their packets leave as they
        // are, and the box does not say it decodes ([`decodes`]).
        if spec.compress.is_some() && actual.hooks_refused.contains_key(&spec.hash()) {
            spec.compress = None;
        }
        // (The hold of the ACKs is left out already where the kernel
        // refused it, [`hooks_of`].) The lanes come second to everything
        // else of a program: without them the tunnels run on lane 0, whose
        // health shows it; the pacer's blocks then count every connection
        // on lane 0.
        if (spec.steer.is_some() || spec.lanes.is_some() || spec.pacer_lanes.is_some())
            && actual.hooks_refused.contains_key(&spec.hash())
        {
            spec.steer = None;
            spec.lanes = None;
            spec.pacer_lanes = None;
        }
        // (A refused resequencing that only clears: none at all.)
        if spec.reseq.is_some() && actual.hooks_refused.contains_key(&spec.hash()) {
            spec.reseq = None;
        }
        if without_pace(spec, actual) {
            spec.pacer = false;
            spec.pacer_lanes = None;
            spec.pacer_hold = None;
        }
        if without_neigh(spec, actual) {
            spec.neigh = None;
        }
        if let Some(less) = reduced(spec, actual) {
            *spec = less;
        }
        // The variant: direct where the daemon decided so, unless the
        // kernel refused that of this spec (then the helper one is in
        // place).
        if actual.access == Access::Direct {
            let direct = HookSpec {
                access: Access::Direct,
                ..spec.clone()
            };
            if !actual.direct_refused.contains(&direct.hash()) {
                *spec = direct;
            }
        }
    }
    out.retain(|_, spec| !spec.is_empty());
    out
}

/// What of the WireGuard lanes the programs carry as [`hooks`] gives them
/// for `actual` (after a reconcile: what is in place).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LanesApplied {
    /// Whether a tunnel had lanes, so that the kernel and the uplinks
    /// judged their programs: else [`Self::refused`] says nothing of them
    /// (no tunnel has lanes, as where the box offers one for a refusal).
    pub judged: bool,
    /// Why the lanes cannot run on this box, where judged. The box then
    /// offers one lane: the other end would send into lanes nothing here
    /// takes.
    pub refused: Option<LanesRefused>,
    /// At the lane client, by (peer, lane): the lanes whose mark is on the
    /// uplinks. Only these lane peers get their endpoint: a handshake
    /// before it would go out unmarked to the lane's own port.
    pub marked: BTreeSet<(crate::identity::SiteId, u8)>,
    /// The tunnels (by interface) whose pacer's programs know their lanes.
    pub pacer: BTreeSet<String>,
}

/// Why the WireGuard lanes cannot run on this box
/// ([`LanesApplied::refused`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LanesRefused {
    /// The kernel refused a program with their blocks (it runs without
    /// them), with why: it refuses that program for as long as the daemon
    /// runs ([`Actual::hooks_refused`]).
    Kernel(String),
    /// No uplink of the box takes their programs.
    NoUplink,
}

impl std::fmt::Display for LanesRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Kernel(why) => write!(f, "the kernel refuses the programs of the lanes ({why})"),
            Self::NoUplink => f.write_str("no uplink of the box takes the programs of the lanes"),
        }
    }
}

/// [`LanesApplied`] of `desired` with the system as `actual` reads it.
pub fn lanes_applied(desired: &Desired, actual: &Actual) -> LanesApplied {
    let mut out = LanesApplied::default();
    let tunnels: Vec<&crate::desired::LaneTunnelSpec> = desired
        .wireguard
        .iter()
        .flat_map(|w| &w.lane_tunnels)
        .collect();
    if tunnels.is_empty() {
        return out;
    }
    out.judged = true;
    let all = hooks_of(desired, actual);
    // (A program the kernel refused with the compression is tried without
    // it first: only that one says something of the lanes.)
    out.refused = all
        .values()
        .filter(|s| s.steer.is_some() || s.lanes.is_some() || s.pacer_lanes.is_some())
        .find_map(|s| {
            let without = crate::sys::hook::HookSpec {
                compress: None,
                ..s.clone()
            };
            actual.hooks_refused.get(&without.hash())
        })
        .map(|why| LanesRefused::Kernel(why.clone()));
    if out.refused.is_none() && uplinks(desired, actual).is_empty() {
        out.refused = Some(LanesRefused::NoUplink);
    }
    for ((name, _), spec) in hooks(desired, actual) {
        if spec.pacer_lanes.is_some() {
            out.pacer.insert(name);
        }
        let Some(up) = &spec.lanes else {
            continue;
        };
        for p in &up.peers {
            let Some(t) = tunnels.iter().find(|t| {
                t.server
                    .is_some_and(|s| s.ip() == p.server && s.port() == p.port)
            }) else {
                continue;
            };
            out.marked.extend(p.lanes.iter().map(|w| (t.peer, w.lane)));
        }
    }
    out
}

/// True if the kernel refused the program of `spec` (the helper variant)
/// with the blocks of the pacer ([`pace_refused`]): it is loaded without
/// them, before anything else of it is left out.
fn without_pace(spec: &HookSpec, actual: &Actual) -> bool {
    spec.pacer && pace_refused(spec, actual).is_some()
}

/// Why the kernel refused the program of `spec` (the helper variant, with
/// the blocks of the pacer; [`Actual::hooks_refused`]): that program, or
/// the blocks alone in its direction ([`HookSpec::measuring`]; also where
/// there are no maps for them), which it then refuses in every program.
fn pace_refused<'a>(spec: &HookSpec, actual: &'a Actual) -> Option<&'a String> {
    let refused = &actual.hooks_refused;
    refused
        .get(&spec.hash())
        .or_else(|| refused.get(&HookSpec::measuring(spec.direction).hash()))
}

/// True if the kernel refused the program of `spec` (the helper variant)
/// that learns the devices ([`Actual::hooks_refused`]): it is loaded
/// without that.
fn without_neigh(spec: &HookSpec, actual: &Actual) -> bool {
    spec.neigh.is_some() && actual.hooks_refused.contains_key(&spec.hash())
}

/// The program of a tunnel with the split horizon (`spec`, the helper
/// variant) whose program the kernel refused ([`Actual::hooks_refused`]),
/// reduced to the split horizon, the drops of the breakouts and the hash
/// of the flows ([`crate::sys::flowhash`]): no MSS clamping, splitting of
/// packets, DHCP rewrite, classes of the VLANs (its cake has one tin then)
/// or limit of the broadcasts there. `None` for any other, and where there
/// is nothing to leave out.
fn reduced(spec: &HookSpec, actual: &Actual) -> Option<HookSpec> {
    if spec.split.is_empty() || !actual.hooks_refused.contains_key(&spec.hash()) {
        return None;
    }
    let less = HookSpec {
        split: spec.split.clone(),
        breakout: spec.breakout.clone(),
        flow_hash: spec.flow_hash,
        count: spec.count,
        ..HookSpec::new(spec.direction)
    };
    (less != *spec).then_some(less)
}

/// What the status and the log say of the programs of the tunnels that are
/// reduced to their split horizon ([`reduced`]), and of those that run
/// without the learning of the devices ([`without_neigh`]), one line each.
pub fn reduced_notes(desired: &Desired, actual: &Actual) -> Vec<String> {
    let all: BTreeMap<(String, Direction), HookSpec> = hooks_of(desired, actual)
        .into_iter()
        .map(|(key, mut spec)| {
            if without_pace(&spec, actual) {
                spec.pacer = false;
                spec.pacer_lanes = None;
                spec.pacer_hold = None;
            }
            (key, spec)
        })
        .collect();
    let mut out: Vec<String> = all
        .iter()
        .filter(|(_, spec)| without_neigh(spec, actual))
        .map(|((name, direction), _)| {
            format!(
                "The program for the {} frames of {name} was refused by the kernel with the learning of the devices; it runs without it (no IP addresses or names from there in the MAC table)",
                direction.frames()
            )
        })
        .collect();
    let all = all.into_iter().map(|(key, mut spec)| {
        if without_neigh(&spec, actual) {
            spec.neigh = None;
        }
        (key, spec)
    });
    out.extend(all
        .filter(|(_, spec)| reduced(spec, actual).is_some())
        .map(|((name, _), spec)| {
            let peer = desired
                .tunnels
                .iter()
                .find(|t| t.name == name)
                .map_or(String::new(), |t| format!(" to {}", t.peer_name));
            let mut without = "no MSS clamping, splitting or DHCP rewrite on it".to_string();
            if !spec.prio.is_empty() {
                without.push_str("; no classes of the VLANs, its shaper has one tin");
            }
            if spec.storm.is_some() {
                without.push_str("; no limit of the broadcasts");
            }
            format!(
                "The program of the tunnel{peer} ({name}) was refused by the kernel; only its split horizon is loaded ({without})"
            )
        }));
    out
}

/// Why the programs of a tunnel measure nothing for the pacer, by the name
/// of its interface ([`crate::sys::pacer::set_missing`]): this kernel runs
/// no programs of wanderlan, there are no maps for the measuring
/// ([`crate::sys::pacer::NO_MAPS`]), or the kernel refused the program of
/// the tunnel with it (the reason of the first refused, outgoing before
/// incoming; [`without_pace`]).
pub fn pacer_notes(desired: &Desired, actual: &Actual) -> BTreeMap<String, String> {
    let tunnels = desired
        .tunnels
        .iter()
        .filter(|t| actual.links.contains_key(&t.name));
    if let Some(why) = &actual.bpf_unavailable {
        return tunnels
            .map(|t| {
                (
                    t.name.clone(),
                    format!("no BPF programs on this kernel: {why}"),
                )
            })
            .collect();
    }
    let all = hooks_of(desired, actual);
    let mut out = BTreeMap::new();
    for direction in [Direction::Egress, Direction::Ingress] {
        for ((name, _), spec) in all.iter().filter(|((_, d), _)| *d == direction) {
            if !spec.pacer || out.contains_key(name) {
                continue;
            }
            let Some(why) = pace_refused(spec, actual) else {
                continue;
            };
            let note = if why.starts_with(crate::sys::pacer::NO_MAPS) {
                why.clone()
            } else {
                let why = why.strip_prefix("load the BPF program: ").unwrap_or(why);
                format!(
                    "the kernel refused the program of {name} with the measuring of the pacer ({why}); it runs without it"
                )
            };
            out.insert(name.clone(), note);
        }
    }
    out
}

/// [`hooks`] in the helper variant, with the hold of the ACKs (an
/// experiment, [`Actual::ack_hold`]) only where the kernel took the
/// program with it: it comes second to everything else, so a refused one
/// is the program without it (and [`lanes_applied`], [`pacer_notes`] and
/// [`reduced_notes`] see it so, and blame neither the lanes nor the
/// measuring for it). The same for the resequencing of striped lanes
/// (another experiment, [`Actual::lane_reseq`]): a steering the kernel
/// refused with the stamps steers without them, a receive it refused with
/// the hold only clears the stamps.
fn hooks_of(desired: &Desired, actual: &Actual) -> BTreeMap<(String, Direction), HookSpec> {
    let mut out = specs_of(desired, actual);
    headers_whole_or_none(desired, actual, &mut out);
    for spec in out.values_mut() {
        // The lane relay's blocks go first where the kernel refused a
        // program (the tunnel runs as before without them, unsplit).
        if spec.relay.is_some() && actual.hooks_refused.contains_key(&spec.hash()) {
            spec.relay = None;
        }
        if spec.pacer_hold.is_some() && actual.hooks_refused.contains_key(&spec.hash()) {
            spec.pacer_hold = None;
        }
        // (The WireGuard devices without the bundling: the kernel
        // fragments, the route keeps its MTU.)
        if spec.bundle.is_some() && actual.hooks_refused.contains_key(&spec.hash()) {
            spec.bundle = None;
        }
        // (The send limit after the bundling and before the compression:
        // without it the tunnel runs unlimited, and the status says so.)
        if spec.limit.is_some() && actual.hooks_refused.contains_key(&spec.hash()) {
            spec.limit = None;
        }
        if spec.cut_later && actual.hooks_refused.contains_key(&spec.hash()) {
            spec.cut_later = false;
        }
        // (The split without the detour: as before.)
        if spec.detour.is_some() && actual.hooks_refused.contains_key(&spec.hash()) {
            spec.detour = None;
        }
        if spec.steer.as_ref().is_some_and(|s| s.stamp)
            && actual.hooks_refused.contains_key(&spec.hash())
            && let Some(steer) = &mut spec.steer
        {
            steer.stamp = false;
        }
        if spec.reseq.is_some_and(|r| r.hold.is_some())
            && actual.hooks_refused.contains_key(&spec.hash())
            && let Some(r) = &mut spec.reseq
        {
            r.hold = None;
        }
    }
    out
}

/// The lane relay's interception ([`Actual::relay`]): the tunnels with
/// lanes to the peers that answered its hello split the new connections of
/// the devices of their bridge's trunk ports (B1, outgoing) and let the
/// relay's replies pass (B2, incoming).
fn relay_of(desired: &Desired, actual: &Actual, out: &mut BTreeMap<(String, Direction), HookSpec>) {
    use crate::sys::relay_hook::{RelayDivert, RelayHook};
    let Some(peers) = &actual.relay else {
        return;
    };
    let lane_tunnels = desired
        .wireguard
        .iter()
        .flat_map(|w| w.lane_tunnels.iter())
        .filter(|lt| peers.contains(&lt.inner));
    for lt in lane_tunnels {
        let Some(tunnel) = desired
            .tunnels
            .iter()
            .find(|t| t.name == lt.tunnel && actual.links.contains_key(&t.name))
        else {
            continue;
        };
        let Some(net) = actual.links.get(&tunnel.bridge).map(|l| l.index) else {
            continue;
        };
        let mut trunks: Vec<u32> = desired
            .trunks
            .iter()
            .filter(|t| t.bridge == tunnel.bridge)
            .filter_map(|t| actual.links.get(&t.name).map(|l| l.index))
            .collect();
        trunks.sort_unstable();
        trunks.dedup();
        let divert = RelayDivert {
            net,
            peer: lt.inner,
            trunks,
            ports: crate::relay::taken_ports(),
        };
        out.entry((tunnel.name.clone(), Direction::Egress))
            .or_insert_with(|| HookSpec::new(Direction::Egress))
            .relay = Some(RelayHook::Divert(divert));
        out.entry((tunnel.name.clone(), Direction::Ingress))
            .or_insert_with(|| HookSpec::new(Direction::Ingress))
            .relay = Some(RelayHook::Skip);
    }
}

/// The packets of the lane relay's legs without the MPTCP option
/// ([`Actual::headers`], [`crate::sys::headers`]): on the WireGuard device of
/// the network and on each of its lane devices, both ways, for the peers
/// with lanes that take them.
fn headers_of(
    desired: &Desired,
    actual: &Actual,
    out: &mut BTreeMap<(String, Direction), HookSpec>,
) {
    for wg in &desired.wireguard {
        let peers: Vec<(std::net::Ipv4Addr, u8)> = header_peers(wg, actual);
        if peers.is_empty() {
            continue;
        }
        for name in wg_devices(wg, actual) {
            for direction in [Direction::Ingress, Direction::Egress] {
                out.entry((name.to_string(), direction))
                    .or_insert_with(|| HookSpec::new(direction))
                    .headers = Some(crate::sys::hook::Headers {
                    l3: true,
                    own: wg.address,
                    peers: peers.clone(),
                });
            }
        }
    }
}

/// The peers of [`Actual::headers`] that `wg` has lanes to.
fn header_peers(wg: &crate::desired::WgSpec, actual: &Actual) -> Vec<(std::net::Ipv4Addr, u8)> {
    wg.lane_tunnels
        .iter()
        .filter_map(|t| Some((t.inner, *actual.headers.get(&t.inner)?)))
        .collect()
}

/// Why the kernel refused a program of `specs` (those of [`specs_of`]) for
/// the packets of the legs on a device of `wg`.
fn headers_refused_on<'a>(
    wg: &crate::desired::WgSpec,
    actual: &'a Actual,
    specs: &BTreeMap<(String, Direction), HookSpec>,
) -> Option<&'a String> {
    wg_devices(wg, actual)
        .flat_map(|name| [Direction::Ingress, Direction::Egress].map(|d| (name.to_string(), d)))
        .filter_map(|key| specs.get(&key))
        .filter(|s| s.headers.is_some())
        .find_map(|s| actual.hooks_refused.get(&s.hash()))
}

/// Where the kernel refused one program for the packets of the legs, no
/// device of that network gets any: a box that cannot restore them
/// everywhere must not say that it does (the stamps are the other
/// direction's).
fn headers_whole_or_none(
    desired: &Desired,
    actual: &Actual,
    out: &mut BTreeMap<(String, Direction), HookSpec>,
) {
    for wg in &desired.wireguard {
        if headers_refused_on(wg, actual, out).is_none() {
            continue;
        }
        for name in wg_devices(wg, actual) {
            for direction in [Direction::Ingress, Direction::Egress] {
                if let Some(spec) = out.get_mut(&(name.to_string(), direction)) {
                    spec.headers = None;
                }
            }
        }
    }
}

/// Why the packets of the legs keep the MPTCP option on this box though the
/// peers take them without: the kernel refused a program
/// ([`crate::sys::headers::set_refused`]). `None`: it did not.
pub fn headers_refused(desired: &Desired, actual: &Actual) -> Option<String> {
    if actual.headers.is_empty() || actual.bpf_unavailable.is_some() {
        return None;
    }
    let specs = specs_of(desired, actual);
    desired
        .wireguard
        .iter()
        .find_map(|wg| headers_refused_on(wg, actual, &specs))
        .cloned()
}

/// The WireGuard devices of `desired` with the ranges of the peers whose
/// legs go without the MPTCP option ([`crate::sys::WgPeerSet::range`]): on
/// each of their devices, only where the programs are wanted on all of
/// them.
pub(crate) fn with_ranges<'a>(
    desired: &'a Desired,
    actual: &Actual,
) -> std::borrow::Cow<'a, [crate::desired::WgSpec]> {
    if actual.headers.is_empty() || actual.bpf_unavailable.is_some() {
        return std::borrow::Cow::Borrowed(&desired.wireguard);
    }
    let specs = specs_of(desired, actual);
    let mut all = desired.wireguard.clone();
    for wg in &mut all {
        if headers_refused_on(wg, actual, &specs).is_some() {
            continue;
        }
        let ranges: BTreeMap<std::net::Ipv4Addr, u8> =
            header_peers(wg, actual).into_iter().collect();
        let lanes = wg.lanes.iter_mut().flat_map(|l| &mut l.peers);
        for p in wg.peers.iter_mut().chain(lanes) {
            p.set.range = ranges.get(&p.set.inner).copied();
        }
    }
    std::borrow::Cow::Owned(all)
}

/// The peers for whom everything of the packets without the MPTCP option is
/// in the kernel ([`crate::sys::headers::set_in_place`]): the programs both
/// ways on every WireGuard device of the network, the range on each that has
/// the peer. `actual` is a state in which the reconcile had nothing left to
/// do.
pub fn headers_in_place(desired: &Desired, actual: &Actual) -> BTreeSet<std::net::Ipv4Addr> {
    let mut out = BTreeSet::new();
    if actual.headers.is_empty() || actual.bpf_unavailable.is_some() {
        return out;
    }
    let want = hooks(desired, actual);
    let placed = |name: &str, direction: Direction| {
        want.get(&(name.to_string(), direction)).is_some_and(|s| {
            s.headers.is_some() && Some(s.hash()) == in_kernel(actual, name, direction)
        })
    };
    for wg in with_ranges(desired, actual).iter() {
        let devices = || {
            std::iter::once((&wg.name, &wg.peers))
                .chain(wg.lanes.iter().map(|l| (&l.name, &l.peers)))
        };
        if !devices()
            .all(|(name, _)| placed(name, Direction::Ingress) && placed(name, Direction::Egress))
        {
            continue;
        }
        out.extend(
            header_peers(wg, actual)
                .into_iter()
                .map(|(p, _)| p)
                .filter(|inner| {
                    devices().all(|(name, peers)| {
                        peers.iter().filter(|p| p.set.inner == *inner).all(|p| {
                            p.set.range.is_some()
                                && actual
                                    .wireguard
                                    .get(name)
                                    .and_then(|d| d.peer(&p.set.public_key))
                                    .is_some_and(|have| crate::reconcile::allows(have, &p.set))
                        })
                    })
                }),
        );
    }
    out
}

/// The hash of the program in place on the interface `name`.
fn in_kernel(actual: &Actual, name: &str, direction: Direction) -> Option<u32> {
    let link = actual.links.get(name)?;
    let tc = actual.tc.get(&link.index)?;
    let have = if actual.tcx {
        tc.tcx.get(&direction)
    } else {
        tc.hooks.get(&direction)
    };
    have.and_then(|h| h.hash)
}

/// The peers whose tunnels carry the lane relay's blocks as the kernel
/// took them ([`crate::relay::set_attached`]): of those with its blocks
/// ([`Actual::relay`]), the ones whose tunnel has, both ways, the program
/// [`hooks`] asks for in place, and that program still with the relay's
/// block (a refused one loses it, [`hooks_of`]). `actual` is a state in
/// which the reconcile had nothing left to do.
pub fn relay_attached(desired: &Desired, actual: &Actual) -> BTreeSet<std::net::Ipv4Addr> {
    let Some(peers) = &actual.relay else {
        return BTreeSet::new();
    };
    let want = hooks(desired, actual);
    let in_place = |name: &str, direction: Direction| {
        let Some(spec) = want.get(&(name.to_string(), direction)) else {
            return false;
        };
        spec.relay.is_some() && in_kernel(actual, name, direction) == Some(spec.hash())
    };
    desired
        .wireguard
        .iter()
        .flat_map(|w| w.lane_tunnels.iter())
        .filter(|lt| peers.contains(&lt.inner))
        .filter(|lt| {
            in_place(&lt.tunnel, Direction::Egress) && in_place(&lt.tunnel, Direction::Ingress)
        })
        .map(|lt| lt.inner)
        .collect()
}

/// The specs of [`hooks_of`] as the desired state asks for them.
fn specs_of(desired: &Desired, actual: &Actual) -> BTreeMap<(String, Direction), HookSpec> {
    let mut out: BTreeMap<(String, Direction), HookSpec> = BTreeMap::new();
    if actual.bpf_unavailable.is_some() {
        return out;
    }
    for trunk in desired
        .trunks
        .iter()
        .filter(|t| actual.links.contains_key(&t.name))
    {
        for direction in [Direction::Ingress, Direction::Egress] {
            let rules = vlan::rules_of(direction, &trunk.tc);
            if !rules.is_empty() {
                out.entry((trunk.name.clone(), direction))
                    .or_insert_with(|| HookSpec::new(direction))
                    .vlan = rules;
            }
        }
        if guards_hops(trunk) {
            out.entry((trunk.name.clone(), Direction::Egress))
                .or_insert_with(|| HookSpec::new(Direction::Egress))
                .hops = true;
        }
    }
    for tunnel in desired
        .tunnels
        .iter()
        .filter(|t| actual.links.contains_key(&t.name))
    {
        for (direction, dir) in [
            (Direction::Ingress, PortDir::In),
            (Direction::Egress, PortDir::Out),
        ] {
            if let Some(mss) = mss_of(&desired.mss, &tunnel.name, dir) {
                out.entry((tunnel.name.clone(), direction))
                    .or_insert_with(|| HookSpec::new(direction))
                    .mss = Some(mss);
            }
        }
        if let Some(limit) = desired.frag.get(&tunnel.name) {
            let spec = out
                .entry((tunnel.name.clone(), Direction::Egress))
                .or_insert_with(|| HookSpec::new(Direction::Egress));
            spec.frag = Some(*limit);
            // Split between the boxes, where the peer takes that.
            spec.whole = desired.whole.contains(&tunnel.name);
            // Through the detour of the daemon where it is in place.
            spec.detour = actual.detour;
            // Cut on the WireGuard device.
            spec.cut_later = spec.whole
                && actual.detour.is_some()
                && actual.bundle.is_some()
                && desired.bundled.contains(&tunnel.name);
        }
        if let Some(storm) = &tunnel.storm {
            out.entry((tunnel.name.clone(), Direction::Egress))
                .or_insert_with(|| HookSpec::new(Direction::Egress))
                .storm = Some(storm.clone());
        }
        if !tunnel.priority.is_empty() {
            out.entry((tunnel.name.clone(), Direction::Egress))
                .or_insert_with(|| HookSpec::new(Direction::Egress))
                .prio
                .clone_from(&tunnel.priority);
        }
        // The measuring of the pacer, of every tunnel, both ways (with the
        // hold of the ACKs where the daemon turned it on, an experiment).
        for direction in [Direction::Ingress, Direction::Egress] {
            let spec = out
                .entry((tunnel.name.clone(), direction))
                .or_insert_with(|| HookSpec::new(direction));
            spec.pacer = true;
            spec.pacer_hold = actual.ack_hold;
        }
        // The hash of its flow for every frame, before its tag goes in.
        out.entry((tunnel.name.clone(), Direction::Egress))
            .or_insert_with(|| HookSpec::new(Direction::Egress))
            .flow_hash = true;
        let through_nat = FixedRule {
            port: tunnel.params.port,
            vni: tunnel.params.vni,
        };
        if desired.learn.fixed.contains(&through_nat) {
            out.entry((tunnel.name.clone(), Direction::Egress))
                .or_insert_with(|| HookSpec::new(Direction::Egress))
                .nat = Some(through_nat.port);
        }
    }
    relay_of(desired, actual, &mut out);
    // Where the tunnel packets of the clients behind NAT come in.
    let v6 = transport_v6(desired);
    let ports = desired.learn.ports();
    if !ports.is_empty() {
        for link in uplinks(desired, actual) {
            out.entry((link.name.clone(), Direction::Ingress))
                .or_insert_with(|| HookSpec::new(Direction::Ingress))
                .learn = Some(Learn {
                l3: link.link_type != ARPHRD_ETHER,
                v6,
                ports: ports.clone(),
            });
        }
    }
    // RPS on the tunnel interfaces: the tunnel packets come in without the
    // hash of their outer flow.
    let rehash = rehash_ports(desired);
    if !rehash.is_empty() {
        for link in uplinks(desired, actual) {
            out.entry((link.name.clone(), Direction::Ingress))
                .or_insert_with(|| HookSpec::new(Direction::Ingress))
                .rehash = Some(TunnelPackets {
                l3: link.link_type != ARPHRD_ETHER,
                v6,
                ports: rehash.clone(),
            });
        }
    }
    // The ECN of the tunnel packets into their tagged frames (every frame
    // through a tunnel has a tag).
    let ecn = tunnel_ports(desired);
    if !ecn.is_empty() {
        for link in uplinks(desired, actual) {
            out.entry((link.name.clone(), Direction::Ingress))
                .or_insert_with(|| HookSpec::new(Direction::Ingress))
                .ecn = Some(TunnelPackets {
                l3: link.link_type != ARPHRD_ETHER,
                v6,
                ports: ecn.clone(),
            });
        }
    }
    lanes_of(desired, actual, &mut out);
    pacer_lanes_of(desired, actual, &mut out);
    compress_of(desired, actual, &mut out);
    headers_of(desired, actual, &mut out);
    bundle_of(desired, actual, &mut out);
    limits_of(desired, actual, &mut out);
    // The DHCP requests of a trunk ask for broadcast replies as they leave
    // through the other ports of its bridge: each copy with the tag the
    // bridge gave it for its port, as the nftables rule of older versions
    // saw them (in the forward hook).
    for rule in &desired.dhcp {
        let Some(trunk) = desired.trunks.iter().find(|t| t.name == rule.port) else {
            continue;
        };
        let Some(link) = actual.links.get(&trunk.name) else {
            continue;
        };
        let from = DhcpFrom {
            port: trunk.name.clone(),
            ifindex: link.index,
            vid: rule.vid,
        };
        for port in ports_of(desired, &trunk.bridge) {
            if port != trunk.name && actual.links.contains_key(port) {
                out.entry((port.to_string(), Direction::Egress))
                    .or_insert_with(|| HookSpec::new(Direction::Egress))
                    .dhcp
                    .push(from.clone());
            }
        }
    }
    for spec in out.values_mut() {
        spec.dhcp.sort();
    }
    // The split horizon of a site that passes VLANs on between server
    // tunnels: each tunnel does not pass on the VLANs of its groups that came
    // in through another tunnel of them, as the nftables rules of older
    // versions did (`iifname {ports} oifname {ports} vlan id {vlans} drop`),
    // on its way out.
    for (tunnel, split) in split_of(desired, actual) {
        out.entry((tunnel, Direction::Egress))
            .or_insert_with(|| HookSpec::new(Direction::Egress))
            .split = split;
    }
    for ((name, direction), part) in breakout_of(desired, actual) {
        out.entry((name, direction))
            .or_insert_with(|| HookSpec::new(direction))
            .breakout = part;
    }
    // The devices are learned as their frames come in, through a trunk port
    // (untagged ones in its PVID) or a tunnel (every frame tagged).
    let trunks: Vec<(&str, &str, Option<u16>)> = desired
        .trunks
        .iter()
        .map(|t| {
            let pvid = t.vlans.iter().find(|(_, f)| f.pvid).map(|(vid, _)| *vid);
            (t.name.as_str(), t.bridge.as_str(), pvid)
        })
        .collect();
    let ports = trunks
        .iter()
        .map(|(name, bridge, pvid)| (*name, *bridge, true, *pvid));
    let tunnels = desired
        .tunnels
        .iter()
        .map(|t| (t.name.as_str(), t.bridge.as_str(), false, None));
    for (name, bridge, trunk, untagged_vid) in ports.chain(tunnels) {
        // (The spanning tree messages of the switches, compared per bridge.)
        let claims = (desired.spanning_tree == SpanningTree::Auto).then(|| Claims {
            bridge: spantree::bridge_id(bridge),
            trunk,
        });
        if desired.learn_devices && actual.links.contains_key(name) {
            out.entry((name.to_string(), Direction::Ingress))
                .or_insert_with(|| HookSpec::new(Direction::Ingress))
                .neigh = Some(Neigh {
                untagged_vid,
                claims,
            });
        }
    }
    // The untagged fragments of the devices get their tag before the bridge
    // hands them to netfilter, where it does: put together there, they are
    // too large for every tunnel. (The other untagged frames of a trunk go
    // that way as before.)
    if actual.bridge_netfilter {
        for (name, _, pvid) in trunks {
            if pvid.is_some() && actual.links.contains_key(name) {
                out.entry((name.to_string(), Direction::Ingress))
                    .or_insert_with(|| HookSpec::new(Direction::Ingress))
                    .tag_fragments = pvid;
            }
        }
    }
    out.retain(|_, spec| !spec.is_empty());
    // Every program counts what it splits and what its VLAN rules drop
    // (the status shows it).
    for spec in out.values_mut() {
        spec.count = true;
    }
    limit_refused(actual, &mut out);
    bundling_refused(actual, &mut out);
    out
}

/// A program of a WireGuard device the kernel refused with the send limit
/// and with neither the bundling nor the packets of the legs without their
/// option goes without the limit from the start: those two would go for a
/// fault that is not theirs. A limit the user set goes last of the three,
/// so any of them that is at fault goes alone.
/// On the way in it is the count of what arrives, for a limit the peer
/// learns: that goes first, where the program loads without it.
fn limit_refused(actual: &Actual, out: &mut BTreeMap<(String, Direction), HookSpec>) {
    if actual.hooks_refused.is_empty() {
        return;
    }
    for spec in out
        .values_mut()
        .filter(|s| s.limit.is_some() && (s.bundle.is_some() || s.headers.is_some()))
    {
        let alone = HookSpec {
            headers: None,
            bundle: None,
            ..spec.clone()
        };
        if actual.hooks_refused.contains_key(&alone.hash()) {
            spec.limit = None;
        }
    }
    for spec in out
        .values_mut()
        .filter(|s| s.limit.is_some() && s.direction == Direction::Ingress)
    {
        let without = HookSpec {
            limit: None,
            ..spec.clone()
        };
        if actual.hooks_refused.contains_key(&spec.hash())
            && !actual.hooks_refused.contains_key(&without.hash())
        {
            *spec = without;
        }
    }
}

/// A program of a WireGuard device the kernel refused with the bundling and
/// without the packets of the legs goes without the bundling from the start:
/// else it would be refused with both, and those packets
/// ([`headers_whole_or_none`]) would go for a fault that is not theirs.
fn bundling_refused(actual: &Actual, out: &mut BTreeMap<(String, Direction), HookSpec>) {
    if actual.hooks_refused.is_empty() {
        return;
    }
    for spec in out
        .values_mut()
        .filter(|s| s.bundle.is_some() && s.headers.is_some())
    {
        let alone = HookSpec {
            headers: None,
            ..spec.clone()
        };
        if actual.hooks_refused.contains_key(&alone.hash()) {
            spec.bundle = None;
        }
    }
}

/// The programs of the WireGuard lanes ([`crate::sys::lanes`]): on the
/// egress of each network's device the steering of the tunnels with live
/// lanes, on the ingress of each lane device the way back to the network's
/// device, and on every uplink the mux and unmux of the networks this box
/// is the lane server of, the mark and unmark of the tunnels it is the
/// lane client of (those whose ports on the wire are chosen).
/// The pacer's blocks of a tunnel with lanes know them
/// ([`crate::sys::hook::PacerLanes`]): the network's WireGuard device,
/// whose pins of the steering give each connection its lane, the peer's
/// inner address, the lanes agreed. Not those of a tunnel whose lanes
/// stripe its flows ([`crate::desired::LaneTunnelSpec::stripe`]): a
/// connection's packets go through all lanes, its pin's lane is only where
/// its first went, so a lane's law would bound it by one lane's room and
/// count its in flight on one lane; its pacer runs it as one path, the
/// tunnel's law alone, and without these blocks the daemon gives its pacer
/// no lanes either ([`LanesApplied::pacer`]).
fn pacer_lanes_of(
    desired: &Desired,
    actual: &Actual,
    out: &mut BTreeMap<(String, Direction), HookSpec>,
) {
    for wg in &desired.wireguard {
        let Some(base) = actual.links.get(&wg.name) else {
            continue;
        };
        for t in wg
            .lane_tunnels
            .iter()
            .filter(|t| t.lanes >= 2 && t.stripe == 0)
        {
            for direction in [Direction::Ingress, Direction::Egress] {
                if let Some(spec) = out.get_mut(&(t.tunnel.clone(), direction))
                    && spec.pacer
                {
                    spec.pacer_lanes = Some(crate::sys::hook::PacerLanes {
                        base: base.index,
                        peer: t.inner,
                        n: t.lanes,
                    });
                }
            }
        }
    }
}

/// The compression of the VXLAN packets between the WireGuard devices
/// ([`crate::sys::compress`]): every network's device decodes what comes
/// in, and so does each of its lane devices that hands on itself (one
/// that hands on to the network's device is decoded there); the packets
/// to the peers that decode ([`crate::desired::WgSpec::compress`]) are
/// compressed as they leave the network's device or a lane device.
fn compress_of(
    desired: &Desired,
    actual: &Actual,
    out: &mut BTreeMap<(String, Direction), HookSpec>,
) {
    use crate::sys::hook::Compress;
    for wg in &desired.wireguard {
        if !actual.links.contains_key(&wg.name) {
            continue;
        }
        let decode = Compress {
            l3: true,
            port: wg.inner_port,
            peers: Vec::new(),
            table: wg.decode_table.clone(),
        };
        let local = wg.lanes.iter().filter(|l| l.local).map(|l| &l.name);
        for name in std::iter::once(&wg.name).chain(local) {
            if actual.links.contains_key(name) {
                out.entry((name.clone(), Direction::Ingress))
                    .or_insert_with(|| HookSpec::new(Direction::Ingress))
                    .compress = Some(decode.clone());
            }
        }
        if wg.compress.is_empty() {
            continue;
        }
        let encode = Compress {
            l3: true,
            port: wg.inner_port,
            peers: wg.compress.clone(),
            table: wg.table.clone(),
        };
        let lanes = wg.lanes.iter().map(|l| &l.name);
        for name in std::iter::once(&wg.name).chain(lanes) {
            if actual.links.contains_key(name) {
                out.entry((name.clone(), Direction::Egress))
                    .or_insert_with(|| HookSpec::new(Direction::Egress))
                    .compress = Some(encode.clone());
            }
        }
    }
}

/// The bundling between the WireGuard devices ([`crate::sys::bundle`]):
/// what leaves for the peers of [`crate::desired::WgSpec::bundle`] is cut
/// on every device of the network (where the daemon's timer and detour are
/// in place); what comes in is put together where it was decrypted, also
/// on a lane device that hands on to the network's device (each device of
/// the peer counts its packets for itself).
fn bundle_of(
    desired: &Desired,
    actual: &Actual,
    out: &mut BTreeMap<(String, Direction), HookSpec>,
) {
    use crate::sys::hook::Bundle;
    for wg in &desired.wireguard {
        let hold = actual
            .bundle
            .filter(|_| actual.detour.is_some() && !wg.bundle.is_empty());
        let sends = hold.map(|hold| Bundle {
            l3: true,
            peers: wg.bundle.clone(),
            hold: (hold.ns > 0).then_some(hold),
        });
        let takes = (!wg.unbundle.is_empty()).then(|| Bundle {
            l3: true,
            peers: wg.unbundle.clone(),
            hold: None,
        });
        for name in wg_devices(wg, actual) {
            for (direction, bundle) in [(Direction::Egress, &sends), (Direction::Ingress, &takes)] {
                if bundle.is_some() {
                    out.entry((name.to_string(), direction))
                        .or_insert_with(|| HookSpec::new(direction))
                        .bundle
                        .clone_from(bundle);
                }
            }
        }
    }
}

/// The network's WireGuard device and its lane devices, those there are.
fn wg_devices<'a>(
    wg: &'a crate::desired::WgSpec,
    actual: &'a Actual,
) -> impl Iterator<Item = &'a str> {
    wg.devices().filter(|name| actual.links.contains_key(*name))
}

/// Whether the program `specs` ([`hooks`]) asks for on `name` and
/// `direction` is in place.
fn in_place(
    specs: &BTreeMap<(String, Direction), HookSpec>,
    actual: &Actual,
    name: &str,
    direction: Direction,
) -> bool {
    let Some(spec) = specs.get(&(name.to_string(), direction)) else {
        return false;
    };
    let placed = actual
        .links
        .get(name)
        .and_then(|link| actual.tc.get(&link.index))
        .and_then(|tc| {
            tc.tcx
                .get(&direction)
                .or_else(|| tc.hooks.get(&direction))
                .and_then(|h| h.hash)
        });
    placed == Some(spec.hash())
}

/// How the bundling to a peer stands ([`bundling`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bundling {
    /// Its programs are wanted and not all in place.
    Coming,
    /// Every device cuts its packets, and its tunnel hands them on ready to
    /// be cut: the route to it needs no MTU.
    Runs,
}

/// The peers (inner addresses) of the WireGuard device `wg` whose tunnel
/// packets its programs cut, as the kernel took them ([`hooks`]); one
/// missing here has its packets fragmented by the kernel
/// ([`crate::desired::WgSpec::route_mtu`]).
pub fn bundling(
    desired: &Desired,
    actual: &Actual,
    wg: &crate::desired::WgSpec,
) -> BTreeMap<std::net::Ipv4Addr, Bundling> {
    if wg.bundle.is_empty() || actual.bpf_unavailable.is_some() {
        return BTreeMap::new();
    }
    let specs = hooks(desired, actual);
    let mut out = BTreeMap::new();
    for peer in &wg.bundle {
        let tunnel = desired.tunnels.iter().find(|t| {
            desired.bundled.contains(&t.name)
                && t.remote.map(|r| r.ip()) == Some(std::net::IpAddr::V4(peer.inner))
        });
        let Some(tunnel) = tunnel else { continue };
        // Every program as it is wanted has its part.
        let cuts = |name: &str| {
            specs
                .get(&(name.to_string(), Direction::Egress))
                .and_then(|s| s.bundle.as_ref())
                .is_some_and(|b| b.peers.contains(peer))
        };
        let ready = specs
            .get(&(tunnel.name.clone(), Direction::Egress))
            .is_some_and(|s| s.cut_later);
        if !ready || !actual.links.contains_key(&wg.name) || !wg_devices(wg, actual).all(cuts) {
            continue;
        }
        let runs = wg_devices(wg, actual)
            .chain(std::iter::once(tunnel.name.as_str()))
            .all(|name| in_place(&specs, actual, name, Direction::Egress));
        out.insert(
            peer.inner,
            if runs {
                Bundling::Runs
            } else {
                Bundling::Coming
            },
        );
    }
    out
}

/// True if this box puts the bundles together that come in on the
/// WireGuard device `wg` and its lanes (it may say so to its peers,
/// [`crate::mtu::wire::MORE_UNBUNDLES`]): the program that does it is in
/// place on each.
pub fn unbundles(desired: &Desired, actual: &Actual, wg: &crate::desired::WgSpec) -> bool {
    if wg.unbundle.is_empty()
        || actual.bpf_unavailable.is_some()
        || !actual.links.contains_key(&wg.name)
    {
        return false;
    }
    let specs = hooks(desired, actual);
    wg_devices(wg, actual).all(|name| {
        specs
            .get(&(name.to_string(), Direction::Ingress))
            .is_some_and(|s| s.bundle.is_some())
            && in_place(&specs, actual, name, Direction::Ingress)
    })
}

/// The send limit of the tunnels ([`crate::sys::limit`]): on the way out of
/// the network's device and of each of its lane devices, for the tunnels
/// with one ([`crate::desired::WgSpec::limit`]); and the count of what
/// arrives on them, for the limits the peers learn
/// ([`crate::desired::WgSpec::counted`]).
fn limits_of(
    desired: &Desired,
    actual: &Actual,
    out: &mut BTreeMap<(String, Direction), HookSpec>,
) {
    for wg in &desired.wireguard {
        for (direction, peers) in [
            (Direction::Egress, &wg.limit),
            (Direction::Ingress, &wg.counted),
        ] {
            if peers.is_empty() {
                continue;
            }
            for name in wg_devices(wg, actual) {
                out.entry((name.to_string(), direction))
                    .or_insert_with(|| HookSpec::new(direction))
                    .limit = Some(crate::sys::limit::Limit {
                    l3: true,
                    peers: peers.clone(),
                });
            }
        }
    }
}

/// True if this box counts what arrives on the WireGuard device `wg` and
/// its lanes round by round ([`crate::sys::limit::emit_count`]; it may say
/// so to a peer that asks): the program that does it is in place on each.
pub fn counts_rounds(desired: &Desired, actual: &Actual, wg: &crate::desired::WgSpec) -> bool {
    if wg.counted.is_empty() || actual.bpf_unavailable.is_some() {
        return false;
    }
    let specs = hooks(desired, actual);
    wg.devices().all(|name| {
        specs
            .get(&(name.to_string(), Direction::Ingress))
            .is_some_and(|s| s.limit.is_some())
            && in_place(&specs, actual, name, Direction::Ingress)
    })
}

/// Why the send limits of the WireGuard device `wg` cannot hold, in the
/// state `actual` the reconcile left; `None`: they can. They need the
/// programs with them on the device and on each of its lanes, and
/// wanderlan's fq there, which keeps a packet until its time (without it
/// the packets would leave at once, and only drops hold a rate).
pub fn limit_missing(
    desired: &Desired,
    actual: &Actual,
    wg: &crate::desired::WgSpec,
) -> Option<String> {
    use crate::sys::shape::{Owner, RootQdisc};
    if let Some(why) = &actual.bpf_unavailable {
        return Some(format!("no BPF programs on this kernel: {why}"));
    }
    if let Some(why) = &actual.shape.fq_unavailable {
        return Some(why.clone());
    }
    let specs = hooks(desired, actual);
    for name in wg.devices() {
        let Some(link) = actual.links.get(name) else {
            return Some(format!("{name} is not there"));
        };
        let Some(spec) = specs
            .get(&(name.to_string(), Direction::Egress))
            .filter(|s| s.limit.is_some())
        else {
            return Some(format!("the kernel refused the program of {name} with it"));
        };
        let placed = actual.tc.get(&link.index).and_then(|tc| {
            tc.tcx
                .get(&Direction::Egress)
                .or_else(|| tc.hooks.get(&Direction::Egress))
                .and_then(|h| h.hash)
        });
        if placed != Some(spec.hash()) {
            return Some(format!("the program of {name} is not in place"));
        }
        match actual.shape.roots.get(&link.index).map(RootQdisc::owner) {
            Some(Owner::Fq) => {}
            Some(Owner::Foreign) => {
                return Some(format!(
                    "a root qdisc of someone else is on {name}: wanderlan leaves it alone"
                ));
            }
            _ => return Some(format!("{name} has no fq")),
        }
    }
    None
}

/// True if this box decodes the compressed VXLAN packets that come in on
/// the WireGuard devices `devices` (the network's devices of `desired`; it
/// may say so to their peers, [`crate::mtu::wire::FLAG_DECODES`]): there is
/// one, and the program with the decoder ([`hooks`]: the kernel did not
/// refuse it) is in place on the ingress of each.
pub fn decodes<'a>(
    desired: &Desired,
    actual: &Actual,
    devices: impl IntoIterator<Item = &'a str>,
) -> bool {
    if actual.bpf_unavailable.is_some() {
        return false;
    }
    let specs = hooks(desired, actual);
    let mut any = false;
    devices.into_iter().all(|name| {
        any = true;
        specs
            .get(&(name.to_string(), Direction::Ingress))
            .is_some_and(|s| s.compress.is_some())
            && in_place(&specs, actual, name, Direction::Ingress)
    }) && any
}

fn lanes_of(desired: &Desired, actual: &Actual, out: &mut BTreeMap<(String, Direction), HookSpec>) {
    use crate::lanes::Role;
    use crate::sys::hook::Reseq;
    let mut serve = Vec::new();
    let mut peers = Vec::new();
    for wg in desired
        .wireguard
        .iter()
        .filter(|w| !w.lane_tunnels.is_empty())
    {
        let Some(base) = actual.links.get(&wg.name) else {
            continue;
        };
        let device = |lane: u8| {
            wg.lane(lane)
                .and_then(|l| actual.links.get(&l.name).map(|link| (l, link.index)))
        };
        // The steering.
        let steer: Vec<SteerPeer> = wg
            .lane_tunnels
            .iter()
            .map(|t| SteerPeer {
                inner: t.inner,
                lanes: t
                    .live
                    .iter()
                    .filter_map(|l| device(*l).map(|(_, index)| (*l, index)))
                    .collect(),
                first: t.first,
                stripe: t.stripe,
            })
            .filter(|p| !p.lanes.is_empty())
            .collect();
        // The resequencing of striped lanes (an experiment): the striped
        // flows' large packets stamped as they leave, every stamp cleared
        // (and its packet held) where the lanes hand on what they decrypt:
        // the network's device, and each lane device that does not hand
        // everything to it.
        let reseq = actual.lane_reseq;
        let stamp = reseq.is_some() && steer.iter().any(|p| p.stripe > 0);
        if !steer.is_empty() {
            out.entry((wg.name.clone(), Direction::Egress))
                .or_insert_with(|| HookSpec::new(Direction::Egress))
                .steer = Some(Steer {
                port: wg.inner_port,
                peers: steer,
                stamp,
            });
        }
        if let Some(r) = reseq {
            let receive = Reseq {
                port: wg.inner_port,
                base: base.index,
                delay_ns: r.delay_ns,
                hold: r.hold,
            };
            let devices = std::iter::once(wg.name.as_str())
                .chain(wg.lanes.iter().filter(|l| l.local).map(|l| l.name.as_str()));
            for name in devices.filter(|n| actual.links.contains_key(*n)) {
                out.entry((name.to_string(), Direction::Ingress))
                    .or_insert_with(|| HookSpec::new(Direction::Ingress))
                    .reseq = Some(receive);
            }
        }
        // Back to the network's device, where the lane cannot hand on
        // where it comes in.
        for l in wg.lanes.iter().filter(|l| !l.local) {
            if actual.links.contains_key(&l.name) {
                let spec = out
                    .entry((l.name.clone(), Direction::Ingress))
                    .or_insert_with(|| HookSpec::new(Direction::Ingress));
                spec.to_base = Some(base.index);
                // The subflows of the lane relay stay.
                spec.to_base_keep = actual.relay_keep;
            }
        }
        // The lane server: the lanes of its tunnels, in order from 1, as
        // far as their devices are there.
        let served = wg
            .lane_tunnels
            .iter()
            .filter(|t| t.role == Role::Server)
            .map(|t| t.lanes)
            .max()
            .unwrap_or(0);
        let ports: Vec<u16> = (1..served)
            .map_while(|lane| device(lane).map(|(l, _)| l.listen_port))
            .collect();
        if !ports.is_empty() {
            serve.push(LaneServe {
                port: wg.listen_port,
                lanes: ports,
            });
        }
        // The lane client.
        for t in wg.lane_tunnels.iter().filter(|t| t.role == Role::Client) {
            let Some(server) = t.server else {
                continue;
            };
            let lanes: Vec<LaneWire> = t
                .wire_ports
                .iter()
                .filter_map(|(lane, wire)| {
                    Some(LaneWire {
                        lane: *lane,
                        local: device(*lane)?.0.listen_port,
                        remote: crate::config::lane_port_for(t.peer_tunnel_port, *lane)?,
                        wire: *wire,
                        old: t.wire_old.get(lane).copied(),
                    })
                })
                .collect();
            if !lanes.is_empty() {
                peers.push(LanePeer {
                    server: server.ip(),
                    port: server.port(),
                    lanes,
                });
            }
        }
    }
    if serve.is_empty() && peers.is_empty() {
        return;
    }
    // (A lane server does not know the families of its clients.)
    let v6 = !serve.is_empty() || peers.iter().any(|p| p.server.is_ipv6());
    for link in uplinks(desired, actual) {
        let lanes = UplinkLanes {
            l3: link.link_type != ARPHRD_ETHER,
            v6,
            serve: serve.clone(),
            peers: peers.clone(),
        };
        for direction in [Direction::Ingress, Direction::Egress] {
            out.entry((link.name.clone(), direction))
                .or_insert_with(|| HookSpec::new(direction))
                .lanes = Some(lanes.clone());
        }
    }
}

/// The tunnels whose VXLAN packets come in through the uplinks: those in
/// the clear. The encrypted ones come out of their WireGuard device, which
/// zeroes the flow hash of each packet as it unpacks it (`wg_reset_packet`),
/// so that the next hash comes from the VXLAN packet inside, and carries
/// the ECN of the outer header over to it.
fn plain(desired: &Desired) -> impl Iterator<Item = &TunnelSpec> {
    desired.tunnels.iter().filter(|t| !t.encap.wireguard)
}

/// The tunnel ports whose packets lose their flow hash on the uplinks: those
/// of the tunnels RPS may be on for ([`TunnelSpec::rps`]).
fn rehash_ports(desired: &Desired) -> BTreeSet<u16> {
    plain(desired)
        .filter(|t| t.rps)
        .map(|t| t.params.port)
        .collect()
}

/// True if the tunnel packets may come over IPv6: the box has a tunnel
/// over IPv6. The blocks of the uplinks look at IPv6 packets then too
/// ([`TunnelPackets::v6`]); without, their code for them is left out.
fn transport_v6(desired: &Desired) -> bool {
    plain(desired).any(|t| t.params.family().is_v6())
}

/// The tunnel ports of the box (those of its tunnels).
fn tunnel_ports(desired: &Desired) -> BTreeSet<u16> {
    plain(desired).map(|t| t.params.port).collect()
}

/// True if the programs of the uplinks are wanted ([`uplinks`]): on a box
/// with tunnels (ECN, and RPS on the tunnel interfaces), for clients behind
/// NAT, for the WireGuard lanes.
pub fn wants_uplinks(desired: &Desired) -> bool {
    !desired.learn.rules.is_empty()
        || !tunnel_ports(desired).is_empty()
        || desired.wireguard.iter().any(|w| !w.lane_tunnels.is_empty())
}

/// The veth pair of `spec` is in place: both ends ours and veths, the port
/// in the bridge of `spec` in its VLAN (untagged), both ends up.
pub fn breakout_ready(spec: &BreakoutSpec, actual: &Actual) -> bool {
    let veth = LinkKind::Other("veth".into());
    let (Some(router), Some(port)) = (actual.links.get(&spec.router), actual.links.get(&spec.port))
    else {
        return false;
    };
    let bridge = actual
        .links
        .get(&spec.bridge)
        .filter(|b| is_owned(b) && matches!(b.kind, LinkKind::Bridge(_)));
    [router, port]
        .iter()
        .all(|l| is_owned(l) && l.kind == veth && l.admin_up)
        && bridge.is_some_and(|b| port.master == Some(b.index))
        && actual.vlans.get(&port.index).and_then(|v| v.get(&spec.vid)) == Some(&VlanFlags::NATIVE)
}

/// The VLANs whose frames a program sends to their routers, as the name of
/// its filter says them (`wl i… bo=20,30`, [`HookSpec::tokens`]).
pub fn diverted_vlans(name: &str) -> Vec<u16> {
    name.split_whitespace()
        .find_map(|token| token.strip_prefix("bo="))
        .map(|vids| vids.split(',').filter_map(|v| v.parse().ok()).collect())
        .unwrap_or_default()
}

/// The breakouts frames may go to now: at least one family breaks out,
/// the veth pair is in place ([`breakout_ready`]), and all its router needs
/// is in the kernel ([`crate::sys::breakout::BreakoutState::holds`]), each
/// for the families of which that is so (the other one breaks out not yet).
/// The reconciliation puts the rest in place first (so a new breakout gets
/// frames from the round after) and takes it away only after the programs
/// stopped sending frames there. Not read: none.
pub fn routable<'a>(desired: &'a Desired, actual: &Actual) -> Vec<Cow<'a, BreakoutSpec>> {
    if actual.breakout_error.is_some() {
        return Vec::new();
    }
    let not_yet = || Err("not in place yet".to_string());
    desired
        .breakout
        .iter()
        .filter(|s| breakout_ready(s, actual))
        .filter_map(|s| {
            let mut now = Cow::Borrowed(s);
            if s.v4.is_ok() && !actual.breakout.holds(s, false) {
                now.to_mut().v4 = not_yet();
            }
            if s.v6.is_ok() && !actual.breakout.holds(s, true) {
                now.to_mut().v6 = not_yet();
            }
            now.active().then_some(now)
        })
        .collect()
}

/// A breakout port there is: its interface index, the MAC address of its
/// router and its breakout (`None`: one that goes, by its name).
struct Port<'a> {
    index: u32,
    mac: [u8; 6],
    spec: Option<&'a BreakoutSpec>,
}

/// The parts of the local breakouts in the programs, by interface and
/// direction, as the table `bridge wanderlan-breakout` of 1.1.x had them
/// (`nft_body` of 1.1.x in [`crate::sys::breakout`]; its sets `trunks`,
/// `ports` and `routermacs`, and its chains `forward`, `from_port` and
/// `to_port`, saw every bridge of the box, so the drops are on every trunk
/// port and tunnel here too):
/// * learning the IPv6 routers (`gw6_<id>`): on the way in of the trunk
///   ports and tunnels of the segment (`meta ibrname`), for each VLAN whose
///   IPv6 breaks out; untagged frames of a trunk port in its native VLAN;
/// * which frames go to a router (`bo_<id>`): on the way in of the trunk
///   ports of the segment, for the [`routable`] breakouts only;
/// * a frame for a router goes to its port and nowhere else (also while the
///   port is gone and a rewrite is still in place: it would flood the
///   tunnels), nothing a router sends enters a tunnel, and only its answers,
///   ARP and neighbour discovery (and its SSDP where it answers UPnP) reach
///   a trunk port: on the way out of every trunk port and tunnel, for the
///   breakouts wanted and the breakout ports there are (one that goes keeps
///   them until it is gone);
/// * a router gets only the frames for it from a trunk port (and the SSDP
///   searches where it answers UPnP): on the way out of its port;
/// * where the bridge hands its untagged frames to netfilter, those of a
///   router get their tag on the way in of its port, and so do those of the
///   box itself on the way in of the port of a box interface
///   ([`crate::boxif`]), with a breakout or without;
/// * a VLAN with UPnP of its own: the SSDP of the gateway of the network
///   does not reach its devices, nor theirs it, and that of its router
///   passes, for the routable breakouts (as the table of 1.1.x had all of
///   it for the breakouts in place);
/// * the breakout check ([`crate::fwcheck`]): the gateways of the devices
///   are learned where their frames go to a router (in the diverts of the
///   VLANs with the check), the answers to its tests caught on the way out
///   of the trunk ports of a segment with a routable breakout with it,
///   from the tunnels of the segment.
pub fn breakout_of(
    desired: &Desired,
    actual: &Actual,
) -> BTreeMap<(String, Direction), BreakoutHook> {
    let mut out: BTreeMap<(String, Direction), BreakoutHook> = BTreeMap::new();
    let index = |name: &str| actual.links.get(name).map(|l| l.index);
    let specs = &desired.breakout;
    let upnp = |s: &BreakoutSpec| s.upnp_uplink().is_some();
    // The breakout ports there are: those wanted, and ours that go (the MAC
    // address of their router from their name).
    let mut ports: Vec<Port<'_>> = specs
        .iter()
        .filter_map(|s| {
            Some(Port {
                index: index(&s.port)?,
                mac: s.mac,
                spec: Some(s),
            })
        })
        .collect();
    ports.extend(
        actual
            .links
            .values()
            .filter(|l| is_owned(l) && crate::breakout::is_port_name(&l.name))
            .filter(|l| !specs.iter().any(|s| s.port == l.name))
            .filter_map(|l| {
                let (segment, vid) = crate::breakout::parse_name(&l.name)?;
                Some(Port {
                    index: l.index,
                    mac: crate::breakout::mac(segment, vid),
                    spec: None,
                })
            }),
    );
    // (Connection tracking would put the fragments of a large packet together
    // there, and the bridge would send the whole, tagged by then, to a port
    // it is too large for: lost.)
    if actual.bridge_netfilter {
        for spec in &desired.boxes.interfaces {
            if index(&spec.port).is_some() {
                part(&mut out, &spec.port, Direction::Ingress).tag = Some(spec.vid);
            }
        }
    }
    if specs.is_empty() && ports.is_empty() {
        return out;
    }
    let trunks: Vec<(&TrunkSpec, u32)> = desired
        .trunks
        .iter()
        .filter_map(|t| Some((t, index(&t.name)?)))
        .collect();
    let tunnels: Vec<&TunnelSpec> = desired
        .tunnels
        .iter()
        .filter(|t| index(&t.name).is_some())
        .collect();
    let routable = routable(desired, actual);
    // Where the box is the UPnP gateway of a VLAN: only while its router
    // gets frames (the SSDP of the gateway of the network is hidden from it
    // then too).
    let upnp_now = |s: &BreakoutSpec| routable.iter().any(|r| r.id == s.id && upnp(r));
    let sorted = |mut v: Vec<u32>| {
        v.sort_unstable();
        v.dedup();
        v
    };
    // The sets of 1.1.x: the trunk ports of the segments with a breakout,
    // the breakout ports, the MAC addresses of the routers.
    let trunk_set = sorted(
        trunks
            .iter()
            .filter(|(t, _)| specs.iter().any(|s| s.bridge == t.bridge))
            .map(|(_, i)| *i)
            .collect(),
    );
    let port_set = sorted(ports.iter().map(|p| p.index).collect());
    let mut router_macs: Vec<[u8; 6]> = specs
        .iter()
        .map(|s| s.mac)
        .chain(ports.iter().map(|p| p.mac))
        .collect();
    router_macs.sort_unstable();
    router_macs.dedup();
    let mut port_filter: Vec<(u32, bool)> = ports
        .iter()
        .map(|p| (p.index, p.spec.is_some_and(upnp_now)))
        .collect();
    port_filter.sort_unstable();
    let vlan_of = |s: &BreakoutSpec| BreakoutVlan {
        vid: s.vid,
        id: s.id,
    };
    // The VLANs of `bridge` whose IPv6 routers are learned.
    let learn6 = |bridge: &str| {
        let mut v: Vec<BreakoutVlan> = specs
            .iter()
            .filter(|s| s.bridge == bridge && s.public && s.v6.is_ok())
            .map(vlan_of)
            .collect();
        v.sort_unstable();
        v
    };
    for (trunk, _) in &trunks {
        let bridge = trunk.bridge.as_str();
        let learn6 = learn6(bridge);
        let mut divert: Vec<Divert> = routable
            .iter()
            .filter(|s| s.bridge == bridge)
            .map(|s| {
                let keep = keep_ranges(s);
                Divert {
                    vlan: vlan_of(s),
                    mac: s.mac,
                    keep4: (s.public && s.v4.is_ok()).then_some(keep.v4),
                    keep6: (s.public && s.v6.is_ok()).then_some(keep.v6),
                    upnp: upnp(s),
                    natpmp: s.natpmp_on(),
                    router_addr: s.takes_router_address(),
                    check: s.check.on(),
                }
            })
            .collect();
        divert.sort();
        // Its untagged frames: those of its native VLAN, where that breaks
        // out.
        let untagged_vid = specs
            .iter()
            .filter(|s| s.bridge == bridge && s.untagged.contains(&trunk.name))
            .map(|s| s.vid)
            .find(|vid| {
                learn6.iter().any(|v| v.vid == *vid) || divert.iter().any(|d| d.vlan.vid == *vid)
            });
        if !learn6.is_empty() || !divert.is_empty() {
            let ingress = part(&mut out, &trunk.name, Direction::Ingress);
            ingress.untagged_vid = untagged_vid;
            ingress.learn6 = learn6;
            ingress.divert = divert;
        }
        let mut ssdp_replies: Vec<u16> = routable
            .iter()
            .filter(|s| upnp(s) && s.trunks.contains(&trunk.name))
            .map(|s| s.vid)
            .collect();
        ssdp_replies.sort_unstable();
        let egress = part(&mut out, &trunk.name, Direction::Egress);
        egress.router_macs.clone_from(&router_macs);
        egress.port_filter.clone_from(&port_filter);
        if !ssdp_replies.is_empty() {
            egress.inner = sorted(trunk_set.iter().chain(&port_set).copied().collect());
        }
        egress.ssdp_replies = ssdp_replies;
        // The breakout check of a VLAN of the segment: its tests go out
        // through the tunnels of the segment, their answers come back
        // through them.
        if routable.iter().any(|s| s.bridge == bridge && s.check.on()) {
            egress.catch = sorted(
                tunnels
                    .iter()
                    .filter(|t| t.bridge == bridge)
                    .filter_map(|t| index(&t.name))
                    .collect(),
            );
        }
    }
    for tunnel in &tunnels {
        let learn6 = learn6(&tunnel.bridge);
        if !learn6.is_empty() {
            part(&mut out, &tunnel.name, Direction::Ingress).learn6 = learn6;
        }
        let mut ssdp_from_trunks: Vec<(u32, u16)> = routable
            .iter()
            .filter(|s| upnp(s) && s.bridge == tunnel.bridge)
            .flat_map(|s| s.trunks.iter().filter_map(|t| index(t)).map(|i| (i, s.vid)))
            .collect();
        ssdp_from_trunks.sort_unstable();
        let egress = part(&mut out, &tunnel.name, Direction::Egress);
        egress.router_macs.clone_from(&router_macs);
        egress.from_ports.clone_from(&port_set);
        egress.ssdp_from_trunks = ssdp_from_trunks;
    }
    for port in &ports {
        let Some(spec) = port.spec else { continue };
        part(&mut out, &spec.port, Direction::Egress).to_port = Some(ToPort {
            trunks: trunk_set.clone(),
            mac: spec.mac,
            upnp: upnp_now(spec),
        });
        if actual.bridge_netfilter {
            part(&mut out, &spec.port, Direction::Ingress).tag = Some(spec.vid);
        }
    }
    out.retain(|_, part| *part != BreakoutHook::default());
    out
}

/// The part of an interface and direction, to fill in.
fn part<'a>(
    out: &'a mut BTreeMap<(String, Direction), BreakoutHook>,
    name: &str,
    direction: Direction,
) -> &'a mut BreakoutHook {
    out.entry((name.to_string(), direction)).or_default()
}

/// The interfaces the tunnel packets of the clients behind NAT may come in
/// through: those up (and with a carrier) with an address of the family of
/// a tunnel of the box (the tunnel packets are for one of the box): an IPv4
/// address, or for the tunnels over IPv6 a global or unique local IPv6
/// address (an interface with only IPv6 is an uplink of a network over
/// IPv6). Not the loopback, not one of wanderlan (its bridges, trunk ports,
/// tunnels, breakouts) and no port of another (a bridge, a bond, a team,
/// Open vSwitch: the packets come in through it; a VRF passes them on to
/// its ports).
pub fn uplinks<'a>(desired: &Desired, actual: &'a Actual) -> Vec<&'a LinkState> {
    let ours = |link: &LinkState| {
        is_owned(link)
            || is_tunnel_name(&link.name)
            || is_breakout_name(&link.name)
            || desired.bridges().any(|b| b == link.name)
            || desired.trunks.iter().any(|t| t.name == link.name)
            || desired.tunnels.iter().any(|t| t.name == link.name)
    };
    let in_vrf = |master: u32| {
        actual
            .links
            .values()
            .any(|l| l.index == master && l.kind == LinkKind::Other("vrf".into()))
    };
    // Without tunnels (none to learn for) as if over IPv4. The WireGuard
    // lanes need the uplinks of their family too: at the lane client that
    // of the server, at the lane server both (it does not know its
    // clients').
    let lanes = || desired.wireguard.iter().flat_map(|w| &w.lane_tunnels);
    let lane_v6 = lanes().any(|t| t.server.is_none_or(|s| s.is_ipv6()));
    let lane_v4 = lanes().any(|t| t.server.is_none_or(|s| s.is_ipv4()));
    let plain_v6 = transport_v6(desired);
    let v6 = plain_v6 || lane_v6;
    let v4 = !plain_v6 || plain(desired).any(|t| !t.params.family().is_v6()) || lane_v4;
    actual
        .links
        .values()
        .filter(|l| l.admin_up && l.oper_up && l.link_type != ARPHRD_LOOPBACK)
        .filter(|l| {
            (v4 && actual.ipv4.contains(&l.index)) || (v6 && actual.ipv6.contains(&l.index))
        })
        .filter(|l| !ours(l))
        .filter(|l| l.master.is_none_or(in_vrf))
        .collect()
}

/// The split horizon on the way out of each tunnel there is: from each other
/// tunnel there is of its groups, the VLANs of all the groups with both
/// (merged), sorted by that tunnel.
fn split_of(desired: &Desired, actual: &Actual) -> BTreeMap<String, Vec<SplitFrom>> {
    let index = |name: &str| {
        desired
            .tunnels
            .iter()
            .any(|t| t.name == name)
            .then(|| actual.links.get(name).map(|l| l.index))
            .flatten()
    };
    let mut pairs: BTreeMap<(&str, &str), SplitFrom> = BTreeMap::new();
    for rule in &desired.split {
        for to in rule.ports.iter().filter(|p| index(p).is_some()) {
            for from in rule.ports.iter().filter(|p| *p != to) {
                if let Some(ifindex) = index(from) {
                    pairs
                        .entry((to, from))
                        .or_insert_with(|| SplitFrom {
                            port: from.clone(),
                            ifindex,
                            vlans: Vec::new(),
                        })
                        .vlans
                        .extend(&rule.vlans);
                }
            }
        }
    }
    let mut out: BTreeMap<String, Vec<SplitFrom>> = BTreeMap::new();
    for ((to, _), mut from) in pairs {
        from.vlans = merged(from.vlans);
        out.entry(to.to_string()).or_default().push(from);
    }
    out
}

/// VLAN ranges sorted, those that overlap or touch made one.
fn merged(mut ranges: Vec<(u16, u16)>) -> Vec<(u16, u16)> {
    ranges.sort_unstable();
    let mut out: Vec<(u16, u16)> = Vec::new();
    for (a, b) in ranges {
        match out.last_mut() {
            Some((_, last)) if a <= last.saturating_add(1) => *last = (*last).max(b),
            _ => out.push((a, b)),
        }
    }
    out
}

/// The ports of `bridge` in the desired state that carry VLANs tagged: its
/// trunk ports and its tunnels (the bridge end of a breakout is a port of
/// its VLAN untagged).
fn ports_of<'a>(desired: &'a Desired, bridge: &'a str) -> impl Iterator<Item = &'a str> {
    let trunks = desired
        .trunks
        .iter()
        .filter(move |t| t.bridge == bridge)
        .map(|t| t.name.as_str());
    let tunnels = desired
        .tunnels
        .iter()
        .filter(move |t| t.bridge == bridge)
        .map(|t| t.name.as_str());
    trunks.chain(tunnels)
}

/// The MSS of the rules of `port` in `dir`, for IPv4 and IPv6; `None`
/// without them (the rules always come for both).
fn mss_of(rules: &BTreeSet<MssRule>, port: &str, dir: PortDir) -> Option<Mss> {
    let of = |ipv6| {
        rules
            .iter()
            .find(|r| r.port == port && r.dir == dir && r.ipv6 == ipv6)
            .map(|r| r.mss)
    };
    match (of(false), of(true)) {
        (Some(v4), Some(v6)) => Some(Mss { v4, v6 }),
        (v4, v6) => {
            debug_assert!(
                v4.is_none() && v6.is_none(),
                "MSS rules of {port} for one IP version only"
            );
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::config::{Loaded, load};
    use crate::desired::Runtime;
    use crate::sys::nft::SplitRule;
    use crate::sys::tc::TcAction;
    use crate::sys::{LinkKind, LinkState};

    /// [`crate::desired::derive`] with a key for every peer
    /// ([`crate::desired::keyed`]: the sites of the tests have no identities).
    fn derive(cfg: &Config, runtime: &Runtime) -> Desired {
        crate::desired::derive(cfg, &crate::desired::keyed(cfg, runtime))
    }

    const NETWORK: &str = include_str!("config/testdata/network-v1.toml");

    fn desired(site: &str) -> Desired {
        let local = format!("self = \"{site}\"\ntrunk = \"ens19\"\n");
        match load(NETWORK, &local).unwrap().loaded {
            Loaded::Configured(cfg) => derive(&cfg, &Runtime::default()),
            Loaded::Unconfigured { .. } => panic!("configured"),
        }
    }

    /// The links of the desired state (and `more`) as if they were there.
    fn actual(desired: &Desired, more: &[&str]) -> Actual {
        let names = desired
            .trunks
            .iter()
            .map(|t| t.name.as_str())
            .chain(desired.tunnels.iter().map(|t| t.name.as_str()))
            .chain(more.iter().copied());
        let links = names
            .enumerate()
            .map(|(i, name)| {
                let link = LinkState {
                    index: u32::try_from(i).unwrap() + 1,
                    name: name.to_string(),
                    kind: LinkKind::Other(String::new()),
                    link_type: ARPHRD_ETHER,
                    alias: None,
                    master: None,
                    admin_up: true,
                    oper_up: true,
                    mtu: 1500,
                    isolated: None,
                    traffic: crate::api::Traffic::default(),
                };
                (name.to_string(), link)
            })
            .collect();
        Actual {
            links,
            ..Actual::default()
        }
    }

    #[test]
    fn trunks_with_mappings_and_tunnels_that_split_get_programs() {
        let mut d = desired("haus3");
        let tunnel = d.tunnels[0].name.clone();
        d.frag.insert(tunnel.clone(), 1446);
        let hooks = hooks(&d, &actual(&d, &[]));
        let keys: Vec<(&str, Direction)> = hooks.keys().map(|(n, d)| (n.as_str(), *d)).collect();
        // Every tunnel measures for its pacer, both ways.
        let mut want = vec![("ens19", Direction::Ingress), ("ens19", Direction::Egress)];
        for t in &d.tunnels {
            want.extend([Direction::Ingress, Direction::Egress].map(|d| (t.name.as_str(), d)));
        }
        want.sort();
        assert_eq!(keys, want);
        assert!(
            hooks
                .iter()
                .all(|((name, _), spec)| spec.pacer == (name != "ens19"))
        );
        let ingress = &hooks[&("ens19".to_string(), Direction::Ingress)];
        assert_eq!(
            ingress.vlan,
            [
                (20, TcAction::Drop),
                (30, TcAction::Drop),
                (130, TcAction::Translate(30))
            ]
        );
        assert_eq!(ingress.frag, None);
        let split = &hooks[&(tunnel, Direction::Egress)];
        assert_eq!((split.vlan.len(), split.frag), (0, Some(1446)));
        // What they split and drop is counted (the status shows it).
        assert!(hooks.values().all(|spec| spec.count));
        // Without the detour of the daemon none goes through it.
        assert!(hooks.values().all(|spec| spec.detour.is_none()));
    }

    #[test]
    fn tunnels_that_split_take_the_detour_where_it_is() {
        let mut d = desired("haus3");
        let tunnel = d.tunnels[0].name.clone();
        d.frag.insert(tunnel.clone(), 1386);
        let detour = crate::sys::hook::Detour { to: 90, back: 91 };
        let mut there = actual(&d, &[]);
        there.detour = Some(detour);
        let hooks = hooks(&d, &there);
        let split = &hooks[&(tunnel.clone(), Direction::Egress)];
        assert_eq!((split.frag, split.detour), (Some(1386), Some(detour)));
        assert!(
            split.name().contains(" frag=1386 detour"),
            "{}",
            split.name()
        );
        // Only the tunnels that split.
        assert!(
            hooks
                .iter()
                .filter(|((n, _), _)| *n != tunnel)
                .all(|(_, spec)| spec.detour.is_none())
        );
        // Where the kernel refused the program with it: the split alone.
        there.hooks_refused = [(split.hash(), "refused".into())].into();
        let without = &hooks_of(&d, &there)[&(tunnel, Direction::Egress)];
        assert_eq!((without.frag, without.detour), (Some(1386), None));
    }

    #[test]
    fn tunnels_clamp_both_ways() {
        let mut d = desired("heim");
        let tunnel = d.tunnels[0].name.clone();
        // Other values each way, to tell them apart.
        for (dir, v4) in [(PortDir::In, 1306), (PortDir::Out, 1406)] {
            for ipv6 in [false, true] {
                d.mss.insert(MssRule {
                    port: tunnel.clone(),
                    dir,
                    ipv6,
                    mss: if ipv6 { v4 - 20 } else { v4 },
                });
            }
        }
        d.frag.insert(tunnel.clone(), 1446);
        let hooks = hooks(&d, &actual(&d, &[]));
        assert!(
            hooks
                .iter()
                .all(|((name, _), spec)| spec.mss.is_some() == (*name == tunnel)),
            "only that tunnel has an MSS: {hooks:?}"
        );
        let ingress = &hooks[&(tunnel.clone(), Direction::Ingress)];
        assert_eq!(
            (ingress.mss, ingress.frag),
            (Some(Mss { v4: 1306, v6: 1286 }), None)
        );
        let egress = &hooks[&(tunnel.clone(), Direction::Egress)];
        assert_eq!(
            (egress.mss, egress.frag),
            (Some(Mss { v4: 1406, v6: 1386 }), Some(1446)),
            "one program does both"
        );
        // The variant the daemon decided; the helper one for a spec whose
        // direct variant the kernel refused.
        assert!(hooks.values().all(|spec| spec.access == Access::Helper));
        let mut direct = actual(&d, &[]);
        direct.access = Access::Direct;
        let hooks = super::hooks(&d, &direct);
        assert!(hooks.values().all(|spec| spec.access == Access::Direct));
        direct.direct_refused = [hooks[&(tunnel.clone(), Direction::Egress)].hash()].into();
        let hooks = super::hooks(&d, &direct);
        assert_eq!(
            hooks[&(tunnel.clone(), Direction::Egress)].access,
            Access::Helper
        );
        assert_eq!(hooks[&(tunnel, Direction::Ingress)].access, Access::Direct);
    }

    #[test]
    fn dhcp_requests_of_a_trunk_ask_for_broadcast_replies_on_the_other_ports() {
        // haus3 maps VLAN 30 to 130 on ens19, as a client of heim with a
        // breakout of VLAN 20 in br0.
        let network = NETWORK.replace(
            "# uplink = \"heim\"             # would make haus3 a client of heim",
            "uplink = \"heim\"\nbreakout = { 20 = {} }",
        );
        assert_ne!(network, NETWORK);
        let local = "self = \"haus3\"\ntrunk = \"ens19\"\n";
        let Loaded::Configured(cfg) = load(&network, local).unwrap().loaded else {
            panic!("configured");
        };
        let runtime = Runtime {
            dhcp_broadcast: BTreeSet::from([("ens19".to_string(), 30)]),
            ..Runtime::default()
        };
        let mut d = derive(&cfg, &runtime);
        // A further trunk port of br0, and one with a bridge of its own.
        let mut other = d.trunks[0].clone();
        other.tc.clear();
        other.name = "ens20".into();
        d.trunks.push(other.clone());
        other.name = "ens21".into();
        other.bridge = "wl-ens21".into();
        d.trunks.push(other);
        let tunnel = d.tunnels[0].name.clone();
        let breakout = d.breakout[0].port.clone();
        let there = actual(&d, &[breakout.as_str()]);
        let from = DhcpFrom {
            port: "ens19".into(),
            ifindex: there.links["ens19"].index,
            vid: 30,
        };
        let dhcp: Vec<(String, Direction, Vec<DhcpFrom>)> = hooks(&d, &there)
            .into_iter()
            .filter(|(_, spec)| !spec.dhcp.is_empty())
            .map(|((name, direction), spec)| (name, direction, spec.dhcp))
            .collect();
        let mut want: Vec<(String, Direction, Vec<DhcpFrom>)> = [tunnel.as_str(), "ens20"]
            .into_iter()
            .map(|name| (name.to_string(), Direction::Egress, vec![from.clone()]))
            .collect();
        want.sort();
        assert_eq!(
            dhcp, want,
            "not on ens19 itself, not on the breakout port (untagged), not in another bridge"
        );
        // Only on the ports there are, and only while the trunk is there.
        let mut gone = there.clone();
        gone.links.remove(&tunnel);
        assert!(!hooks(&d, &gone).contains_key(&(tunnel, Direction::Egress)));
        gone.links.remove("ens19");
        assert!(hooks(&d, &gone).values().all(|spec| spec.dhcp.is_empty()));
    }

    #[test]
    fn the_tunnels_of_a_split_group_drop_what_came_from_the_others() {
        let mut d = desired("heim");
        let names: Vec<String> = d.tunnels.iter().map(|t| t.name.clone()).collect();
        let (a, b, c) = (names[0].as_str(), names[1].as_str(), names[2].as_str());
        let ports =
            |p: &[&str]| -> BTreeSet<String> { p.iter().map(|p| (*p).to_string()).collect() };
        // Two groups with a and b: their VLANs overlap (15-20) and touch
        // (30, 31-40). c is in one of them, with a tunnel not there.
        d.split = BTreeSet::from([
            SplitRule {
                ports: ports(&[a, b, c, "vx-gone"]),
                vlans: vec![(10, 20), (30, 30)],
            },
            SplitRule {
                ports: ports(&[a, b]),
                vlans: vec![(15, 25), (31, 40)],
            },
        ]);
        let there = actual(&d, &[]);
        let from = |name: &str, vlans: &[(u16, u16)]| SplitFrom {
            port: name.to_string(),
            ifindex: there.links[name].index,
            vlans: vlans.to_vec(),
        };
        let hooks = hooks(&d, &there);
        let split = |name: &str| hooks[&(name.to_string(), Direction::Egress)].split.clone();
        assert_eq!(
            split(a),
            [
                from(b, &[(10, 25), (30, 40)]),
                from(c, &[(10, 20), (30, 30)])
            ]
        );
        assert_eq!(
            split(c),
            [
                from(a, &[(10, 20), (30, 30)]),
                from(b, &[(10, 20), (30, 30)])
            ]
        );
        assert!(
            hooks
                .iter()
                .all(|((_, direction), spec)| *direction == Direction::Egress
                    || spec.split.is_empty()),
            "only on the way out: {hooks:?}"
        );
        // A tunnel that is not there yet: none for it, and none from it.
        let mut without = there.clone();
        without.links.remove(c);
        let hooks = super::hooks(&d, &without);
        assert!(!hooks.contains_key(&(c.to_string(), Direction::Egress)));
        assert_eq!(
            hooks[&(a.to_string(), Direction::Egress)].split,
            [from(b, &[(10, 25), (30, 40)])]
        );
    }

    /// heim with haus3 as a client behind NAT.
    fn with_client(site: &str) -> Desired {
        let network = NETWORK.replacen(
            "address = \"10.8.0.12\"",
            "address = \"10.8.0.12\"\nuplink = \"heim\"",
            1,
        );
        assert_ne!(network, NETWORK);
        let local = format!("self = \"{site}\"\ntrunk = \"ens19\"\n");
        let Loaded::Configured(cfg) = load(&network, &local).unwrap().loaded else {
            panic!("configured");
        };
        derive(&cfg, &Runtime::default())
    }

    #[test]
    fn a_tunnel_through_nat_sends_from_the_tunnel_port() {
        let d = with_client("haus3");
        let tunnel = &d.tunnels[0];
        assert_eq!(tunnel.params.source_port, Some(51822));
        let hooks = hooks(&d, &actual(&d, &[]));
        let egress = &hooks[&(tunnel.name.clone(), Direction::Egress)];
        assert_eq!(egress.nat, Some(51822));
        assert!(
            hooks.values().all(|spec| spec.learn.is_none()),
            "a client learns nothing"
        );
        // Both ends: its server too, only on that tunnel.
        let server = with_client("heim");
        let nat: Vec<String> = super::hooks(&server, &actual(&server, &[]))
            .into_iter()
            .filter(|(_, spec)| spec.nat.is_some())
            .map(|((name, _), _)| name)
            .collect();
        assert_eq!(nat, ["vx-haus3"]);
    }

    #[test]
    fn the_uplinks_learn_where_the_clients_are() {
        let d = with_client("heim");
        let client = d.tunnels.iter().find(|t| t.peer_name == "haus3").unwrap();
        let mut there = actual(&d, &[]);
        fn add(there: &mut Actual, name: &str, kind: &str, link_type: u16, master: Option<&str>) {
            let link = LinkState {
                index: u32::try_from(there.links.len()).unwrap() + 100,
                name: name.to_string(),
                kind: LinkKind::Other(kind.into()),
                link_type,
                master: master.map(|m| there.links[m].index),
                ..there.links["ens19"].clone()
            };
            there.links.insert(name.to_string(), link);
        }
        // ens19 is a port of br0 (ours); the tunnels are ours by name.
        add(&mut there, "br0", "bridge", ARPHRD_ETHER, None);
        there.links.get_mut("br0").unwrap().alias = Some(crate::desired::OWNER_ALIAS.into());
        there.links.get_mut("ens19").unwrap().master = Some(there.links["br0"].index);
        add(&mut there, "lo", "", ARPHRD_LOOPBACK, None);
        add(&mut there, "eth0", "", ARPHRD_ETHER, None);
        add(&mut there, "eth0.10", "vlan", ARPHRD_ETHER, None);
        add(&mut there, "wg0", "wireguard", 0xfffe, None);
        add(&mut there, "ppp0", "ppp", 512, None);
        add(&mut there, "docker0", "bridge", ARPHRD_ETHER, None);
        add(
            &mut there,
            "veth1a2b",
            "veth",
            ARPHRD_ETHER,
            Some("docker0"),
        );
        add(&mut there, "bond0", "bond", ARPHRD_ETHER, None);
        add(&mut there, "eth1", "", ARPHRD_ETHER, Some("bond0"));
        add(&mut there, "eth2", "", ARPHRD_ETHER, Some("bond0"));
        add(&mut there, "blue", "vrf", ARPHRD_ETHER, None);
        add(&mut there, "eth3", "", ARPHRD_ETHER, Some("blue"));
        add(&mut there, "eth4", "", ARPHRD_ETHER, None);
        there.links.get_mut("eth4").unwrap().oper_up = false;
        // A routed veth of a container (Calico): no address of the box.
        add(&mut there, "cali1a2b3c", "veth", ARPHRD_ETHER, None);
        // Everything but the bond slaves, the VRF itself and that veth
        // has an IPv4 address (also ours: they are left out by that).
        there.ipv4 = there
            .links
            .values()
            .filter(|l| !["eth1", "eth2", "blue", "cali1a2b3c"].contains(&l.name.as_str()))
            .map(|l| l.index)
            .collect();
        let hooks = hooks(&d, &there);
        let learning: Vec<(&str, bool)> = hooks
            .iter()
            .filter_map(|((name, direction), spec)| {
                let learn = spec.learn.as_ref()?;
                assert_eq!(*direction, Direction::Ingress);
                assert_eq!(
                    learn.ports,
                    BTreeMap::from([(51822, BTreeSet::from([client.params.vni]))])
                );
                Some((name.as_str(), learn.l3))
            })
            .collect();
        assert_eq!(
            learning,
            [
                ("bond0", false),
                ("docker0", false),
                ("eth0", false),
                ("eth0.10", false),
                ("eth3", false),
                ("ppp0", true),
                ("wg0", true),
            ],
            "not the loopback, a port of a bridge or bond (but a VRF), one without a carrier or address, nor ours"
        );
        // Without clients behind NAT: none.
        let d = desired("heim");
        assert!(super::hooks(&d, &there).values().all(|s| s.learn.is_none()));
    }

    /// With `rps_tunnel` on (or `auto`), every uplink clears the hash of the
    /// tunnel packets as they come in (with learning where the clients
    /// are, in the same program); off, none does, and nothing else changes.
    #[test]
    fn the_uplinks_clear_the_hash_of_the_tunnel_packets_where_rps_of_the_tunnels_may_be_on() {
        let with = |mode: &str| -> Desired {
            let network = NETWORK.replacen(
                "address = \"10.8.0.12\"",
                "address = \"10.8.0.12\"\nuplink = \"heim\"",
                1,
            );
            let local = format!("self = \"heim\"\ntrunk = \"ens19\"\nrps_tunnel = \"{mode}\"\n");
            let Loaded::Configured(cfg) = load(&network, &local).unwrap().loaded else {
                panic!("configured");
            };
            derive(&cfg, &Runtime::default())
        };
        let uplinks = |d: &Desired| -> Actual {
            let mut there = actual(d, &["eth0", "wg0"]);
            there.links.get_mut("wg0").unwrap().link_type = 0xfffe;
            there.ipv4 = [there.links["eth0"].index, there.links["wg0"].index].into();
            there
        };
        let off = with("off");
        assert!(!off.tunnels.iter().any(|t| t.rps));
        let before = hooks(&off, &uplinks(&off));
        assert!(before.values().all(|s| s.rehash.is_none()));
        assert!(wants_uplinks(&off), "the clients behind NAT still");
        for mode in ["on", "auto"] {
            let d = with(mode);
            assert!(d.tunnels.iter().all(|t| t.rps), "{mode}");
            let after = hooks(&d, &uplinks(&d));
            let clearing: Vec<(&str, bool, Vec<u16>)> = after
                .iter()
                .filter_map(|((name, direction), spec)| {
                    let rehash = spec.rehash.as_ref()?;
                    assert_eq!(*direction, Direction::Ingress);
                    assert!(spec.learn.is_some(), "with learning, one program");
                    Some((
                        name.as_str(),
                        rehash.l3,
                        rehash.ports.iter().copied().collect(),
                    ))
                })
                .collect();
            assert_eq!(
                clearing,
                [("eth0", false, vec![51822]), ("wg0", true, vec![51822])],
                "{mode}"
            );
            // The rest as without it.
            let rest: BTreeMap<_, _> = after
                .into_iter()
                .map(|(k, spec)| {
                    (
                        k,
                        HookSpec {
                            rehash: None,
                            ..spec
                        },
                    )
                })
                .collect();
            assert_eq!(rest, before, "{mode}");
        }
        // Without clients behind NAT the uplinks get a program for it alone.
        let local = "self = \"heim\"\ntrunk = \"ens19\"\nrps_tunnel = \"on\"\n";
        let Loaded::Configured(cfg) = load(NETWORK, local).unwrap().loaded else {
            panic!("configured");
        };
        let d = derive(&cfg, &Runtime::default());
        assert!(d.learn.rules.is_empty() && wants_uplinks(&d));
        let alone = hooks(&d, &uplinks(&d));
        let eth0 = &alone[&("eth0".to_string(), Direction::Ingress)];
        assert!(eth0.learn.is_none() && eth0.rehash.is_some());
    }

    /// On a box with tunnels every uplink carries the ECN of the tunnel
    /// packets into their tagged frames (with whatever else it does); on one
    /// without, the uplinks get nothing.
    #[test]
    fn the_uplinks_carry_the_ecn_of_the_tunnel_packets() {
        let d = desired("heim");
        assert!(!d.tunnels.is_empty() && wants_uplinks(&d));
        let mut there = actual(&d, &["eth0", "wg0"]);
        there.links.get_mut("wg0").unwrap().link_type = 0xfffe;
        there.ipv4 = [there.links["eth0"].index, there.links["wg0"].index].into();
        let hooks = hooks(&d, &there);
        let ecn: Vec<(&str, bool, Vec<u16>)> = hooks
            .iter()
            .filter_map(|((name, direction), spec)| {
                let ecn = spec.ecn.as_ref()?;
                assert_eq!(*direction, Direction::Ingress);
                Some((name.as_str(), ecn.l3, ecn.ports.iter().copied().collect()))
            })
            .collect();
        assert_eq!(
            ecn,
            [("eth0", false, vec![51822]), ("wg0", true, vec![51822])]
        );
        let ingress = ("eth0".to_string(), Direction::Ingress);
        let default = &hooks[&ingress];
        assert!(default.learn.is_none() && default.rehash.is_some());
        // With tunnel steering fixed off ECN still works on its own.
        let mut off = d.clone();
        for tunnel in &mut off.tunnels {
            tunnel.rps = false;
        }
        let alone = &super::hooks(&off, &there)[&ingress];
        assert!(alone.learn.is_none() && alone.rehash.is_none());
        assert_eq!(alone.ecn, default.ecn);
        // Without tunnels: nothing on the uplinks.
        let mut none = d.clone();
        none.tunnels.clear();
        assert!(!wants_uplinks(&none));
        assert!(
            super::hooks(&none, &there)
                .values()
                .all(|s| s.ecn.is_none())
        );
    }

    /// haus3 as a client of heim, breaking out VLAN 20 (untagged on its
    /// trunk port), VLAN 30 (with UPnP) and VLAN 40, IPv4 and IPv6 by eth0:
    /// the veth pairs of 20 and 30 in place with the rest of them, the pair
    /// of 40 not there yet.
    fn breakouts() -> (Desired, Actual) {
        use crate::sys::breakout::{Uplink, Uplinks, wanted};
        let network = NETWORK.replace(
            "# uplink = \"heim\"             # would make haus3 a client of heim",
            "uplink = \"heim\"\nbreakout = { 20 = {}, 30 = { upnp = true }, 40 = {} }",
        );
        let local = "self = \"haus3\"\ntrunk = \"ens19\"\n";
        let Loaded::Configured(cfg) = load(&network, local).unwrap().loaded else {
            panic!("configured");
        };
        let eth0 = Uplink {
            up: true,
            v4: vec!["192.0.2.2".parse().unwrap()],
            v6: vec!["2001:db8::2".parse().unwrap()],
            default4: Some(Some("192.0.2.1".parse().unwrap())),
            default6: Some(Some("2001:db8::1".parse().unwrap())),
            gateway_mac4: Some([0x52, 0x54, 0, 0, 0, 1]),
            ..Uplink::default()
        };
        let runtime = Runtime {
            sysctl_writable: true,
            uplinks: Uplinks {
                by_name: [("eth0".to_string(), eth0)].into(),
                auto4: Some("eth0".into()),
                auto6: Some("eth0".into()),
            },
            ..Runtime::default()
        };
        let d = derive(&cfg, &runtime);
        let vids: Vec<u16> = d.breakout.iter().map(|s| s.vid).collect();
        assert_eq!(vids, [20, 30, 40]);
        assert!(d.breakout.iter().all(|s| s.v4.is_ok() && s.v6.is_ok()));
        // The gateways the fast path sends to (no neighbour entry for IPv6).
        assert_eq!(
            d.breakout[0].next_hops,
            ["eth0 192.0.2.1 52:54:00:00:00:01", "eth0 2001:db8::1"]
        );
        let ready = &d.breakout[..2];
        let names: Vec<&str> = ready
            .iter()
            .flat_map(|s| [s.router.as_str(), s.port.as_str()])
            .chain(["br0"])
            .collect();
        let mut there = actual(&d, &names);
        let br0 = there.links["br0"].index;
        for (name, link) in &mut there.links {
            let ours = Some(crate::desired::OWNER_ALIAS.to_string());
            if name == "br0" {
                link.kind = LinkKind::Bridge(crate::desired::BRIDGE_OPTIONS);
                link.alias = ours;
            } else if is_breakout_name(name) {
                link.kind = LinkKind::Other("veth".into());
                link.alias = ours;
                if crate::breakout::is_port_name(name) {
                    link.master = Some(br0);
                }
            }
        }
        for s in ready {
            let port = there.links[&s.port].index;
            there
                .vlans
                .insert(port, [(s.vid, VlanFlags::NATIVE)].into());
        }
        there.breakout = wanted(ready);
        (d, there)
    }

    #[test]
    fn the_breakouts_learn_divert_and_drop_as_the_table_of_1_1_x_did() {
        let (d, there) = breakouts();
        let hooks = hooks(&d, &there);
        let index = |name: &str| there.links[name].index;
        let part = |name: &str, direction| hooks[&(name.to_string(), direction)].breakout.clone();
        let mac = |vid| crate::breakout::mac(0, vid);
        let vlans = |vids: &[u16]| -> Vec<BreakoutVlan> {
            vids.iter()
                .map(|&vid| BreakoutVlan { vid, id: vid })
                .collect()
        };
        let tunnel = d.tunnels[0].name.clone();
        assert_eq!(d.tunnels.len(), 1, "a client: one tunnel");

        // The trunk port: learning in every VLAN, diverting those in place
        // (40 has no veth pair yet), untagged frames in VLAN 20.
        let ingress = part("ens19", Direction::Ingress);
        assert_eq!(ingress.untagged_vid, Some(20));
        assert_eq!(ingress.learn6, vlans(&[20, 30, 40]));
        let diverted: Vec<(u16, bool, bool, bool, bool)> = ingress
            .divert
            .iter()
            .map(|d| {
                assert_eq!(d.mac, mac(d.vlan.vid));
                (
                    d.vlan.vid,
                    d.keep4.is_some(),
                    d.keep6.is_some(),
                    d.upnp,
                    d.natpmp,
                )
            })
            .collect();
        assert_eq!(
            diverted,
            [(20, true, true, false, false), (30, true, true, true, true)]
        );
        let keep = keep_ranges(&d.breakout[0]);
        assert_eq!(ingress.divert[0].keep4.as_ref(), Some(&keep.v4));
        assert_eq!(ingress.divert[0].keep6.as_ref(), Some(&keep.v6));
        // Its way out: nothing for a router, what comes from a breakout port
        // filtered, the SSDP of the network kept from VLAN 30.
        let egress = part("ens19", Direction::Egress);
        assert_eq!(egress.router_macs, [mac(20), mac(30), mac(40)]);
        let mut filter = vec![(index("wlbp20"), false), (index("wlbp30"), true)];
        filter.sort_unstable();
        assert_eq!(egress.port_filter, filter);
        assert_eq!(egress.ssdp_replies, [30]);
        let mut inner = vec![index("ens19"), index("wlbp20"), index("wlbp30")];
        inner.sort_unstable();
        assert_eq!(egress.inner, inner);
        assert!(
            !hooks[&("ens19".to_string(), Direction::Egress)]
                .vlan
                .is_empty(),
            "one program with the VLAN rules"
        );

        // The tunnel: learning too; nothing of a router, no SSDP of VLAN 30.
        assert_eq!(
            part(&tunnel, Direction::Ingress).learn6,
            vlans(&[20, 30, 40])
        );
        let egress = part(&tunnel, Direction::Egress);
        assert_eq!(egress.router_macs, [mac(20), mac(30), mac(40)]);
        let mut from = vec![index("wlbp20"), index("wlbp30")];
        from.sort_unstable();
        assert_eq!(egress.from_ports, from);
        assert_eq!(egress.ssdp_from_trunks, [(index("ens19"), 30)]);
        assert!(egress.divert.is_empty() && egress.to_port.is_none());

        // A router gets only what is for it, from the trunk port.
        assert_eq!(
            part("wlbp30", Direction::Egress).to_port,
            Some(ToPort {
                trunks: vec![index("ens19")],
                mac: mac(30),
                upnp: true,
            })
        );
        assert_eq!(
            part("wlbp20", Direction::Egress).to_port.map(|t| t.upnp),
            Some(false)
        );
        let names: BTreeSet<&str> = hooks.keys().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            BTreeSet::from(["ens19", tunnel.as_str(), "wlbp20", "wlbp30"]),
            "none on the routers, none for the port not there"
        );
    }

    /// The frames of the routers get their tag at their ports only where the
    /// bridge hands untagged ones to netfilter, and only at the ports there
    /// are; nothing else of the breakouts changes with it.
    #[test]
    fn the_frames_of_a_router_are_tagged_where_the_bridge_calls_netfilter() {
        let (d, there) = breakouts();
        let without = hooks(&d, &there);
        let mut called = there.clone();
        called.bridge_netfilter = true;
        let mut with = hooks(&d, &called);
        for (port, vid) in [("wlbp20", 20), ("wlbp30", 30)] {
            let place = (port.to_string(), Direction::Ingress);
            assert!(!without.contains_key(&place));
            let spec = with.remove(&place).unwrap();
            let tag = BreakoutHook {
                tag: Some(vid),
                ..BreakoutHook::default()
            };
            assert_eq!(spec.breakout, tag);
            assert!(spec.name().ends_with(&format!(" botag={vid}")));
        }
        // (And the untagged fragments that come in on the trunk port.)
        let trunk = ("ens19".to_string(), Direction::Ingress);
        let tag = with.get_mut(&trunk).unwrap().tag_fragments.take();
        assert_eq!(tag, Some(20));
        assert_eq!(with, without);
    }

    /// The breakout check of VLAN 30: its divert learns the gateways, the
    /// trunk port catches the answers from the tunnel; nothing of it
    /// without the check (above) or while the breakout is not in place.
    #[test]
    fn the_breakout_check_learns_gateways_and_catches_answers_on_the_trunk_port() {
        let (mut d, there) = breakouts();
        d.breakout[1].check.mode = crate::config::CheckMode::Behind;
        let tunnel = there.links[&d.tunnels[0].name].index;
        let part = |d: &Desired, there: &Actual, direction| {
            hooks(d, there)[&("ens19".to_string(), direction)]
                .breakout
                .clone()
        };
        let checked: Vec<(u16, bool)> = part(&d, &there, Direction::Ingress)
            .divert
            .iter()
            .map(|d| (d.vlan.vid, d.check))
            .collect();
        assert_eq!(checked, [(20, false), (30, true)]);
        assert_eq!(part(&d, &there, Direction::Egress).catch, [tunnel]);
        let h = hooks(&d, &there);
        assert!(
            h[&(d.tunnels[0].name.clone(), Direction::Egress)]
                .breakout
                .catch
                .is_empty()
        );
        // VLAN 30 not in place: nothing to catch.
        let mut half30 = there.clone();
        for rule in crate::sys::breakout::wanted(&d.breakout[1..2]).rules {
            half30.breakout.rules.remove(&rule);
        }
        assert!(part(&d, &half30, Direction::Egress).catch.is_empty());
    }

    #[test]
    fn frames_go_to_a_router_only_while_it_can_route_them() {
        let (d, there) = breakouts();
        let diverted = |d: &Desired, there: &Actual| -> Vec<u16> {
            hooks(d, there)
                .get(&("ens19".to_string(), Direction::Ingress))
                .map(|h| h.breakout.divert.iter().map(|d| d.vlan.vid).collect())
                .unwrap_or_default()
        };
        assert_eq!(diverted(&d, &there), [20, 30]);
        // The routing rules of VLAN 20 missing (written last), of one
        // family and then of both: not for it.
        let families = |there: &Actual| {
            let hooks = hooks(&d, there);
            let divert = &hooks[&("ens19".to_string(), Direction::Ingress)]
                .breakout
                .divert;
            (divert.iter())
                .map(|d| (d.vlan.vid, d.keep4.is_some(), d.keep6.is_some()))
                .collect::<Vec<_>>()
        };
        assert_eq!(families(&there), [(20, true, true), (30, true, true)]);
        let mut half = there.clone();
        let rules = crate::sys::breakout::wanted(&d.breakout[..1]).rules;
        half.breakout.rules.retain(|r| !rules.contains(r) || r.v6);
        assert_eq!(families(&half), [(20, false, true), (30, true, true)]);
        half.breakout.rules.retain(|r| !rules.contains(r));
        assert_eq!(diverted(&d, &half), [30]);
        // Its port down: neither.
        let mut down = there.clone();
        down.links.get_mut("wlbp20").unwrap().admin_up = false;
        assert_eq!(diverted(&d, &down), [30]);
        // The IPv4 of VLAN 30 (UPnP) not in place: its router neither
        // answers UPnP nor gets the SSDP searches, and the SSDP of the
        // network is not hidden.
        let mut half30 = there.clone();
        let rule = crate::sys::breakout::wanted(&d.breakout[1..2])
            .rules
            .into_iter()
            .next()
            .unwrap();
        half30.breakout.rules.remove(&rule);
        let h = hooks(&d, &half30);
        let wlbp30 = there.links["wlbp30"].index;
        let trunk = &h[&("ens19".to_string(), Direction::Egress)].breakout;
        assert!(trunk.port_filter.contains(&(wlbp30, false)));
        assert!(trunk.ssdp_replies.is_empty());
        let to_port = h[&("wlbp30".to_string(), Direction::Egress)]
            .breakout
            .to_port
            .clone();
        assert_eq!(to_port.map(|t| t.upnp), Some(false));
        // The status reads the diverts from the name of the program.
        let name = hooks(&d, &there)[&("ens19".to_string(), Direction::Ingress)].name();
        assert_eq!(diverted_vlans(&name), [20, 30]);
        assert!(diverted_vlans("wl i1a2b3c4d vlan=20x gw6=20").is_empty());
        // Not read: none at all (but the routers are still learned).
        let mut unread = there.clone();
        unread.breakout_error = Some("nft: command not found".into());
        assert!(diverted(&d, &unread).is_empty());
        assert!(hooks(&d, &unread).contains_key(&("ens19".to_string(), Direction::Ingress)));

        // VLAN 30 breaks out no more: no frame goes there, but its port
        // keeps what is dropped for it until it is gone.
        let mut less = d.clone();
        less.breakout.retain(|s| s.vid != 30);
        assert_eq!(diverted(&less, &there), [20]);
        let hooks = hooks(&less, &there);
        let tunnel = &hooks[&(d.tunnels[0].name.clone(), Direction::Egress)].breakout;
        assert!(tunnel.router_macs.contains(&crate::breakout::mac(0, 30)));
        assert!(tunnel.from_ports.contains(&there.links["wlbp30"].index));
        assert!(tunnel.ssdp_from_trunks.is_empty());
        assert!(!hooks.contains_key(&("wlbp30".to_string(), Direction::Egress)));
        // Without any breakout or its ports: nothing of them.
        let mut none = d.clone();
        none.breakout.clear();
        let mut gone = there.clone();
        gone.links.retain(|name, _| !is_breakout_name(name));
        assert!(
            super::hooks(&none, &gone)
                .values()
                .all(|h| h.breakout == BreakoutHook::default())
        );
    }

    #[test]
    fn with_nothing_else_to_do_the_tunnels_only_measure() {
        // heim maps nothing: its tunnels measure for their pacer, both
        // ways, and give their outgoing frames the hash of their flow; a
        // tunnel that is not there gets none.
        let mut d = desired("heim");
        let all = hooks(&d, &actual(&d, &[]));
        assert_eq!(all.len(), 2 * d.tunnels.len());
        for spec in all.values() {
            let only = HookSpec {
                pacer: true,
                count: true,
                flow_hash: spec.direction == Direction::Egress,
                ..HookSpec::new(spec.direction)
            };
            assert_eq!(spec, &only);
        }
        let mut there = actual(&d, &[]);
        let tunnel = d.tunnels[0].name.clone();
        there.links.remove(&tunnel);
        d.frag.insert(tunnel.clone(), 1446);
        let all = hooks(&d, &there);
        assert_eq!(all.len(), 2 * (d.tunnels.len() - 1));
        assert!(all.keys().all(|(name, _)| *name != tunnel));
        // Without BPF: none at all.
        let d = desired("haus3");
        let mut there = actual(&d, &[]);
        assert!(!hooks(&d, &there).is_empty());
        there.bpf_unavailable = Some("no BPF".into());
        assert!(hooks(&d, &there).is_empty());
    }

    #[test]
    fn a_tunnel_runs_without_the_measuring_the_kernel_refused() {
        let mut d = desired("haus3");
        let tunnel = d.tunnels[0].name.clone();
        d.frag.insert(tunnel.clone(), 1446);
        let there = actual(&d, &[]);
        let all = hooks(&d, &there);
        let (out, into) = (
            (tunnel.clone(), Direction::Egress),
            (tunnel.clone(), Direction::Ingress),
        );
        assert!(all[&out].pacer && all[&into].pacer);
        assert!(pacer_notes(&d, &there).is_empty());
        // Its program out: only the blocks go, from that program alone.
        let why =
            "load the BPF program: Permission denied (os error 13) (R4 min value is negative)";
        let mut refused = there.clone();
        refused.hooks_refused = [(all[&out].hash(), why.to_string())].into();
        let less = hooks(&d, &refused);
        let without = HookSpec {
            pacer: false,
            ..all[&out].clone()
        };
        assert_eq!(less[&out], without);
        assert_eq!(less[&into], all[&into]);
        assert!(
            less.iter()
                .all(|(key, spec)| key == &out || spec.pacer == all[key].pacer)
        );
        assert!(reduced_notes(&d, &refused).is_empty());
        assert_eq!(
            pacer_notes(&d, &refused),
            [(
                tunnel.clone(),
                format!(
                    "the kernel refused the program of {tunnel} with the measuring of the pacer (Permission denied (os error 13) (R4 min value is negative)); it runs without it"
                )
            )]
            .into()
        );
        // The blocks alone (or no maps for them): they leave every program
        // of that direction; a tunnel with nothing else has none.
        let alone = HookSpec::measuring(Direction::Ingress).hash();
        let no_maps = format!("{}: Operation not permitted", crate::sys::pacer::NO_MAPS);
        refused.hooks_refused = [(alone, no_maps.clone())].into();
        let less = hooks(&d, &refused);
        assert!(
            less.iter()
                .all(|(key, spec)| spec.pacer == (all[key].pacer && key.1 == Direction::Egress))
        );
        assert!(!less.contains_key(&into));
        let notes = pacer_notes(&d, &refused);
        assert_eq!(notes.len(), d.tunnels.len());
        assert!(notes.values().all(|n| *n == no_maps), "{notes:?}");
        // No BPF: every tunnel.
        let mut none = there.clone();
        none.bpf_unavailable = Some("no BPF".into());
        let notes = pacer_notes(&d, &none);
        assert_eq!(notes.len(), d.tunnels.len());
        assert_eq!(notes[&tunnel], "no BPF programs on this kernel: no BPF");
    }

    /// The hold of the ACKs (an experiment) comes second to everything
    /// else: where the kernel refused a program with it, that program runs
    /// without it, and nothing else is blamed (not the measuring, not the
    /// lanes: [`lanes_applied`] and [`pacer_notes`] go by [`hooks_of`]).
    #[test]
    fn a_refused_hold_of_the_acks_leaves_only_the_hold() {
        let d = desired("haus3");
        let tunnel = d.tunnels[0].name.clone();
        let mut there = actual(&d, &[]);
        let all = hooks(&d, &there);
        there.ack_hold = Some(crate::sys::hook::AckHold {
            ifindex: 99,
            target_ns: 45_000_000,
            window_ns: 3_000_000_000,
        });
        let held = hooks(&d, &there);
        let (out, into) = (
            (tunnel.clone(), Direction::Egress),
            (tunnel.clone(), Direction::Ingress),
        );
        assert!(held[&out].pacer_hold.is_some() && held[&into].pacer_hold.is_some());
        for (key, spec) in &held {
            let without = HookSpec {
                pacer_hold: None,
                ..spec.clone()
            };
            assert_eq!(without, all[key]);
        }
        let mut refused = there.clone();
        refused.hooks_refused =
            [(held[&into].hash(), "load the BPF program: refused".into())].into();
        let less = hooks(&d, &refused);
        assert_eq!(less[&into], all[&into]);
        assert_eq!(less[&out], held[&out]);
        assert!(hooks_of(&d, &refused)[&into].pacer_hold.is_none());
        assert!(pacer_notes(&d, &refused).is_empty());
        assert!(reduced_notes(&d, &refused).is_empty());
        assert_eq!(lanes_applied(&d, &refused), lanes_applied(&d, &there));
    }

    /// The programs of the lanes are judged only where a tunnel has lanes:
    /// without, nothing is refused, not even for want of an uplink (the
    /// daemon keeps a refusal from before then), and the same tunnel with
    /// lanes on the same box is refused for it.
    #[test]
    fn the_lanes_are_judged_only_where_a_tunnel_has_them() {
        use crate::identity::{SiteId, WgSecret};
        use crate::lanes::LaneOffer;
        const NET: &str = "[network]\nvlans = \"10-50\"\n\n[site.a]\naddress = \"10.8.0.1\"\n\n[site.b]\naddress = \"10.8.0.2\"\n";
        let Loaded::Configured(mut cfg) = load(NET, "self = \"a\"\ntrunk = \"ens19\"\n")
            .unwrap()
            .loaded
        else {
            panic!("configured")
        };
        cfg.network
            .set_tunnel_encrypted("a".into(), "b".into(), true);
        let mut runtime = crate::desired::keyed(&cfg, &Runtime::default());
        runtime.wg_private = Some(WgSecret::from_bytes([1; 32]));
        let peer = SiteId::from("b");
        runtime.wg_keys.insert(peer, [2; 32]);
        runtime.wg_psks.insert(peer, WgSecret::from_bytes([3; 32]));
        let one = crate::desired::derive(&cfg, &runtime);
        assert!(one.wireguard[0].lane_tunnels.is_empty());
        let there = actual(&one, &[]);
        assert!(uplinks(&one, &there).is_empty());
        assert_eq!(lanes_applied(&one, &there), LanesApplied::default());
        runtime.lane_offers.insert(peer, LaneOffer::new(Some(2), 4));
        runtime.peer_lanes.insert(peer, LaneOffer::new(None, 4));
        let two = crate::desired::derive(&cfg, &runtime);
        let applied = lanes_applied(&two, &there);
        assert!(applied.judged);
        assert_eq!(applied.refused, Some(LanesRefused::NoUplink));
    }

    /// The lane relay's interception: only the tunnels to the peers with
    /// its programs ([`Actual::relay`]) get B1 on the way out (the network:
    /// the bridge's index; its trunk ports; the ports) and B2 on the way
    /// in, and nothing else changes; without the relay, or with no peer,
    /// every program is as before; a program the kernel refused with them
    /// runs without them first.
    #[test]
    fn the_relay_s_blocks_go_to_the_hooked_tunnels_only() {
        use crate::identity::{SiteId, WgSecret};
        use crate::lanes::LaneOffer;
        use crate::sys::relay_hook::{RelayDivert, RelayHook};
        const NET: &str = "[network]\nvlans = \"10-50\"\n\n[site.a]\naddress = \"10.8.0.1\"\n\n[site.b]\naddress = \"10.8.0.2\"\n";
        let Loaded::Configured(mut cfg) = load(NET, "self = \"a\"\ntrunk = \"ens19\"\n")
            .unwrap()
            .loaded
        else {
            panic!("configured")
        };
        cfg.network
            .set_tunnel_encrypted("a".into(), "b".into(), true);
        let mut runtime = crate::desired::keyed(&cfg, &Runtime::default());
        runtime.wg_private = Some(WgSecret::from_bytes([1; 32]));
        let peer = SiteId::from("b");
        runtime.wg_keys.insert(peer, [2; 32]);
        runtime.wg_psks.insert(peer, WgSecret::from_bytes([3; 32]));
        runtime.lane_offers.insert(peer, LaneOffer::new(Some(2), 4));
        runtime.peer_lanes.insert(peer, LaneOffer::new(None, 4));
        let d = crate::desired::derive(&cfg, &runtime);
        let lt = d.wireguard[0].lane_tunnels[0].clone();
        let bridge = d.trunks[0].bridge.clone();
        let mut there = actual(&d, &[&bridge]);
        let base = hooks(&d, &there);
        for relay in [None, Some(BTreeSet::new())] {
            there.relay = relay;
            assert_eq!(hooks(&d, &there), base);
        }
        there.relay = Some([lt.inner].into());
        let with = hooks(&d, &there);
        let out = (lt.tunnel.clone(), Direction::Egress);
        let into = (lt.tunnel.clone(), Direction::Ingress);
        assert_eq!(
            with[&out].relay,
            Some(RelayHook::Divert(RelayDivert {
                net: there.links[&bridge].index,
                peer: lt.inner,
                trunks: vec![there.links["ens19"].index],
                ports: crate::relay::taken_ports(),
            }))
        );
        assert_eq!(with[&into].relay, Some(RelayHook::Skip));
        assert_eq!(
            with.keys().collect::<Vec<_>>(),
            base.keys().collect::<Vec<_>>()
        );
        for (key, spec) in &with {
            let without = HookSpec {
                relay: None,
                ..spec.clone()
            };
            assert_eq!(without, base[key], "{key:?}");
        }
        // Another peer: none.
        there.relay = Some([std::net::Ipv4Addr::new(240, 9, 9, 9)].into());
        assert_eq!(hooks(&d, &there), base);
        // Refused: without them.
        there.relay = Some([lt.inner].into());
        there.hooks_refused = [(with[&out].hash(), "refused".into())].into();
        let less = hooks(&d, &there);
        assert_eq!(less[&out], base[&out]);
        assert_eq!(less[&into], with[&into]);

        // Attached: where the programs in place are those with the blocks,
        // both ways; not where the kernel refused one (its program has
        // none), nor where one is not in place yet.
        let place = |there: &mut Actual, specs: &BTreeMap<(String, Direction), HookSpec>| {
            let index = there.links[&lt.tunnel].index;
            let tc = there.tc.entry(index).or_default();
            for key in [&out, &into] {
                let state = crate::sys::tc::HookState {
                    hash: Some(specs[key].hash()),
                    name: String::new(),
                    own: true,
                    before: Vec::new(),
                };
                if there.tcx {
                    tc.tcx.insert(key.1, state);
                } else {
                    tc.hooks.insert(key.1, state);
                }
            }
        };
        there.hooks_refused.clear();
        assert!(relay_attached(&d, &there).is_empty());
        place(&mut there, &with);
        assert_eq!(relay_attached(&d, &there), [lt.inner].into());
        there.relay = None;
        assert!(relay_attached(&d, &there).is_empty());
        there.relay = Some([lt.inner].into());
        there.hooks_refused = [(with[&out].hash(), "refused".into())].into();
        place(&mut there, &less);
        assert!(relay_attached(&d, &there).is_empty());
    }

    /// The bundling and the legs' packets without the MPTCP option on the
    /// same devices: each is there with and without the other, and where the
    /// kernel refuses a program, only the one it does not take goes.
    #[test]
    fn the_bundling_and_the_legs_packets_share_the_wireguard_devices() {
        use crate::identity::{SiteId, WgSecret};
        use crate::lanes::LaneOffer;
        use crate::sys::hook::{BundleHold, Detour};
        const NET: &str = "[network]\nvlans = \"10-50\"\n\n[site.a]\naddress = \"10.8.0.1\"\n\n[site.b]\naddress = \"10.8.0.2\"\n";
        let Loaded::Configured(mut cfg) = load(NET, "self = \"a\"\ntrunk = \"ens19\"\n")
            .unwrap()
            .loaded
        else {
            panic!("configured")
        };
        cfg.network
            .set_tunnel_encrypted("a".into(), "b".into(), true);
        let mut runtime = crate::desired::keyed(&cfg, &Runtime::default());
        runtime.wg_private = Some(WgSecret::from_bytes([1; 32]));
        let peer = SiteId::from("b");
        runtime.wg_keys.insert(peer, [2; 32]);
        runtime.wg_psks.insert(peer, WgSecret::from_bytes([3; 32]));
        runtime.lane_offers.insert(peer, LaneOffer::new(Some(2), 4));
        runtime.peer_lanes.insert(peer, LaneOffer::new(None, 4));
        runtime.lane_ports.insert((peer, 1), 61001);
        runtime.lanes_live.insert(peer, [1].into());
        runtime.pmtu.insert(peer, 1500);
        runtime.reassemblers.insert(peer);
        runtime.unbundlers.insert(peer);
        let d = crate::desired::derive(&cfg, &runtime);
        let wg = d.wireguard[0].clone();
        let inner = wg.lane_tunnels[0].inner;
        let mut devices = vec![wg.name.as_str()];
        devices.extend(wg.lanes.iter().map(|l| l.name.as_str()));
        assert!(devices.len() > 1);
        let mut there = actual(&d, &devices);
        there.detour = Some(Detour { to: 90, back: 91 });
        there.bundle = Some(BundleHold {
            to: 77,
            ns: 1_000_000,
        });
        let keys: Vec<(String, Direction)> = devices
            .iter()
            .flat_map(|n| {
                [Direction::Ingress, Direction::Egress].map(|dir| ((*n).to_string(), dir))
            })
            .collect();
        // What each device has of the two, as (headers, bundle).
        let parts = |there: &Actual| -> Vec<(bool, bool)> {
            let specs = hooks(&d, there);
            keys.iter()
                .map(|k| {
                    specs.get(k).map_or((false, false), |s| {
                        (s.headers.is_some(), s.bundle.is_some())
                    })
                })
                .collect()
        };
        let range = |there: &Actual| with_ranges(&d, there)[0].peers[0].set.range;
        // The peer has only the bundling, only the other, both.
        assert!(parts(&there).iter().all(|p| *p == (false, true)));
        there.headers = [(inner, 5)].into();
        assert!(parts(&there).iter().all(|p| *p == (true, true)));
        let both = hooks(&d, &there);
        let bundle = there.bundle.take();
        let less = parts(&there);
        for (k, p) in keys.iter().zip(&less) {
            // (Without the timer this box cuts none, and takes them still.)
            assert_eq!(*p, (true, k.1 == Direction::Ingress), "{k:?}");
        }
        there.bundle = bundle;
        for key in &keys {
            // Refused with both: the packets of the legs go, everywhere.
            let full = both[key].hash();
            // (Devices with the same program share its fate.)
            let same = |k: usize| both[&keys[k]].hash() == full;
            there.hooks_refused = [(full, "refused".into())].into();
            assert!(parts(&there).iter().all(|p| *p == (false, true)), "{key:?}");
            assert_eq!(range(&there), None);
            // With the bundling alone too: it is that one, so they come back,
            // and it goes from this program.
            let alone = hooks(&d, &there)[key].hash();
            assert_ne!(alone, full);
            there.hooks_refused.insert(alone, "refused".into());
            for (k, p) in parts(&there).iter().enumerate() {
                assert_eq!(*p, (true, !same(k)), "{key:?}, {:?}", keys[k]);
            }
            assert_eq!(range(&there), Some(5));
            assert_eq!(headers_refused(&d, &there), None);
            if key.1 == Direction::Egress {
                assert!(bundling(&d, &there, &wg).is_empty());
            } else {
                assert!(!unbundles(&d, &there, &wg));
            }
            // Nor without it: none of the two there.
            let neither = hooks(&d, &there)[key].hash();
            there.hooks_refused.insert(neither, "refused".into());
            for (k, p) in parts(&there).iter().enumerate() {
                assert_eq!(*p, (false, !same(k)), "{key:?}, {:?}", keys[k]);
            }
            assert_eq!(range(&there), None);
        }
    }

    /// The send limit beside the bundling and the legs' packets without the
    /// MPTCP option, on the way out of the same devices: whichever of them
    /// the kernel does not take goes alone, the other two stay.
    #[test]
    fn the_part_at_fault_goes_alone_with_a_send_limit_too() {
        use crate::identity::{SiteId, WgSecret};
        use crate::lanes::LaneOffer;
        use crate::sys::hook::{BundleHold, Detour};
        use crate::sys::limit::{LimitPeer, OVER_V4};
        const NET: &str = "[network]\nvlans = \"10-50\"\n\n[site.a]\naddress = \"10.8.0.1\"\n\n[site.b]\naddress = \"10.8.0.2\"\n";
        let Loaded::Configured(mut cfg) = load(NET, "self = \"a\"\ntrunk = \"ens19\"\n")
            .unwrap()
            .loaded
        else {
            panic!("configured")
        };
        cfg.network
            .set_tunnel_encrypted("a".into(), "b".into(), true);
        let mut runtime = crate::desired::keyed(&cfg, &Runtime::default());
        runtime.wg_private = Some(WgSecret::from_bytes([1; 32]));
        let peer = SiteId::from("b");
        runtime.wg_keys.insert(peer, [2; 32]);
        runtime.wg_psks.insert(peer, WgSecret::from_bytes([3; 32]));
        runtime.lane_offers.insert(peer, LaneOffer::new(Some(2), 4));
        runtime.peer_lanes.insert(peer, LaneOffer::new(None, 4));
        runtime.lane_ports.insert((peer, 1), 61001);
        runtime.lanes_live.insert(peer, [1].into());
        runtime.pmtu.insert(peer, 1500);
        runtime.reassemblers.insert(peer);
        runtime.unbundlers.insert(peer);
        let mut d = crate::desired::derive(&cfg, &runtime);
        let inner = d.wireguard[0].lane_tunnels[0].inner;
        d.wireguard[0].limit = vec![LimitPeer {
            inner,
            slot: 2,
            over: OVER_V4,
        }];
        let devices: Vec<String> = d.wireguard[0].devices().map(str::to_string).collect();
        assert!(devices.len() > 1);
        let mut there = actual(&d, &devices.iter().map(String::as_str).collect::<Vec<_>>());
        there.detour = Some(Detour { to: 90, back: 91 });
        there.bundle = Some(BundleHold {
            to: 77,
            ns: 1_000_000,
        });
        there.headers = [(inner, 5)].into();
        let out = |name: &String| (name.clone(), Direction::Egress);
        let parts = |s: &HookSpec| [s.headers.is_some(), s.bundle.is_some(), s.limit.is_some()];
        // A kernel that takes no program with all of `faults` in it: what
        // each device has once nothing more is refused, and after how many
        // rounds.
        let settle = |faults: &[[bool; 3]]| {
            let mut there = there.clone();
            for round in 0.. {
                // (Each device: every program with any of the three, once.)
                assert!(round <= 7 * devices.len(), "{faults:?}");
                let specs = hooks(&d, &there);
                // (A device with none of them may have no program at all.)
                let bad = devices.iter().filter_map(|n| specs.get(&out(n))).find(|s| {
                    let has = parts(s);
                    faults
                        .iter()
                        .any(|f| f.iter().zip(has).all(|(f, has)| !f || has))
                });
                let Some(bad) = bad else {
                    let all: BTreeSet<_> = devices
                        .iter()
                        .map(|n| specs.get(&out(n)).map_or([false; 3], parts))
                        .collect();
                    assert_eq!(all.len(), 1, "{faults:?}: {all:?}");
                    return (all.into_iter().next().unwrap(), round);
                };
                assert!(
                    there
                        .hooks_refused
                        .insert(bad.hash(), "refused".into())
                        .is_none(),
                    "{faults:?}: one program tried again"
                );
            }
            unreachable!()
        };
        const H: [bool; 3] = [true, false, false];
        const B: [bool; 3] = [false, true, false];
        const L: [bool; 3] = [false, false, true];
        assert_eq!(settle(&[]), ([true, true, true], 0));
        // One of them at fault: that one.
        assert_eq!(settle(&[H]).0, [false, true, true]);
        assert_eq!(settle(&[B]).0, [true, false, true]);
        assert_eq!(settle(&[L]).0, [true, true, false]);
        // Two: both, the third stays.
        assert_eq!(settle(&[H, B]).0, [false, false, true]);
        assert_eq!(settle(&[H, L]).0, [false, true, false]);
        assert_eq!(settle(&[B, L]).0, [true, false, false]);
        assert_eq!(settle(&[H, B, L]).0, [false, false, false]);
        // Too much together: the limit the user set stays.
        assert_eq!(settle(&[[true, true, true]]).0, [false, true, true]);
        assert_eq!(settle(&[[false, true, true]]).0, [true, false, true]);
        assert_eq!(settle(&[[true, false, true]]).0, [false, true, true]);
        // Where it went the status says so.
        let specs = hooks(&d, &there);
        assert!(devices.iter().all(|n| specs[&out(n)].limit.is_some()));
        // Without the other two it goes as before.
        there.headers.clear();
        there.bundle = None;
        let bare = hooks(&d, &there)[&out(&devices[0])].clone();
        assert_eq!(parts(&bare), L);
        there.hooks_refused = [(bare.hash(), "refused".into())].into();
        assert!(
            hooks(&d, &there)
                .get(&out(&devices[0]))
                .is_none_or(|s| s.limit.is_none())
        );
        assert!(limit_missing(&d, &there, &d.wireguard[0]).is_some());
    }

    /// The legs' packets without the MPTCP option: both ways on the
    /// network's WireGuard device and on every lane's, with the range of the
    /// peer on each; all or nothing where the kernel refuses a program; in
    /// place once the kernel has all of it.
    #[test]
    fn the_legs_lose_their_option_on_every_wireguard_device_or_on_none() {
        use crate::identity::{SiteId, WgSecret};
        use crate::lanes::LaneOffer;
        const NET: &str = "[network]\nvlans = \"10-50\"\n\n[site.a]\naddress = \"10.8.0.1\"\n\n[site.b]\naddress = \"10.8.0.2\"\n";
        let Loaded::Configured(mut cfg) = load(NET, "self = \"a\"\ntrunk = \"ens19\"\n")
            .unwrap()
            .loaded
        else {
            panic!("configured")
        };
        cfg.network
            .set_tunnel_encrypted("a".into(), "b".into(), true);
        let mut runtime = crate::desired::keyed(&cfg, &Runtime::default());
        runtime.wg_private = Some(WgSecret::from_bytes([1; 32]));
        let peer = SiteId::from("b");
        runtime.wg_keys.insert(peer, [2; 32]);
        runtime.wg_psks.insert(peer, WgSecret::from_bytes([3; 32]));
        runtime.lane_offers.insert(peer, LaneOffer::new(Some(3), 4));
        runtime.peer_lanes.insert(peer, LaneOffer::new(None, 4));
        for lane in [1, 2] {
            runtime
                .lane_ports
                .insert((peer, lane), 61000 + u16::from(lane));
        }
        let d = crate::desired::derive(&cfg, &runtime);
        let wg = d.wireguard[0].clone();
        let inner = wg.lane_tunnels[0].inner;
        let mut devices = vec![wg.name.as_str()];
        devices.extend(wg.lanes.iter().map(|l| l.name.as_str()));
        assert_eq!(devices.len(), 3);
        let mut there = actual(&d, &devices);
        let base = hooks(&d, &there);
        assert!(base.values().all(|s| s.headers.is_none()));
        let ranges = |there: &Actual| -> Vec<Option<u8>> {
            with_ranges(&d, there)[0]
                .peers
                .iter()
                .chain(
                    with_ranges(&d, there)[0]
                        .lanes
                        .iter()
                        .flat_map(|l| &l.peers),
                )
                .map(|p| p.set.range)
                .collect()
        };
        assert_eq!(ranges(&there), [None; 3]);
        // Another peer changes nothing.
        there.headers = [(std::net::Ipv4Addr::new(240, 9, 9, 9), 0)].into();
        assert_eq!(hooks(&d, &there), base);
        assert_eq!(ranges(&there), [None; 3]);
        // The peer: everywhere, both ways, nothing else changes.
        there.headers = [(inner, 5)].into();
        let with = hooks(&d, &there);
        assert_eq!(ranges(&there), [Some(5); 3]);
        assert_eq!(
            with_ranges(&d, &there)[0].peers[0].set.allowed(),
            [(inner, 32), (std::net::Ipv4Addr::new(248, 80, 0, 0), 12)]
        );
        for (key, spec) in &with {
            let want = devices
                .contains(&key.0.as_str())
                .then(|| crate::sys::hook::Headers {
                    l3: true,
                    own: wg.address,
                    peers: vec![(inner, 5)],
                });
            assert_eq!(spec.headers, want, "{key:?}");
            let without = HookSpec {
                headers: None,
                ..spec.clone()
            };
            if without.is_empty() {
                assert!(!base.contains_key(key), "{key:?}");
            } else {
                assert_eq!(without, base[key], "{key:?}");
            }
        }
        for name in &devices {
            for dir in [Direction::Ingress, Direction::Egress] {
                assert!(with.contains_key(&((*name).to_string(), dir)), "{name}");
            }
        }
        assert_eq!(headers_refused(&d, &there), None);
        // One refused: none anywhere, no range, and why.
        for name in &devices {
            for dir in [Direction::Ingress, Direction::Egress] {
                let key = ((*name).to_string(), dir);
                there.hooks_refused = [(with[&key].hash(), "too large".into())].into();
                assert_eq!(hooks(&d, &there), base, "{key:?}");
                assert_eq!(ranges(&there), [None; 3]);
                assert_eq!(headers_refused(&d, &there).as_deref(), Some("too large"));
                assert!(headers_in_place(&d, &there).is_empty());
            }
        }
        there.hooks_refused.clear();

        // In place: every program and every range.
        there.tcx = true;
        let state = |hash| crate::sys::tc::HookState {
            hash: Some(hash),
            name: String::new(),
            own: true,
            before: Vec::new(),
        };
        let key = wg.peers[0].set.public_key;
        for name in &devices {
            let index = there.links[*name].index;
            for dir in [Direction::Ingress, Direction::Egress] {
                let hash = with[&((*name).to_string(), dir)].hash();
                there
                    .tc
                    .entry(index)
                    .or_default()
                    .tcx
                    .insert(dir, state(hash));
            }
            there.wireguard.insert(
                (*name).to_string(),
                crate::sys::WgDevice {
                    peers: vec![crate::sys::WgPeerState {
                        public_key: key,
                        psk: WgSecret::from_bytes([0; 32]),
                        endpoint: None,
                        endpoint_set: None,
                        keepalive: 0,
                        // (In another order than set.)
                        allowed: vec![
                            (std::net::Ipv4Addr::new(248, 80, 0, 0).into(), 12),
                            (inner.into(), 32),
                        ],
                        handshake: None,
                        rx_bytes: 0,
                        tx_bytes: 0,
                    }],
                    ..crate::sys::WgDevice::default()
                },
            );
        }
        assert_eq!(headers_in_place(&d, &there), [inner].into());
        let lane = wg.lanes[1].name.clone();
        let mut less = there.clone();
        less.wireguard.get_mut(&lane).unwrap().peers[0]
            .allowed
            .pop();
        assert!(headers_in_place(&d, &less).is_empty());
        let mut less = there.clone();
        let index = less.links[&lane].index;
        less.tc
            .get_mut(&index)
            .unwrap()
            .tcx
            .remove(&Direction::Ingress);
        assert!(headers_in_place(&d, &less).is_empty());
        there.headers.clear();
        assert!(headers_in_place(&d, &there).is_empty());
    }

    /// The compression: every WireGuard device decodes on its way in, and
    /// the lanes that hand on themselves; the network's device and all its
    /// lanes compress on the way out to the peers that decode, unless the
    /// box turned it off; a program the kernel refused with it runs without
    /// it (the lanes stay), and the box decodes where the decoder is in
    /// place on all its devices.
    #[test]
    fn the_compression_goes_to_the_wireguard_devices() {
        use crate::identity::{SiteId, WgSecret};
        use crate::lanes::LaneOffer;
        use crate::sys::hook::Compress;
        const NET: &str = "[network]\nvlans = \"10-50\"\n\n[site.a]\naddress = \"10.8.0.1\"\n\n[site.b]\naddress = \"10.8.0.2\"\n";
        let Loaded::Configured(mut cfg) = load(NET, "self = \"a\"\ntrunk = \"ens19\"\n")
            .unwrap()
            .loaded
        else {
            panic!("configured")
        };
        cfg.network
            .set_tunnel_encrypted("a".into(), "b".into(), true);
        let mut runtime = crate::desired::keyed(&cfg, &Runtime::default());
        runtime.wg_private = Some(WgSecret::from_bytes([1; 32]));
        let peer = SiteId::from("b");
        runtime.wg_keys.insert(peer, [2; 32]);
        runtime.wg_psks.insert(peer, WgSecret::from_bytes([3; 32]));
        runtime.lane_offers.insert(peer, LaneOffer::new(Some(2), 4));
        runtime.peer_lanes.insert(peer, LaneOffer::new(None, 4));
        runtime.lane_ports.insert((peer, 1), 61001);
        runtime.lanes_live.insert(peer, [1].into());
        // (The bundling has a test of its own.)
        runtime.bundle_off = true;
        let d = crate::desired::derive(&cfg, &runtime);
        let wg = d.wireguard[0].clone();
        assert!(wg.compress.is_empty());
        assert!(!wg.lanes.is_empty());
        let mut devices = vec![wg.name.as_str()];
        devices.extend(wg.lanes.iter().map(|l| l.name.as_str()));
        let mut there = actual(&d, &devices);
        let decode = Compress {
            l3: true,
            port: wg.inner_port,
            peers: Vec::new(),
            table: Vec::new(),
        };
        let compress_of = |hooks: &BTreeMap<(String, Direction), HookSpec>, name: &str, dir| {
            hooks
                .get(&(name.to_string(), dir))
                .and_then(|s| s.compress.clone())
        };
        // Nobody decodes yet: decoders only.
        let base = hooks(&d, &there);
        assert_eq!(
            compress_of(&base, &wg.name, Direction::Ingress),
            Some(decode.clone())
        );
        for lane in &wg.lanes {
            let want = lane.local.then(|| decode.clone());
            assert_eq!(compress_of(&base, &lane.name, Direction::Ingress), want);
        }
        for name in &devices {
            assert_eq!(compress_of(&base, name, Direction::Egress), None, "{name}");
        }
        for tunnel in &d.tunnels {
            for dir in [Direction::Ingress, Direction::Egress] {
                assert_eq!(compress_of(&base, &tunnel.name, dir), None);
            }
        }
        // The peer decodes: the network's device and every lane compress.
        runtime.decoders.insert(peer);
        let to = crate::desired::derive(&cfg, &runtime);
        let Some(std::net::SocketAddr::V4(remote)) = to.tunnels[0].remote else {
            panic!("an IPv4 remote")
        };
        assert_eq!(
            to.wireguard[0].compress,
            vec![(*remote.ip(), remote.port())]
        );
        let encode = Compress {
            peers: to.wireguard[0].compress.clone(),
            ..decode.clone()
        };
        let with = hooks(&to, &there);
        for name in &devices {
            assert_eq!(
                compress_of(&with, name, Direction::Egress),
                Some(encode.clone()),
                "{name}"
            );
        }
        assert_eq!(
            compress_of(&with, &wg.name, Direction::Ingress),
            Some(decode.clone())
        );
        // Off here: nothing compressed, decoded all the same.
        runtime.compress_off = true;
        let off = crate::desired::derive(&cfg, &runtime);
        assert!(off.wireguard[0].compress.is_empty());
        assert_eq!(hooks(&off, &there), base);
        // Refused with it: without it (the network's device has nothing
        // else on the way out here), and a program with the lanes keeps
        // them.
        let out = (wg.name.clone(), Direction::Egress);
        there.hooks_refused = [(with[&out].hash(), "refused".into())].into();
        assert_eq!(hooks(&to, &there).get(&out), base.get(&out));
        let laned = with
            .iter()
            .find(|(k, s)| {
                k.1 == Direction::Egress
                    && s.compress.is_some()
                    && (s.steer.is_some() || s.lanes.is_some() || s.pacer_lanes.is_some())
            })
            .map(|(k, _)| k.clone())
            .expect("a program with the lanes and the compression");
        there.hooks_refused = [(with[&laned].hash(), "refused".into())].into();
        assert_eq!(
            hooks(&to, &there)[&laned],
            HookSpec {
                compress: None,
                ..with[&laned].clone()
            }
        );
        assert!(!matches!(
            lanes_applied(&to, &there).refused,
            Some(LanesRefused::Kernel(_))
        ));
        let bare = HookSpec {
            compress: None,
            ..with[&laned].clone()
        };
        there.hooks_refused = [(bare.hash(), "refused".into())].into();
        assert!(matches!(
            lanes_applied(&to, &there).refused,
            Some(LanesRefused::Kernel(_))
        ));
        there.hooks_refused.clear();

        // Decodes: where the decoder is in place on every device given.
        let place = |there: &mut Actual, name: &str, hash| {
            let index = there.links[name].index;
            let state = crate::sys::tc::HookState {
                hash: Some(hash),
                name: String::new(),
                own: true,
                before: Vec::new(),
            };
            there
                .tc
                .entry(index)
                .or_default()
                .tcx
                .insert(Direction::Ingress, state);
        };
        let into = (wg.name.clone(), Direction::Ingress);
        let one = [wg.name.as_str()];
        assert!(!decodes(&to, &there, one));
        place(&mut there, &wg.name, with[&into].hash() ^ 1);
        assert!(!decodes(&to, &there, one), "another program");
        place(&mut there, &wg.name, with[&into].hash());
        assert!(decodes(&to, &there, one));
        assert!(decodes(&off, &there, one), "decodes while off");
        assert!(!decodes(&to, &there, []), "no device");
        assert!(!decodes(&to, &there, ["wlgx-none"]), "no such device");
        there.bpf_unavailable = Some("no BPF".into());
        assert!(!decodes(&to, &there, one));
        there.bpf_unavailable = None;
        // The kernel refused the decoder: no decoder (the program in place
        // stays, but the device has nothing else on the way in here).
        there.hooks_refused = [(with[&into].hash(), "refused".into())].into();
        assert_eq!(hooks(&to, &there).get(&into), None);
        assert!(!decodes(&to, &there, one));
    }

    /// The bundling: every WireGuard device puts the bundles of its peers
    /// together, also a lane that hands on to the network's device; to a
    /// peer that takes them every device cuts and the tunnel hands its
    /// frames on ready for it, only where the timer and the detour are in
    /// place; it runs once all these programs are; a refused one runs
    /// without it, and then nothing counts as bundled.
    #[test]
    fn the_bundling_goes_to_the_wireguard_devices() {
        use crate::identity::{SiteId, WgSecret};
        use crate::lanes::LaneOffer;
        use crate::sys::hook::{Bundle, BundleHold, Detour};
        const NET: &str = "[network]\nvlans = \"10-50\"\n\n[site.a]\naddress = \"10.8.0.1\"\n\n[site.b]\naddress = \"10.8.0.2\"\n";
        let Loaded::Configured(mut cfg) = load(NET, "self = \"a\"\ntrunk = \"ens19\"\n")
            .unwrap()
            .loaded
        else {
            panic!("configured")
        };
        cfg.network
            .set_tunnel_encrypted("a".into(), "b".into(), true);
        for strict in [false, true] {
            let mut runtime = crate::desired::keyed(&cfg, &Runtime::default());
            runtime.wg_private = Some(WgSecret::from_bytes([1; 32]));
            let peer = SiteId::from("b");
            runtime.wg_keys.insert(peer, [2; 32]);
            runtime.wg_psks.insert(peer, WgSecret::from_bytes([3; 32]));
            runtime.lane_offers.insert(peer, LaneOffer::new(Some(2), 4));
            runtime.peer_lanes.insert(peer, LaneOffer::new(None, 4));
            runtime.lane_ports.insert((peer, 1), 61001);
            runtime.lanes_live.insert(peer, [1].into());
            runtime.lanes_rp_strict = strict;
            runtime.pmtu.insert(peer, 1500);
            runtime.fragments_lost.insert(peer);
            runtime.reassemblers.insert(peer);
            let before = crate::desired::derive(&cfg, &runtime);
            runtime.unbundlers.insert(peer);
            let d = crate::desired::derive(&cfg, &runtime);
            let wg = d.wireguard[0].clone();
            assert!(!wg.lanes.is_empty());
            assert_eq!(wg.lanes.iter().any(|l| !l.local), strict);
            let tunnel = d.tunnels[0].name.clone();
            let mut devices = vec![wg.name.as_str()];
            devices.extend(wg.lanes.iter().map(|l| l.name.as_str()));
            let mut there = actual(&d, &devices);
            let part = |hooks: &BTreeMap<(String, Direction), HookSpec>, name: &str, dir| {
                hooks
                    .get(&(name.to_string(), dir))
                    .and_then(|s: &HookSpec| s.bundle.clone())
            };
            let later = |hooks: &BTreeMap<(String, Direction), HookSpec>| {
                hooks[&(tunnel.clone(), Direction::Egress)].cut_later
            };
            let takes = Bundle {
                l3: true,
                peers: wg.unbundle.clone(),
                hold: None,
            };
            let hold = BundleHold {
                to: 77,
                ns: 1_000_000,
            };
            let detour = Some(Detour { to: 90, back: 91 });
            // Without the timer, or the detour: only taken.
            let least = |there: &Actual, d: &Desired| {
                let specs = hooks(d, there);
                for name in &devices {
                    let into = part(&specs, name, Direction::Ingress);
                    assert_eq!(into, Some(takes.clone()), "{name}");
                    assert_eq!(part(&specs, name, Direction::Egress), None, "{name}");
                }
                assert!(!later(&specs));
                assert!(bundling(d, there, &d.wireguard[0]).is_empty());
            };
            least(&there, &d);
            there.detour = detour;
            least(&there, &d);
            there.bundle = Some(hold);
            there.detour = None;
            least(&there, &d);
            there.detour = detour;
            // Nor to a peer that takes none.
            least(&there, &before);
            // Both: cut on every device.
            let specs = hooks(&d, &there);
            let sends = Bundle {
                l3: true,
                peers: wg.bundle.clone(),
                hold: Some(hold),
            };
            for name in &devices {
                assert_eq!(part(&specs, name, Direction::Egress), Some(sends.clone()));
            }
            assert!(later(&specs));
            let none = Actual {
                bundle: Some(BundleHold { to: 0, ns: 0 }),
                ..there.clone()
            };
            let specs_none = hooks(&d, &none);
            assert_eq!(
                part(&specs_none, &wg.name, Direction::Egress),
                Some(Bundle {
                    hold: None,
                    ..sends.clone()
                }),
                "no wait: every rest at once"
            );
            // It runs once the programs of every device and of the tunnel
            // are in place.
            let inner = wg.bundle[0].inner;
            let place = |there: &mut Actual, name: &str, direction| {
                let state = crate::sys::tc::HookState {
                    hash: Some(specs[&(name.to_string(), direction)].hash()),
                    name: String::new(),
                    own: true,
                    before: Vec::new(),
                };
                let index = there.links[name].index;
                let tc = there.tc.entry(index).or_default();
                tc.tcx.insert(direction, state);
            };
            assert!(!unbundles(&d, &there, &wg));
            for name in devices.iter().copied().chain([tunnel.as_str()]) {
                assert_eq!(
                    bundling(&d, &there, &wg),
                    [(inner, Bundling::Coming)].into()
                );
                place(&mut there, name, Direction::Egress);
            }
            assert_eq!(bundling(&d, &there, &wg), [(inner, Bundling::Runs)].into());
            for name in &devices {
                assert!(!unbundles(&d, &there, &wg));
                place(&mut there, name, Direction::Ingress);
            }
            assert!(unbundles(&d, &there, &wg));
            // A program refused with it: without it, the rest of it stays.
            let lane = wg.lanes[0].name.clone();
            for name in [&wg.name, &lane] {
                let out = (name.clone(), Direction::Egress);
                let mut refused = there.clone();
                refused.hooks_refused = [(specs[&out].hash(), "refused".into())].into();
                // (One with nothing else is gone.)
                let without = HookSpec {
                    bundle: None,
                    ..specs[&out].clone()
                };
                let less = hooks(&d, &refused);
                assert_eq!(
                    less.get(&out),
                    Some(&without).filter(|s| !s.is_empty()),
                    "{name}"
                );
                assert!(bundling(&d, &refused, &wg).is_empty());
            }
            let out = (tunnel.clone(), Direction::Egress);
            let mut refused = there.clone();
            refused.hooks_refused = [(specs[&out].hash(), "refused".into())].into();
            assert!(!later(&hooks(&d, &refused)));
            assert!(bundling(&d, &refused, &wg).is_empty());
            // No BPF: nothing of it.
            there.bpf_unavailable = Some("no BPF".into());
            assert!(bundling(&d, &there, &wg).is_empty());
            assert!(!unbundles(&d, &there, &wg));
        }
    }

    #[test]
    fn trunks_and_tunnels_learn_the_devices_unless_the_kernel_refuses() {
        let mut d = desired("haus3");
        d.learn_devices = true;
        let there = actual(&d, &[]);
        let all = hooks(&d, &there);
        let trunk = ("ens19".to_string(), Direction::Ingress);
        let tunnel = (d.tunnels[0].name.clone(), Direction::Ingress);
        // Untagged frames of the trunk are in VLAN 20 (mapped native).
        let neigh = |untagged_vid, trunk| {
            let bridge = spantree::bridge_id("br0");
            Some(Neigh {
                untagged_vid,
                claims: Some(Claims { bridge, trunk }),
            })
        };
        assert_eq!(all[&trunk].neigh, neigh(Some(20), true));
        assert_eq!(all[&tunnel].neigh, neigh(None, false));
        // Every message of the switches goes through at once.
        let mut pass = d.clone();
        pass.spanning_tree = SpanningTree::Pass;
        let passing = hooks(&pass, &there);
        for port in [&trunk, &tunnel] {
            assert_eq!(passing[port].neigh.unwrap().claims, None);
        }
        assert!(reduced_notes(&d, &there).is_empty());
        // The kernel refused the program of the trunk: it goes without.
        let mut refused = there.clone();
        refused.hooks_refused = [(all[&trunk].hash(), "refused".into())].into();
        let less = hooks(&d, &refused);
        assert_eq!(less[&trunk].neigh, None);
        assert_eq!(less[&trunk].vlan, all[&trunk].vlan);
        assert_eq!(less[&tunnel], all[&tunnel]);
        let notes = reduced_notes(&d, &refused);
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].contains("incoming frames of ens19"), "{notes:?}");
        // heim maps nothing: its trunk has a program for this alone, and
        // none where that was refused.
        let mut d = desired("heim");
        d.learn_devices = true;
        let mut there = actual(&d, &[]);
        let trunk = &hooks(&d, &there)[&("ens19".to_string(), Direction::Ingress)];
        assert_eq!(trunk.neigh, neigh(None, true));
        there.hooks_refused = [(trunk.hash(), "refused".into())].into();
        assert!(!hooks(&d, &there).contains_key(&("ens19".to_string(), Direction::Ingress)));
    }

    /// The untagged fragments of the devices get their tag at the trunk port
    /// only where the bridge hands untagged frames to netfilter, and only
    /// where the port has an untagged VLAN; nothing else changes with it.
    #[test]
    fn untagged_fragments_are_tagged_where_the_bridge_calls_netfilter() {
        let trunk = ("ens19".to_string(), Direction::Ingress);
        for learn_devices in [false, true] {
            let mut d = desired("haus3");
            d.learn_devices = learn_devices;
            let there = actual(&d, &[]);
            let without = hooks(&d, &there);
            assert_eq!(without[&trunk].tag_fragments, None);
            let mut called = there.clone();
            called.bridge_netfilter = true;
            let mut with = hooks(&d, &called);
            let place = with.get_mut(&trunk).unwrap();
            assert_eq!(place.tag_fragments.take(), Some(20), "its PVID");
            assert_eq!(with, without);
        }
        // heim has no untagged VLAN: no program for it.
        let d = desired("heim");
        let mut there = actual(&d, &[]);
        there.bridge_netfilter = true;
        assert!(!hooks(&d, &there).contains_key(&trunk));
    }

    #[test]
    fn a_trunk_with_tagged_vlans_beside_its_untagged_one_guards_its_egress() {
        use crate::sys::VlanFlags;
        let mut d = desired("heim");
        let trunk = |d: &Desired| {
            hooks(d, &actual(d, &[]))
                .get(&("ens19".to_string(), Direction::Egress))
                .is_some_and(|s| s.hops)
        };
        d.trunks[0].vlans = [(1, VlanFlags::NATIVE), (20, VlanFlags::TAGGED)].into();
        assert!(guards_hops(&d.trunks[0]) && trunk(&d), "native and tagged");
        d.trunks[0].vlans = [(20, VlanFlags::TAGGED), (30, VlanFlags::TAGGED)].into();
        assert!(!trunk(&d), "only tagged: nothing leaves untagged");
        d.trunks[0].vlans = [(1, VlanFlags::NATIVE)].into();
        assert!(!trunk(&d), "only untagged");
    }

    #[test]
    fn the_broadcasts_into_trunks_and_tunnels_are_counted_with_storm_off_and_on() {
        use crate::config::Storm;
        use crate::sys::storm::StormLimits;
        for storm in [Storm::Off, Storm::Limit(50)] {
            let mut d = desired("haus3");
            d.learn_devices = true;
            for t in &mut d.tunnels {
                t.storm = StormLimits::of(storm, &Default::default());
            }
            let all = hooks(&d, &actual(&d, &[]));
            let ports = std::iter::once("ens19".to_string())
                .chain(d.tunnels.iter().map(|t| t.name.clone()));
            for port in ports {
                let spec = &all[&(port.clone(), Direction::Ingress)];
                assert!(
                    spec.neigh.is_some() && crate::sys::hookgen::counts(spec),
                    "{port}, {storm:?}"
                );
            }
            let limited = all.values().any(|s| s.storm.is_some());
            assert_eq!(limited, storm != Storm::Off);
        }
    }
}
