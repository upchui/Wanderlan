//! Reconciliation: compare the desired with the actual state and change only
//! what differs.
//!
//! [`plan`] is a pure function from a snapshot of the system to a list of
//! [`Change`]s. [`reconcile`] repeats observe → plan → apply until nothing is
//! left to do, so changes that depend on each other (create a port, then add
//! its VLANs) converge in a few rounds. Applying the same configuration again
//! plans no changes at all.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use crate::api::BpfWay;
use crate::breakout::{PORT_PREFIX, ROUTER_PREFIX, is_breakout_name, is_port_name};
use crate::config::VlanSet;
use crate::datapath::Bundling;
use crate::desired::{Desired, OWNER_ALIAS, SEGMENT_PREFIX, TUNNEL_MTU, WgPeerSpec, WgSpec};
use crate::identity::WgSecret;
use crate::sys::bpf::Access;
use crate::sys::breakout::{BreakoutSpec, BreakoutState};
use crate::sys::hook::{BreakoutHook, HookName, HookSpec};
use crate::sys::nft::NftState;
use crate::sys::nft_ip::{LearnState, LearnTable};
use crate::sys::shape::ShapeState;
use crate::sys::tc::{Direction, IfTc, SwitchFilter, TcRule};
use crate::sys::{
    BridgeOptions, LinkKind, LinkState, LinkUpdate, PortVlans, SysError, System, VlanFlags,
    VxlanParams, WgDevice, WgKey, WgPeerSet, WgPeerState,
};
use crate::topology::{
    is_inner_address, is_lane_name, is_tunnel_name, is_wg_device, is_wireguard_name, lane_of_name,
};

mod hooks;
mod shape;

/// Maximum number of observe/plan/apply rounds before giving up.
pub const MAX_ROUNDS: usize = 8;
/// How long a WireGuard session lives at most: a peer in use renews it
/// before (the clients and servers here all have a keepalive, or their peer
/// has).
const WG_SESSION: Duration = Duration::from_secs(180);
/// How long the packets a WireGuard peer sent before it moved may still
/// come after it said that it moves: it says so at once, its device moves
/// with the change of its system a moment later.
pub const WG_MOVING: Duration = Duration::from_secs(3);

/// A snapshot of the parts of the system wanderlan looks at.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Actual {
    /// All links by name.
    pub links: BTreeMap<String, LinkState>,
    /// VLAN entries by link index.
    pub vlans: BTreeMap<u32, PortVlans>,
    /// The links with an IPv4 address, by index (read only where clients
    /// behind NAT are learned: the uplinks have one).
    pub ipv4: BTreeSet<u32>,
    /// The links with a global or unique local IPv6 address, by index (read
    /// with [`Self::ipv4`]: the uplinks of a network over IPv6 have one).
    pub ipv6: BTreeSet<u32>,
    /// tc state of the links with a clsact qdisc, by index.
    pub tc: BTreeMap<u32, IfTc>,
    /// The nftables table `bridge wanderlan` of older versions, `None` if
    /// there is none (or it could not be read).
    pub nft: Option<NftState>,
    /// Why that table could not be read (e.g. no `nft`): what is in it
    /// stays.
    pub nft_error: Option<String>,
    /// Where the tunnel interfaces send to, by name.
    pub remotes: BTreeMap<String, SocketAddr>,
    /// The tables `ip wanderlan` and `ip6 wanderlan`, `None` if neither
    /// exists.
    pub learn: Option<LearnState>,
    /// Why the table `ip wanderlan` could not be read.
    pub nat_error: Option<String>,
    /// The kernel parts of the breakouts (without their veth pairs).
    pub breakout: BreakoutState,
    /// Why they could not be read.
    pub breakout_error: Option<String>,
    /// The bridge hands its untagged frames to netfilter
    /// ([`crate::sys::breakout::BreakoutOps::bridge_netfilter`]; read only
    /// with breakouts or a box interface).
    pub bridge_netfilter: bool,
    /// Why this kernel runs no BPF programs of wanderlan
    /// ([`crate::sys::hook`]): no MSS clamping, no VLAN mappings, no split
    /// horizon of a site that passes VLANs on, no splitting of packets, no
    /// broadcast DHCP replies, no clients behind NAT, no local breakout.
    pub bpf_unavailable: Option<String>,
    /// The variant of the programs ([`crate::sys::caps`]): direct where the
    /// daemon decided so at its start.
    pub access: Access,
    /// The specs whose direct variant the kernel refused (by the hash of
    /// that variant): they get the helper variant.
    pub direct_refused: BTreeSet<u32>,
    /// The specs whose helper variant the kernel refused too (by the hash
    /// of that variant), and why: the program of a tunnel is loaded without
    /// the blocks of the pacer, one that learns the devices without that,
    /// the program of a tunnel with the split horizon gets only that
    /// ([`crate::datapath::hooks`]).
    pub hooks_refused: BTreeMap<u32, String>,
    /// The hold of the ACKs of the tunnels, an experiment the daemon turned
    /// on ([`crate::sys::win::hold_acks`]): the programs of the tunnels
    /// carry it ([`crate::datapath::hooks`]).
    pub ack_hold: Option<crate::sys::hook::AckHold>,
    /// The detour of the frames the split cannot cut as they are, where the
    /// daemon put its devices in place ([`crate::sys::detour::current`]):
    /// the programs of the tunnels that split send them through it
    /// ([`crate::datapath::hooks`]).
    pub detour: Option<crate::sys::hook::Detour>,
    /// The timer of the bundling between the WireGuard devices, where the
    /// daemon put it in place ([`crate::sys::bundle::current`]): the
    /// programs of the devices cut and bundle
    /// ([`crate::datapath::hooks`]); `None`: the kernel fragments.
    pub bundle: Option<crate::sys::hook::BundleHold>,
    /// The resequencing of striped lanes, an experiment the daemon turned
    /// on ([`crate::sys::lanes::reseq::state`]): the programs of the lanes
    /// stamp and clear ([`crate::datapath::hooks`]).
    pub lane_reseq: Option<crate::sys::hook::LaneReseq>,
    /// The lane relay runs ([`crate::relay::kept_ports`]): the programs of
    /// the lane devices that hand on to the network's device keep its
    /// subflows ([`crate::datapath::hooks`]).
    pub relay_keep: Option<(u16, u16)>,
    /// The peers (inner addresses) whose tunnels intercept the devices'
    /// connections for the lane relay ([`crate::relay::hooked`]): their
    /// programs carry its blocks ([`crate::datapath::hooks`]). `None`: no
    /// program has them.
    pub relay: Option<BTreeSet<Ipv4Addr>>,
    /// The peers (inner addresses, with the index of their range) whose legs
    /// go without the MPTCP option ([`crate::sys::headers::peers`]): the
    /// programs of the WireGuard devices carry that
    /// ([`crate::datapath::hooks`]), the peers on them their ranges.
    pub headers: BTreeMap<Ipv4Addr, u8>,
    /// The root qdiscs (the shapers of the tunnels, [`crate::sys::shape`]).
    pub shape: ShapeState,
    /// The programs go on TCX links ([`crate::sys::tcx`]); else on filters
    /// of `cls_bpf`.
    pub tcx: bool,
    /// The WireGuard devices of wanderlan (its links with such a name, the
    /// lane devices too), by name: key, port and peers, the inner
    /// addresses on them and the routes through them. A link missing here
    /// is no WireGuard device.
    pub wireguard: BTreeMap<String, WgDevice>,
    /// Why they could not be read: nothing of them changes.
    pub wireguard_error: Option<String>,
    /// The lane devices that failed in the reconcile that read this last,
    /// by name, with the error ([`reconcile_seen`] fills it): the lanes
    /// from there on were left out of it (and stay so until the daemon's
    /// offer drops below them).
    pub lanes_failed: BTreeMap<String, String>,
}

impl Actual {
    /// Reads the current state from the system.
    pub async fn observe<N: System>(net: &N) -> Result<Self, SysError> {
        Self::observe_with(net, None, false, None).await
    }

    /// Reads the current state. The kernel parts of the breakouts are read
    /// with `breakout` (the sysctls they set, see
    /// [`Desired::breakout_sysctls`]) or while interfaces of a breakout are
    /// left; a site without one never pays for them. The interfaces with an
    /// IPv4 address only where `uplinks` are needed (clients behind NAT are
    /// learned, see [`crate::datapath`]). The tc state of the interfaces
    /// wanderlan may put programs on ([`tc_places`]: those of `places`, the
    /// trunk ports, and its own) and of those where something of it is
    /// ([`crate::sys::tc::TcOps::tc_state_in`]); `None`: of every interface.
    pub async fn observe_with<N: System>(
        net: &N,
        breakout: Option<&[String]>,
        uplinks: bool,
        places: Option<&BTreeSet<String>>,
    ) -> Result<Self, SysError> {
        let links = links_by_name(net).await?;
        // The kernel names the port only where it is not the interface's.
        // A change that did not finish leaves the old address first: it is
        // set anew (which removes the others). Only those of our tunnels:
        // those of other software (flannel, Cilium) are none of ours, and
        // one that goes meanwhile stops nothing.
        let mut remotes = BTreeMap::new();
        for l in links.values().filter(|l| is_owned(l)) {
            if let LinkKind::Vxlan(params) = l.kind
                && let Some((address, port)) = net.tunnel_remote(l.index).await?
            {
                remotes.insert(
                    l.name.clone(),
                    SocketAddr::new(address, port.unwrap_or(params.port)),
                );
            }
        }
        let mut wireguard = BTreeMap::new();
        let mut wireguard_error = None;
        for l in links
            .values()
            .filter(|l| is_owned(l) && is_wg_device(&l.name))
        {
            match net.wireguard(l.index).await {
                Ok(Some(device)) => {
                    wireguard.insert(l.name.clone(), device);
                }
                Ok(None) => {}
                Err(e) => wireguard_error = Some(e.to_string()),
            }
        }
        let vlans = net.port_vlans().await?;
        let (ipv4, ipv6) = if uplinks {
            net.address_links().await?
        } else {
            (BTreeSet::new(), BTreeSet::new())
        };
        let addressed: BTreeSet<u32> = ipv4.union(&ipv6).copied().collect();
        let tc = match places {
            Some(places) => {
                net.tc_state_in(&tc_places(&links, places, &addressed))
                    .await?
            }
            None => net.tc_state().await?,
        };
        // The table `bridge wanderlan` only holds what older versions left
        // (see `plan`): not read, it stays.
        let (nft, nft_error) = match net.nft_state().await {
            Ok(nft) => (nft, None),
            Err(e) => (None, Some(e.to_string())),
        };
        let (learn, nat_error) = match net.learn_state().await {
            Ok(learn) => (learn, None),
            Err(e) => (None, Some(e.to_string())),
        };
        let left = links
            .values()
            .any(|l| is_owned(l) && is_breakout_name(&l.name));
        let boxed = || {
            links
                .values()
                .any(|l| is_owned(l) && crate::boxif::is_port_name(&l.name))
        };
        let bridge_netfilter = (breakout.is_some() || boxed()) && net.bridge_netfilter();
        let (breakout, breakout_error) = match breakout {
            Some(sysctls) => net.breakout_state(sysctls).await,
            None if left => net.breakout_state(&[]).await,
            None => Ok(BreakoutState::default()),
        }
        .map_or_else(
            |e| (BreakoutState::default(), Some(e.to_string())),
            |state| (state, None),
        );
        Ok(Self {
            links,
            vlans,
            ipv4,
            ipv6,
            tc,
            nft,
            nft_error,
            remotes,
            learn,
            nat_error,
            breakout,
            breakout_error,
            bridge_netfilter,
            bpf_unavailable: net.bpf_unavailable(),
            access: match net.bpf_access().map(|a| a.way) {
                Some(BpfWay::Direct) => Access::Direct,
                _ => Access::Helper,
            },
            direct_refused: net.direct_refused(),
            hooks_refused: net.hooks_refused(),
            ack_hold: crate::sys::win::hold_acks(),
            detour: crate::sys::detour::current(),
            bundle: crate::sys::bundle::current(),
            lane_reseq: crate::sys::lanes::reseq::state(),
            relay_keep: crate::relay::kept_ports(),
            relay: crate::relay::hooked(),
            headers: crate::sys::headers::peers(),
            shape: net.shape_state().await,
            tcx: net.tcx(),
            wireguard,
            wireguard_error,
            lanes_failed: BTreeMap::new(),
        })
    }

    fn by_index(&self, index: u32) -> Option<&LinkState> {
        self.links.values().find(|l| l.index == index)
    }

    fn vlans_of(&self, link: &LinkState) -> PortVlans {
        self.vlans.get(&link.index).cloned().unwrap_or_default()
    }
}

/// Returns true if wanderlan created this link.
pub fn is_owned(link: &LinkState) -> bool {
    crate::desired::is_owner_alias(link.alias.as_deref())
}

/// True for a tunnel inside WireGuard: it sends from an inner address.
fn inside_wireguard(params: &VxlanParams) -> bool {
    matches!(params.local, Some(IpAddr::V4(a)) if is_inner_address(&a))
}

/// The interfaces wanderlan may put a program on (see
/// [`crate::datapath::hooks`]), by index: its own (bridges, tunnels,
/// breakouts) and those named so, the ports of its bridges, `places` (the
/// trunk ports) and `uplinks` (the interfaces with an IPv4 address, where
/// they are read). The tc state of no other is read in a reconcile but
/// where something of wanderlan's was found ([`Actual::observe_with`]).
fn tc_places(
    links: &BTreeMap<String, LinkState>,
    places: &BTreeSet<String>,
    uplinks: &BTreeSet<u32>,
) -> BTreeSet<u32> {
    let bridges: BTreeSet<u32> = links
        .values()
        .filter(|l| is_owned(l) && matches!(l.kind, LinkKind::Bridge(_)))
        .map(|l| l.index)
        .collect();
    links
        .values()
        .filter(|l| {
            is_owned(l)
                || is_tunnel_name(&l.name)
                || is_breakout_name(&l.name)
                || places.contains(&l.name)
                || uplinks.contains(&l.index)
                || l.master.is_some_and(|m| bridges.contains(&m))
        })
        .map(|l| l.index)
        .collect()
}

/// One change to the system.
// (A program's spec is the large one; a plan holds a few dozen changes.)
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// Create the bridge.
    CreateBridge {
        name: String,
        options: BridgeOptions,
    },
    /// Change bridge options.
    SetBridgeOptions {
        name: String,
        options: BridgeOptions,
    },
    /// Create a tunnel (VXLAN); where it sends to follows (see
    /// [`Change::SetRemote`]).
    CreateTunnel {
        name: String,
        peer: String,
        params: VxlanParams,
        /// With a UDP checksum outside
        /// ([`crate::desired::TunnelSpec::udp_csum`]).
        udp_csum: bool,
        /// Its alias ([`crate::desired::tunnel_alias`]).
        alias: String,
    },
    /// Set the alias of a tunnel: its peer has another name.
    SetAlias { name: String, alias: String },
    /// Set where a tunnel sends to, in place (the port, its VLANs and
    /// counters stay); `None`: nowhere.
    SetRemote {
        name: String,
        remote: Option<SocketAddr>,
    },
    /// Create the WireGuard device of a network (its key, port, peers,
    /// address and routes follow, see [`WgSpec`]).
    CreateWireguard {
        name: String,
        alias: String,
        mtu: u32,
    },
    /// Set the private key and the port of a WireGuard device (port 0: one
    /// of the kernel's choice, for a moment, see [`ports_in_order`]).
    SetWireguard {
        name: String,
        private_key: WgSecret,
        port: u16,
    },
    /// Add new peers to the WireGuard devices of a network with lanes, in
    /// this order (device, peer): remote by remote, each on the network's
    /// device and then on its lanes. WireGuard runs the sending of each
    /// peer on a CPU by the order the peers of the box were made in, so
    /// the lanes of one remote, made one after the other, land on
    /// different CPUs.
    AddWgPeers { peers: Vec<(String, WgPeerSpec)> },
    /// Add or change the peers `upsert` of a WireGuard device, and remove
    /// those with the keys `remove` (with their sessions).
    SetWgPeers {
        name: String,
        upsert: Vec<WgPeerSpec>,
        remove: Vec<WgKey>,
    },
    /// Put the inner address of the site on its WireGuard device.
    AddInnerAddress { name: String, address: Ipv4Addr },
    /// Take an inner address that is not the site's off its WireGuard
    /// device.
    DelInnerAddress { name: String, address: Ipv4Addr },
    /// Route the inner address of a peer through the WireGuard device, with
    /// the MTU of its path where its tunnel splits between the boxes
    /// (replacing a route there with another MTU).
    AddInnerRoute {
        name: String,
        address: Ipv4Addr,
        peer: String,
        mtu: Option<u16>,
    },
    /// Remove a route to an inner address through the WireGuard device.
    DelInnerRoute { name: String, address: Ipv4Addr },
    /// Write the exceptions of connection tracking of the tunnels (table
    /// `ip wanderlan`), and remove what older versions had there.
    SetLearn { table: LearnTable },
    /// Write the rules of the guard of the path MTU alone (a new floor or
    /// other ports; their chain in the tables `ip wanderlan` and `ip6
    /// wanderlan`), where all else of the tables holds.
    SetPmtu { table: LearnTable },
    /// Delete the table `ip wanderlan`.
    DeleteLearn,
    /// Create the veth pair of a breakout.
    CreateVeth {
        router: String,
        port: String,
        mac: [u8; 6],
    },
    /// Put the breakouts whose veth pairs are in place in the kernel (and
    /// remove the rest): all but the programs that send frames to their
    /// routers ([`crate::sys::breakout::BreakoutOps::set_breakout`]).
    SetBreakout { specs: Vec<BreakoutSpec> },
    /// Remove everything of the breakouts but their veth pairs.
    DeleteBreakout {
        /// Its connections outlive that for so many seconds
        /// ([`crate::sys::pause`]).
        pause: Option<u32>,
    },
    /// Delete a link created by wanderlan.
    DeleteLink { name: String, reason: String },
    /// Set the MTU of a link.
    SetMtu { name: String, mtu: u32 },
    /// Attach a link to the bridge.
    Attach { name: String, bridge: String },
    /// Take an interface that is no longer a trunk port off our bridge.
    Detach { name: String },
    /// Set split-horizon isolation of a bridge port.
    SetIsolated { name: String, isolated: bool },
    /// Bring a link up or down.
    SetUp {
        name: String,
        up: bool,
        reason: Option<String>,
    },
    /// Add or update VLAN entries of a port.
    AddVlans {
        port: String,
        vlans: Vec<(u16, VlanFlags)>,
    },
    /// Remove VLAN entries from a port.
    DelVlans { port: String, vids: Vec<u16> },
    /// Add a clsact qdisc (for the BPF programs).
    AddClsact { dev: String },
    /// Remove the clsact qdisc.
    DelClsact { dev: String },
    /// Put the BPF program for `spec` in place on `dev` (in the direction
    /// of the spec, see [`crate::sys::hook`]), replacing the one there
    /// (`old`, what its name says; or the one it takes over from the other
    /// way, see [`Change::DelHook`]): on a TCX link where `tcx`, else on a
    /// filter of `cls_bpf`.
    SetHook {
        dev: String,
        spec: HookSpec,
        old: Option<HookName>,
        tcx: bool,
    },
    /// Remove the program of a direction (`old`, what its name says): its
    /// TCX link where `tcx`, else its filter. `moved`: the program goes on
    /// the other way ([`Change::SetHook`] of the same interface and
    /// direction).
    DelHook {
        dev: String,
        direction: Direction,
        old: Option<HookName>,
        tcx: bool,
        moved: bool,
    },
    /// Remove a flower rule an older version left.
    DelTcRule { dev: String, rule: TcRule },
    /// Remove the filter an older version had for splitting packets.
    DelOldFrag { dev: String },
    /// Remove the counter of a speed test a stopped daemon left.
    DelOldSpeed { dev: String },
    /// Remove a filter of the switch check: one a daemon before left (or,
    /// in the teardown, one of this daemon).
    DelSwitch { dev: String, filter: SwitchFilter },
    /// Delete the nftables table `bridge wanderlan` of older versions.
    DeleteNftTable,
    /// Put wanderlan's cake on a tunnel at `rate` (bit/s), with four tins
    /// (`diffserv4`: VLANs have a class) or one, in the place of the
    /// kernel's default or of wanderlan's fq (in one request), or change the
    /// one there ([`crate::sys::shape`]).
    SetShaper {
        dev: String,
        rate: u64,
        diffserv4: bool,
        /// The encapsulation of the tunnel ([`crate::mtu::Encap::overhead`]).
        overhead: u16,
    },
    /// Remove wanderlan's cake from a tunnel.
    DelShaper { dev: String },
    /// Put wanderlan's fq on a tunnel, in the place of the kernel's default
    /// or of wanderlan's cake (in one request), or change the one there.
    SetFq {
        dev: String,
        options: crate::sys::shape::FqOptions,
    },
    /// Remove wanderlan's fq from a tunnel.
    DelFq { dev: String },
}

fn vid_list(vids: impl IntoIterator<Item = u16>) -> String {
    let mut set = VlanSet::new();
    for v in vids {
        // VLAN IDs in the system are always valid, insertion cannot fail.
        let _ = set.insert_checked(i64::from(v));
    }
    set.to_string()
}

/// The floors of the guard of the path MTU in words: "1420 bytes over
/// IPv4 and 1281 bytes over IPv6".
fn pmtu_floors(shield: &crate::sys::nft_ip::Shield) -> String {
    let floors: Vec<String> = [(&shield.pmtu, "IPv4"), (&shield.pmtu6, "IPv6")]
        .into_iter()
        .filter_map(|(g, family)| {
            let floor = g.as_ref()?.floor(family == "IPv6");
            Some(format!("{floor} bytes over {family}"))
        })
        .collect();
    floors.join(" and ")
}

impl fmt::Display for Change {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CreateBridge { name, options } => write!(
                f,
                "Creating bridge {name} with VLAN filtering, STP off and no default VLAN{}",
                if options.vlan_stats {
                    ", counting the traffic per VLAN"
                } else {
                    ""
                }
            ),
            Self::SetBridgeOptions { name, options } => write!(
                f,
                "Setting bridge {name} options (VLAN filtering {}, STP {}, default VLAN {})",
                on_off(options.vlan_filtering),
                on_off(options.stp),
                options.default_pvid
            ),
            Self::SetAlias { name, alias } => write!(f, "Labelling {name} \"{alias}\""),
            Self::CreateTunnel {
                name,
                peer,
                params,
                udp_csum,
                ..
            } => write!(
                f,
                "Creating VXLAN tunnel {name} to site \"{peer}\" (VNI {}, UDP {}, {}{}{})",
                params.vni,
                params.port,
                match params.source_port {
                    _ if inside_wireguard(params) => "inside WireGuard",
                    Some(_) => "through NAT",
                    None => "direct",
                },
                match params.local {
                    Some(IpAddr::V6(local)) => format!(", over IPv6 from {local}"),
                    Some(local) => format!(", from {local}"),
                    None => String::new(),
                },
                if *udp_csum {
                    ", with a UDP checksum"
                } else {
                    ""
                }
            ),
            Self::SetRemote {
                name,
                remote: Some(remote),
            } => write!(f, "Tunnel {name} sends to {remote}"),
            Self::SetRemote { name, remote: None } => {
                write!(f, "Tunnel {name} sends nowhere until its client is seen")
            }
            Self::CreateWireguard { name, mtu, .. } if is_lane_name(name) => write!(
                f,
                "Creating WireGuard device {name} for a lane of the encrypted tunnels (MTU {mtu})"
            ),
            Self::CreateWireguard { name, mtu, .. } => write!(
                f,
                "Creating WireGuard device {name} for the encrypted tunnels (MTU {mtu})"
            ),
            Self::AddWgPeers { peers } => {
                let parts: Vec<String> = peers
                    .iter()
                    .map(|(dev, p)| match p.set.endpoint {
                        Some(at) => format!("{dev}: peer \"{}\" at {at}", p.peer_name),
                        None => format!(
                            "{dev}: peer \"{}\" (where its handshakes come from)",
                            p.peer_name
                        ),
                    })
                    .collect();
                write!(f, "WireGuard peers {}", parts.join(", "))
            }
            Self::SetWireguard { name, port: 0, .. } => write!(
                f,
                "Taking WireGuard device {name} off its UDP port for a moment (another one gets that port)"
            ),
            Self::SetWireguard { name, port, .. } => {
                write!(
                    f,
                    "Setting the key and UDP port {port} of WireGuard device {name}"
                )
            }
            Self::SetWgPeers {
                name,
                upsert,
                remove,
            } => {
                let mut parts: Vec<String> = upsert
                    .iter()
                    .map(|p| match p.set.endpoint {
                        Some(at) => format!("peer \"{}\" at {at}", p.peer_name),
                        None => {
                            format!("peer \"{}\" (where its handshakes come from)", p.peer_name)
                        }
                    })
                    .collect();
                if !remove.is_empty() {
                    parts.push(format!(
                        "{} peer{} removed",
                        remove.len(),
                        if remove.len() == 1 { "" } else { "s" }
                    ));
                }
                write!(f, "WireGuard device {name}: {}", parts.join(", "))
            }
            Self::AddInnerAddress { name, address } => write!(f, "Adding {address}/32 to {name}"),
            Self::DelInnerAddress { name, address } => {
                write!(f, "Removing {address}/32 from {name}")
            }
            Self::AddInnerRoute {
                name,
                address,
                peer,
                mtu,
            } => write!(
                f,
                "Routing {address} (site \"{peer}\") through {name}{}",
                mtu.map_or_else(String::new, |m| format!(
                    " with MTU {m} (its tunnel packets split between the boxes)"
                ))
            ),
            Self::DelInnerRoute { name, address } => {
                write!(f, "No route to {address} through {name} any more")
            }
            Self::DeleteLink { name, reason } => write!(f, "Deleting interface {name} ({reason})"),
            Self::SetMtu { name, mtu } => write!(f, "Setting MTU of {name} to {mtu}"),
            Self::Attach { name, bridge } => write!(f, "Attaching {name} to bridge {bridge}"),
            Self::Detach { name } => {
                write!(f, "Taking {name} off its bridge (no longer a trunk port)")
            }
            Self::SetIsolated {
                name,
                isolated: true,
            } => write!(
                f,
                "Isolating port {name} (split horizon: frames from one tunnel never enter another)"
            ),
            Self::SetIsolated {
                name,
                isolated: false,
            } => {
                write!(f, "Removing isolation from port {name}")
            }
            Self::SetUp { name, up, reason } => {
                write!(f, "Bringing {name} {}", if *up { "up" } else { "down" })?;
                if let Some(reason) = reason {
                    write!(f, " ({reason})")?;
                }
                Ok(())
            }
            Self::AddVlans { port, vlans } => {
                let mut by_flags: BTreeMap<VlanFlags, Vec<u16>> = BTreeMap::new();
                for (vid, flags) in vlans {
                    by_flags.entry(*flags).or_default().push(*vid);
                }
                let parts: Vec<String> = by_flags
                    .into_iter()
                    .map(|(flags, vids)| format!("{} ({flags})", vid_list(vids)))
                    .collect();
                write!(f, "Adding VLANs {} to port {port}", parts.join(", "))
            }
            Self::DelVlans { port, vids } => write!(
                f,
                "Removing VLANs {} from port {port}",
                vid_list(vids.iter().copied())
            ),
            Self::AddClsact { dev } => write!(f, "Adding a clsact qdisc to {dev}"),
            Self::DelClsact { dev } => write!(f, "Removing the clsact qdisc from {dev}"),
            Self::SetHook {
                dev,
                spec,
                old,
                tcx,
            } => {
                let mut parts = vec![spec.describe()];
                if let Some(old) = old {
                    parts.extend(dropped(old, Some(spec)));
                }
                let via = if *tcx { " (TCX)" } else { "" };
                write!(f, "On {dev}{via}: {}", parts.join("; "))
            }
            Self::DelHook {
                dev,
                direction,
                tcx,
                moved: true,
                ..
            } => {
                let (from, to) = if *tcx {
                    ("its TCX link", "a filter of cls_bpf")
                } else {
                    ("its filter of cls_bpf", "a TCX link")
                };
                write!(
                    f,
                    "On {dev}: the BPF program for {} frames moves from {from} to {to}",
                    direction.frames()
                )
            }
            Self::DelHook {
                dev,
                direction,
                old,
                ..
            } => {
                let parts = old
                    .as_ref()
                    .map(|old| dropped(old, None))
                    .unwrap_or_default();
                if parts.is_empty() {
                    write!(
                        f,
                        "On {dev}: nothing of wanderlan for {} frames any more",
                        direction.frames()
                    )
                } else {
                    write!(f, "On {dev}: {}", parts.join("; "))
                }
            }
            Self::DelTcRule { dev, rule } => {
                write!(
                    f,
                    "On {dev}: no longer {rule} (a tc rule of an older version)"
                )
            }
            Self::DelOldFrag { dev } => write!(
                f,
                "On {dev}: no longer the filter that splits packets (a filter of an older version)"
            ),
            Self::DelOldSpeed { dev } => write!(
                f,
                "On {dev}: no longer the counter of a speed test (left by a daemon stopped during the test)"
            ),
            Self::DelSwitch { dev, filter } => write!(f, "On {dev}: no longer {filter}"),
            Self::DeleteNftTable => write!(f, "Deleting nftables table bridge wanderlan"),
            Self::SetLearn { table } => {
                let list = |ports: BTreeSet<u16>| {
                    ports
                        .iter()
                        .map(u16::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                let devices = |dev: &String, lanes: &[String]| {
                    std::iter::once(dev)
                        .chain(lanes)
                        .map(String::as_str)
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                let tables = if table.has_v6() {
                    "tables ip and ip6 wanderlan"
                } else {
                    "table ip wanderlan"
                };
                let mut parts = Vec::new();
                if !table.guards.is_empty() {
                    let guards: Vec<String> = table
                        .guards
                        .iter()
                        .map(|g| format!("UDP {} only from {}", g.port, devices(&g.dev, &g.lanes)))
                        .chain(table.frag_guards.iter().map(|g| {
                            format!(
                                "IPv4 fragments to {} only from {}",
                                g.address,
                                devices(&g.dev, &g.lanes)
                            )
                        }))
                        .collect();
                    parts.push(format!(
                        "guarding the tunnels inside WireGuard ({})",
                        guards.join(", ")
                    ));
                }
                let shield = &table.shield;
                if shield.wireguard {
                    parts.push("forwarding nothing into WireGuard".to_string());
                }
                let plain: BTreeSet<u16> = shield.plain.union(&shield.plain6).copied().collect();
                if !plain.is_empty() {
                    parts.push(format!(
                        "keeping what the box sends to itself from the plain tunnels on UDP {}",
                        list(plain)
                    ));
                }
                if !shield.peers.is_empty() {
                    let peers: Vec<String> = shield.peers.iter().map(ToString::to_string).collect();
                    parts.push(format!(
                        "keeping what the box forwards from the plain tunnels' peers at {}",
                        peers.join(", ")
                    ));
                }
                if shield.pmtu.is_some() || shield.pmtu6.is_some() {
                    parts.push(format!(
                        "dropping ICMP that would lower the path MTU of its ports and to its peers below {}",
                        pmtu_floors(shield)
                    ));
                }
                let senders: BTreeSet<u16> = shield.senders.iter().map(|s| s.port).collect();
                if !senders.is_empty() {
                    parts.push(format!(
                        "taking only each peer's own tunnel at UDP {}",
                        list(senders)
                    ));
                }
                let notrack: BTreeSet<u16> = [
                    &table.notrack,
                    &table.notrack6,
                    &table.notrack_out,
                    &table.notrack_out6,
                ]
                .into_iter()
                .flatten()
                .copied()
                .collect();
                if !notrack.is_empty() {
                    parts.push(format!(
                        "letting the tunnels on UDP {} skip connection tracking",
                        list(notrack)
                    ));
                }
                write!(f, "{} ({tables})", crate::api::sentence(&parts.join(", ")))
            }
            Self::SetPmtu { table } => {
                let tables = if table.has_v6() {
                    "tables ip and ip6 wanderlan"
                } else {
                    "table ip wanderlan"
                };
                write!(
                    f,
                    "Dropping ICMP that would lower the path MTU of its ports and to its peers below {} ({tables})",
                    pmtu_floors(&table.shield)
                )
            }
            Self::DeleteLearn => write!(f, "Deleting nftables table ip wanderlan"),
            Self::CreateVeth { router, port, .. } => write!(
                f,
                "Creating the breakout interfaces {router} (to the uplink) and {port} (bridge port)"
            ),
            Self::SetBreakout { specs } if specs.is_empty() => {
                write!(f, "Removing the local breakout")
            }
            Self::SetBreakout { specs } => {
                let parts: Vec<String> = specs.iter().map(describe_breakout).collect();
                write!(f, "Local breakout: {}", parts.join("; "))
            }
            Self::DeleteBreakout { .. } => write!(
                f,
                "Removing the local breakout (nftables table inet {}, routing rules, sysctls)",
                crate::sys::breakout::TABLE
            ),
            Self::SetShaper {
                dev,
                rate,
                diffserv4,
                ..
            } => write!(
                f,
                "Shaping {dev} to {} (cake, {})",
                crate::config::format_rate(*rate),
                if *diffserv4 {
                    "diffserv4: the classes of the VLANs"
                } else {
                    "besteffort"
                }
            ),
            Self::DelShaper { dev } => write!(f, "Removing the shaper (cake) from {dev}"),
            Self::SetFq { dev, options } => write!(
                f,
                "Pacing {dev} (fq, limit {}, flow_limit {})",
                options.limit, options.flow_limit
            ),
            Self::DelFq { dev } => write!(f, "Removing the pacer (fq) from {dev}"),
        }
    }
}

/// One breakout for the log: VLAN, where each family leaves.
fn describe_breakout(spec: &BreakoutSpec) -> String {
    let family = |r: &Result<crate::sys::breakout::Egress, String>| match r {
        Ok(e) => format!("out of {}", e.dev()),
        Err(why) => format!("through the tunnel ({why})"),
    };
    format!(
        "VLAN {} on {}: IPv4 {}, IPv6 {}",
        spec.vid,
        spec.bridge,
        family(&spec.v4),
        family(&spec.v6)
    )
}

fn on_off(v: bool) -> &'static str {
    if v { "on" } else { "off" }
}

/// What a program (`old`, by its name) did that `new` no longer does, in
/// the words of the filters of older versions.
fn dropped(old: &HookName, new: Option<&HookSpec>) -> Vec<String> {
    let mut out = Vec::new();
    if old.vlan && new.is_none_or(|n| n.vlan.is_empty()) {
        out.push(format!(
            "no VLAN rules for {} frames any more",
            old.direction.frames()
        ));
    }
    if old.split && new.is_none_or(|n| n.split.is_empty()) {
        out.push("VLANs of the split horizon passed on here again".into());
    }
    if old.dhcp && new.is_none_or(|n| n.dhcp.is_empty()) {
        out.push("DHCP broadcasts no longer ask for broadcast replies".into());
    }
    if old.mss.is_some() && new.is_none_or(|n| n.mss.is_none()) {
        out.push("TCP SYNs no longer clamped".into());
    }
    if old.frag.is_some() && new.is_none_or(|n| n.frag.is_none()) {
        out.push("packets larger than the path are fragmented outside again".into());
    }
    if let Some(port) = old.nat
        && new.is_none_or(|n| n.nat.is_none())
    {
        out.push(format!(
            "tunnel packets no longer leave from port {port} only"
        ));
    }
    if old.learn && new.is_none_or(|n| n.learn.is_none()) {
        out.push("keepalives of the clients behind NAT no longer tell where they are".into());
    }
    if old.breakout && new.is_none_or(|n| n.breakout == BreakoutHook::default()) {
        out.push("the local breakout no longer here".into());
    }
    out
}

/// Reasons why the desired state cannot be reached safely.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PlanError {
    /// An interface with a name wanderlan needs exists and is not ours.
    #[error(
        "interface {0} already exists and was not created by wanderlan; remove or rename it, wanderlan will not touch it"
    )]
    Foreign(String),
    /// An interface with the name of the bridge of the default trunk exists
    /// and is not ours.
    #[error(
        "interface {0} already exists and was not created by wanderlan; give wanderlan's bridge another name (`wanderlan settings bridge <name>`; before the setup `bridge = \"<name>\"` in local.toml), or remove or rename it, wanderlan will not touch it"
    )]
    ForeignBridge(String),
    /// The configured trunk interface does not exist.
    #[error("trunk interface {0} does not exist")]
    TrunkMissing(String),
    /// The trunk is attached to another bridge or bond.
    #[error("trunk interface {trunk} is already attached to {master}; detach it first")]
    TrunkEnslaved { trunk: String, master: String },
    /// The split horizon of a site that passes VLANs on between server
    /// tunnels needs BPF programs, which this kernel does not run.
    #[error("the split horizon needs BPF programs (cls_bpf), which this kernel does not run: {0}")]
    SplitHorizon(String),
    /// VLAN mappings need BPF programs, which this kernel does not run.
    #[error("VLAN mappings need BPF programs (cls_bpf), which this kernel does not run: {0}")]
    Vlan(String),
    /// A filter of someone else is in the place of the program a feature
    /// needs, or a classic `ingress` qdisc in the place of clsact (neither
    /// is ever replaced).
    #[error(
        "{what} on {dev} {} the BPF program of wanderlan for {} frames, but {}; remove it, wanderlan will not touch it",
        // "VLAN mappings need", "the split horizon needs".
        if what.ends_with('s') { "need" } else { "needs" },
        direction.frames(),
        taken_by(*ingress_qdisc)
    )]
    HookTaken {
        dev: String,
        direction: Direction,
        what: &'static str,
        /// A classic `ingress` qdisc, not a filter.
        ingress_qdisc: bool,
    },
}

/// What keeps the programs of wanderlan off an interface, for texts.
fn taken_by(ingress_qdisc: bool) -> String {
    if ingress_qdisc {
        "a classic ingress qdisc is on it (no clsact qdisc can be added)".into()
    } else {
        format!(
            "another filter is in its place (tc priority {:#x}, handle {})",
            crate::sys::hook::HOOK_PRIO,
            crate::sys::hook::HOOK_HANDLE
        )
    }
}

/// Computes the changes needed to get from `actual` to `desired`.
pub fn plan(desired: &Desired, actual: &Actual) -> Result<Vec<Change>, PlanError> {
    let mut deletes = Vec::new();
    let mut tunnel_changes = Vec::new();
    let mut bridge_changes = Vec::new();
    let mut creates = Vec::new();
    let mut settings = Vec::new();
    let mut vlan_dels = Vec::new();
    let mut vlan_adds = Vec::new();
    let mut ups = Vec::new();

    // Bridges: one per trunk (segment).
    let options = desired.bridge_options;
    let wanted_bridges: BTreeSet<&str> = desired.bridges().collect();
    // The bridge of the default trunk (`bridge` in local.toml).
    let default_bridge = desired
        .default_trunk()
        .map(|t| t.bridge.as_str())
        .filter(|b| !b.starts_with(SEGMENT_PREFIX));
    let mut bridge_index: BTreeMap<&str, u32> = BTreeMap::new();
    let mut rebuild = Vec::new();
    for name in desired.bridges() {
        let create = Change::CreateBridge {
            name: name.to_string(),
            options,
        };
        match actual.links.get(name) {
            Some(link) if !is_owned(link) && Some(name) == default_bridge => {
                return Err(PlanError::ForeignBridge(link.name.clone()));
            }
            Some(link) if !is_owned(link) => return Err(PlanError::Foreign(link.name.clone())),
            Some(link) => match &link.kind {
                LinkKind::Bridge(has) => {
                    bridge_index.insert(name, link.index);
                    if options.vlan_stats && !has.vlan_stats {
                        // The kernel takes the per-port counters only while
                        // no port has VLANs: build the bridge anew, once.
                        // Its ports are attached again in the next round.
                        rebuild.push(Change::DeleteLink {
                            name: link.name.clone(),
                            reason: "a new bridge counts the traffic per VLAN; once".into(),
                        });
                        rebuild.push(create);
                    } else {
                        // The counters stay as the bridge was built: a change
                        // cannot alter them, so they do not count here.
                        let wanted = BridgeOptions {
                            vlan_stats: has.vlan_stats,
                            ..options
                        };
                        if *has != wanted {
                            bridge_changes.push(Change::SetBridgeOptions {
                                name: link.name.clone(),
                                options: wanted,
                            });
                        }
                    }
                }
                _ => {
                    deletes.push(Change::DeleteLink {
                        name: link.name.clone(),
                        reason: "it is not a bridge".into(),
                    });
                    bridge_changes.push(create);
                }
            },
            None => bridge_changes.push(create),
        }
    }
    // Rebuilt bridges lose their ports: nothing else this round, the next
    // one plans against the new bridges.
    if !rebuild.is_empty() {
        return Ok(rebuild);
    }
    // Our bridges: ports may move between them. Bridges whose trunk is no
    // longer used are removed, and the bridge of the default trunk under
    // its old name: the new one is made above, its ports move there.
    let mut owned_bridges: BTreeSet<u32> = BTreeSet::new();
    for link in actual.links.values() {
        if !is_owned(link) || !matches!(link.kind, LinkKind::Bridge(_)) {
            continue;
        }
        owned_bridges.insert(link.index);
        if !wanted_bridges.contains(link.name.as_str()) {
            let reason = match default_bridge {
                Some(now) if !link.name.starts_with(SEGMENT_PREFIX) => format!(
                    "the bridge of the default trunk is {now} now; its ports are off a bridge until they are attached there"
                ),
                _ => "no tunnel uses its trunk any more".into(),
            };
            deletes.push(Change::DeleteLink {
                name: link.name.clone(),
                reason,
            });
        }
    }

    // Stale or changed tunnels.
    let wanted: BTreeMap<&str, _> = desired
        .tunnels
        .iter()
        .map(|t| (t.name.as_str(), t))
        .collect();
    for link in actual.links.values() {
        if !is_owned(link) || !is_tunnel_name(&link.name) {
            continue;
        }
        match (wanted.get(link.name.as_str()), &link.kind) {
            (None, _) => deletes.push(Change::DeleteLink {
                name: link.name.clone(),
                reason: "the site is no longer a peer".into(),
            }),
            // VNI, port and source port are fixed in the kernel: built anew.
            // So is the UDP checksum (`udp_csum` of the spec), but it is not
            // read back and never rebuilds a tunnel: one whose underlay
            // changes (from WireGuard to Ethernet or back) keeps the one it
            // was made with until it is made anew for another reason, at the
            // latest at the next start (every stop removes the tunnels). It
            // works either way; only the cost differs.
            (Some(spec), LinkKind::Vxlan(params)) if *params != spec.params => {
                let reason = if inside_wireguard(params) != spec.encap.wireguard {
                    "its encryption changes"
                } else if params.vni != spec.params.vni {
                    "its VNI changes (from the identities of the two sites)"
                } else if params.port != spec.params.port {
                    "the tunnel port changes"
                } else if params.local != spec.params.local {
                    "its address family or its own address changes"
                } else {
                    "its tunnel mode changes"
                };
                deletes.push(Change::DeleteLink {
                    name: link.name.clone(),
                    reason: reason.into(),
                });
            }
            // Where it sends to changes in place.
            (Some(spec), LinkKind::Vxlan(_)) => {
                if actual.remotes.get(&link.name) != spec.remote.as_ref() {
                    tunnel_changes.push(Change::SetRemote {
                        name: link.name.clone(),
                        remote: spec.remote,
                    });
                }
            }
            (Some(_), _) => deletes.push(Change::DeleteLink {
                name: link.name.clone(),
                reason: "it is not a VXLAN interface".into(),
            }),
        }
    }
    // The WireGuard devices of the encrypted tunnels, one per network with
    // such a tunnel; others of ours go (after their tunnels, above). Not
    // read: nothing of them changes.
    let mut wg_changes = Vec::new();
    if actual.wireguard_error.is_none() {
        for link in actual.links.values() {
            if is_owned(link)
                && is_wireguard_name(&link.name)
                && !desired.wireguard.iter().any(|w| w.name == link.name)
            {
                deletes.push(Change::DeleteLink {
                    name: link.name.clone(),
                    reason: "no tunnel of its network is encrypted any more".into(),
                });
            }
            if is_owned(link)
                && is_lane_name(&link.name)
                && !desired
                    .wireguard
                    .iter()
                    .any(|w| w.lanes.iter().any(|l| l.name == link.name))
            {
                deletes.push(Change::DeleteLink {
                    name: link.name.clone(),
                    reason: "no tunnel has its lane any more".into(),
                });
            }
        }
        for spec in crate::datapath::with_ranges(desired, actual).iter() {
            let bundling = crate::datapath::bundling(desired, actual, spec);
            if !spec.lanes.is_empty() {
                wg_changes.extend(wireguard_with_lanes(spec, actual, &bundling, &mut deletes)?);
                continue;
            }
            let create = Change::CreateWireguard {
                name: spec.name.clone(),
                alias: spec.alias.clone(),
                mtu: spec.mtu,
            };
            match (
                actual.links.get(&spec.name),
                actual.wireguard.get(&spec.name),
            ) {
                (Some(link), _) if !is_owned(link) => {
                    return Err(PlanError::Foreign(link.name.clone()));
                }
                (Some(link), Some(device)) => {
                    wg_changes.extend(wireguard_changes(spec, link, device, &bundling));
                }
                (Some(link), None) => {
                    deletes.push(Change::DeleteLink {
                        name: link.name.clone(),
                        reason: "it is not a WireGuard device".into(),
                    });
                    wg_changes.push(create);
                }
                (None, _) => wg_changes.push(create),
            }
        }
    }
    // The veth pairs of the breakouts: a router end per breakout, and its
    // bridge port. Others of ours go (one end takes the other with it).
    let wanted_breakouts: BTreeSet<&str> = desired
        .breakout
        .iter()
        .flat_map(|b| [b.router.as_str(), b.port.as_str()])
        .collect();
    for link in actual.links.values() {
        if !is_owned(link) || !is_breakout_name(&link.name) {
            continue;
        }
        let peer = peer_name(&link.name);
        let peer_there = actual.links.contains_key(&peer);
        if !wanted_breakouts.contains(link.name.as_str()) {
            // The router end takes its port along; a port alone goes too.
            if !is_port_name(&link.name) || !peer_there {
                deletes.push(Change::DeleteLink {
                    name: link.name.clone(),
                    reason: "its VLAN no longer breaks out here".into(),
                });
            }
        } else if (link.kind != LinkKind::Other("veth".into()) || !peer_there)
            && (!is_port_name(&link.name) || !peer_there)
        {
            deletes.push(Change::DeleteLink {
                name: link.name.clone(),
                reason: "it is not the veth pair of a breakout".into(),
            });
        }
    }
    let deleted: BTreeSet<String> = deletes
        .iter()
        .filter_map(|c| match c {
            Change::DeleteLink { name, .. } => Some(name.clone()),
            _ => None,
        })
        .collect();

    // Interfaces on our bridges that are no longer trunk ports go first
    // (ours, the tunnels, are handled above and below).
    let ports: BTreeSet<&str> = desired.trunks.iter().map(|t| t.name.as_str()).collect();
    for link in actual.links.values() {
        if !is_owned(link)
            && link.master.is_some_and(|m| owned_bridges.contains(&m))
            && !ports.contains(link.name.as_str())
        {
            deletes.push(Change::Detach {
                name: link.name.clone(),
            });
        }
    }

    // Trunks.
    for spec in &desired.trunks {
        let Some(trunk) = actual.links.get(&spec.name) else {
            if spec.required {
                return Err(PlanError::TrunkMissing(spec.name.clone()));
            }
            // A further port that is not there (unplugged): the rest runs.
            continue;
        };
        if let Some(master) = trunk.master
            && !owned_bridges.contains(&master)
        {
            let master = actual
                .by_index(master)
                .map_or_else(|| format!("interface #{master}"), |l| l.name.clone());
            return Err(PlanError::TrunkEnslaved {
                trunk: trunk.name.clone(),
                master,
            });
        }
        port_changes(
            PortWanted {
                name: &spec.name,
                mtu: None,
                isolated: false,
                up: spec.down_reason.is_none(),
                up_reason: spec.down_reason.clone(),
                vlans: &spec.vlans,
            },
            trunk,
            bridge_index.get(spec.bridge.as_str()).copied(),
            &spec.bridge,
            actual,
            &mut settings,
            &mut vlan_dels,
            &mut vlan_adds,
            &mut ups,
        );
    }

    // Tunnels.
    for spec in &desired.tunnels {
        match actual.links.get(&spec.name) {
            Some(link) if !is_owned(link) => return Err(PlanError::Foreign(link.name.clone())),
            Some(link) if !deleted.contains(&link.name) => {
                // Its peer was renamed: the tunnel stays, its label follows.
                if link.alias.as_deref() != Some(spec.alias.as_str()) {
                    settings.push(Change::SetAlias {
                        name: spec.name.clone(),
                        alias: spec.alias.clone(),
                    });
                }
                port_changes(
                    PortWanted {
                        name: &spec.name,
                        mtu: Some(TUNNEL_MTU),
                        isolated: spec.isolated,
                        up: spec.enabled,
                        up_reason: spec.down_reason.clone(),
                        vlans: &spec.vlans,
                    },
                    link,
                    bridge_index.get(spec.bridge.as_str()).copied(),
                    &spec.bridge,
                    actual,
                    &mut settings,
                    &mut vlan_dels,
                    &mut vlan_adds,
                    &mut ups,
                );
            }
            _ => creates.push(Change::CreateTunnel {
                name: spec.name.clone(),
                peer: spec.peer_name.clone(),
                params: spec.params,
                udp_csum: spec.udp_csum,
                alias: spec.alias.clone(),
            }),
        }
    }

    // Breakouts: the veth pair, the port in its VLAN, both ends up. The
    // rest follows for the pairs that are in place.
    let mut ready: Vec<BreakoutSpec> = Vec::new();
    for spec in &desired.breakout {
        let router = actual.links.get(&spec.router);
        let port = actual.links.get(&spec.port);
        for link in [router, port].into_iter().flatten() {
            if !is_owned(link) {
                return Err(PlanError::Foreign(link.name.clone()));
            }
        }
        let (Some(router), Some(port)) = (router, port) else {
            if router.is_none() && port.is_none() {
                creates.push(Change::CreateVeth {
                    router: spec.router.clone(),
                    port: spec.port.clone(),
                    mac: spec.mac,
                });
            }
            continue;
        };
        if deleted.contains(&router.name) || deleted.contains(&port.name) {
            continue;
        }
        let vlans: PortVlans = [(spec.vid, VlanFlags::NATIVE)].into();
        port_changes(
            PortWanted {
                name: &spec.port,
                mtu: None,
                isolated: false,
                up: true,
                up_reason: None,
                vlans: &vlans,
            },
            port,
            bridge_index.get(spec.bridge.as_str()).copied(),
            &spec.bridge,
            actual,
            &mut settings,
            &mut vlan_dels,
            &mut vlan_adds,
            &mut ups,
        );
        if !router.admin_up {
            ups.push(Change::SetUp {
                name: router.name.clone(),
                up: true,
                reason: None,
            });
        }
        if crate::datapath::breakout_ready(spec, actual) {
            ready.push(spec.clone());
        }
    }
    let breakout_changes = if actual.breakout_error.is_some() {
        Vec::new()
    } else {
        let want = crate::sys::breakout::wanted(&ready);
        if actual.breakout.satisfies(&want) {
            Vec::new()
        } else {
            vec![Change::SetBreakout { specs: ready }]
        }
    };

    // The bridge devices themselves carry no VLANs (they have no address).
    for link in bridge_index.values().filter_map(|i| actual.by_index(*i)) {
        let current = actual.vlans_of(link);
        if !current.is_empty() {
            vlan_dels.push(Change::DelVlans {
                port: link.name.clone(),
                vids: current.keys().copied().collect(),
            });
        }
        if !link.admin_up {
            ups.push(Change::SetUp {
                name: link.name.clone(),
                up: true,
                reason: None,
            });
        }
    }

    // The rules of a mapping are in place before its VLAN reaches the
    // trunk (else the trunk takes the VLAN as it is for a moment: where both
    // sites are in one network, a loop through the tunnel), and go only
    // after it left (the VLANs that leave go first of all, see below).
    // Without the VLAN rules a mapped VLAN would reach the trunk as it is
    // (a loop where the trunks of both sites are in one network).
    if let Some(why) = &actual.bpf_unavailable
        && desired.trunks.iter().any(|t| !t.tc.is_empty())
    {
        return Err(PlanError::Vlan(why.clone()));
    }
    // Without the split horizon a loop could form.
    if let Some(why) = &actual.bpf_unavailable
        && !desired.split.is_empty()
    {
        return Err(PlanError::SplitHorizon(why.clone()));
    }
    // A link this plan deletes takes its filters with it (a veth its
    // peer).
    let going: BTreeSet<String> = deleted
        .iter()
        .flat_map(|name| [name.clone(), peer_name(name)])
        .filter(|name| !name.is_empty())
        .collect();
    let hook_changes = hooks::hook_changes(desired, actual, &going)?;
    let shape_changes =
        shape::shape_changes(desired, actual, &going, &crate::sys::pacer_fq::wanted());
    // The table `bridge wanderlan` holds nothing this version wants: what
    // older versions left there (the split horizon, MSS, DHCP and VLAN
    // rules of 1.1.x) goes. Not read, it stays.
    let delete_table = actual.nft.as_ref().map(|_| Change::DeleteNftTable);
    // A port loses `isolated` only once the programs that keep its split
    // horizon are in place (and gains it before they go: the settings come
    // first): never a moment without.
    let (mut unisolate, settings): (Vec<Change>, Vec<Change>) =
        settings.into_iter().partition(|c| {
            matches!(
                c,
                Change::SetIsolated {
                    isolated: false,
                    ..
                }
            )
        });
    // The programs compare interface indexes, which a tunnel only has once
    // it exists (nftables named the ports): while a tunnel of a group of
    // the split horizon does not exist yet, or is built anew, no tunnel of
    // the group gets VLANs or loses `isolated`. The next round has all of
    // them, puts the programs in place, then the VLANs.
    let waiting: BTreeSet<&str> = desired
        .split
        .iter()
        .filter(|rule| {
            rule.ports.iter().any(|p| {
                wanted.contains_key(p.as_str())
                    && (!actual.links.contains_key(p) || deleted.contains(p))
            })
        })
        .flat_map(|rule| rule.ports.iter().map(String::as_str))
        .collect();
    let held = |c: &Change| match c {
        Change::AddVlans { port: name, .. } | Change::SetIsolated { name, .. } => {
            waiting.contains(name.as_str())
        }
        _ => false,
    };
    vlan_adds.retain(|c| !held(c));
    unisolate.retain(|c| !held(c));
    // An encrypted tunnel comes up only once its WireGuard device is there
    // and the guard of its port is in place: without, its VXLAN socket
    // would take unencrypted packets from outside.
    let guarded = |port: u16| {
        actual.learn.as_ref().is_some_and(|l| {
            l.table
                .guards
                .iter()
                .any(|g| g.port == port && actual.wireguard.contains_key(&g.dev))
        })
    };
    ups.retain(|c| match c {
        Change::SetUp { name, up: true, .. } => wanted
            .get(name.as_str())
            .is_none_or(|t| !t.encap.wireguard || guarded(t.params.port)),
        _ => true,
    });

    // The table `ip wanderlan` holds the exceptions of connection tracking
    // of the client tunnels; what older versions had there (learning where
    // the clients are, the source port of the tunnels through NAT) goes
    // once the programs that do it now are in place (below).
    let exceptions = desired.learn.exceptions();
    let learn_changes = match &actual.learn {
        Some(_) if exceptions.is_empty() => vec![Change::DeleteLearn],
        _ if exceptions.is_empty() => Vec::new(),
        Some(have) if have.holds(&desired.learn) => Vec::new(),
        Some(have) if have.holds_but_pmtu(&desired.learn) => {
            vec![Change::SetPmtu { table: exceptions }]
        }
        _ => vec![Change::SetLearn { table: exceptions }],
    };

    let mut out = deletes;
    // The WireGuard devices, their peers and routes before the tunnels in
    // them (the tunnels of peers that go went above).
    out.extend(ports_in_order(wg_changes, actual, &deleted));
    out.extend(tunnel_changes);
    out.extend(bridge_changes);
    out.extend(creates);
    out.extend(settings);
    out.extend(vlan_dels);
    // After the VLANs that leave, before those that come: the programs in
    // place (replaced in place; the split horizon covers a new VLAN before
    // the VLAN reaches the ports), what older versions left, the programs
    // no longer wanted. The table of an older version goes after the
    // programs without VLAN rules, which do what it did: the split horizon
    // holds, SYNs are clamped and DHCP requests ask for broadcast replies
    // all along (but on a trunk with VLAN rules, whose program comes after
    // it: a moment without the broadcast flag there). It goes before the
    // programs with VLAN rules: where it still translates VLANs, a frame
    // would else be translated twice. The table `ip wanderlan` is written
    // after the programs without VLAN rules too: the uplinks learn where
    // the clients are, and the tunnels through NAT send from the tunnel
    // port, before the rules of an older version that did it go. A tunnel
    // comes up only after its program (the ups come last).
    out.extend(hook_changes.adds);
    out.extend(learn_changes);
    out.extend(delete_table);
    out.extend(hook_changes.adds_vlan);
    out.extend(hook_changes.old);
    out.extend(hook_changes.dels);
    // The rest of the breakouts after the programs: a frame goes to a
    // router only while it can route it. The programs send frames only to
    // the routers that were in place before this plan
    // ([`crate::datapath::routable`]): one this puts in place gets them
    // from the next round on, one it takes away no longer gets them from
    // here (the table of 1.1.x, which still sent them, goes in the same
    // step). Its veth pair goes last of all (see [`reconcile`]).
    out.extend(breakout_changes);
    out.extend(vlan_adds);
    out.extend(unisolate);
    // A tunnel is shaped before it comes up.
    out.extend(shape_changes);
    out.extend(ups);
    Ok(out)
}

/// The changes of the WireGuard device `link` (read as `device`) towards
/// `spec`: alias and MTU, key and port, the peers (those it has as
/// wanted stay as they are, with their sessions), up, the inner address,
/// the routes to the peers (after it is up: the kernel takes no route
/// through a device that is down, and drops those there).
fn wireguard_changes(
    spec: &WgSpec,
    link: &LinkState,
    device: &WgDevice,
    bundling: &BTreeMap<Ipv4Addr, Bundling>,
) -> Vec<Change> {
    let name = || spec.name.clone();
    let mut out = Vec::new();
    if link.alias.as_deref() != Some(spec.alias.as_str()) {
        out.push(Change::SetAlias {
            name: name(),
            alias: spec.alias.clone(),
        });
    }
    if link.mtu != spec.mtu {
        out.push(Change::SetMtu {
            name: name(),
            mtu: spec.mtu,
        });
    }
    if device.public_key != Some(spec.public_key) || device.listen_port != spec.listen_port {
        out.push(Change::SetWireguard {
            name: name(),
            private_key: spec.private_key.clone(),
            port: spec.listen_port,
        });
    }
    let upsert: Vec<WgPeerSpec> = spec
        .peers
        .iter()
        .filter(|p| {
            !device
                .peer(&p.set.public_key)
                .is_some_and(|have| peer_holds(have, &p.set))
        })
        .cloned()
        .collect();
    let remove: Vec<WgKey> = device
        .peers
        .iter()
        .map(|p| p.public_key)
        .filter(|key| !spec.peers.iter().any(|p| p.set.public_key == *key))
        .collect();
    if !upsert.is_empty() || !remove.is_empty() {
        out.push(Change::SetWgPeers {
            name: name(),
            upsert,
            remove,
        });
    }
    if !link.admin_up {
        out.push(Change::SetUp {
            name: name(),
            up: true,
            reason: None,
        });
    }
    if !device.addresses.contains(&spec.address) {
        out.push(Change::AddInnerAddress {
            name: name(),
            address: spec.address,
        });
    }
    for address in device
        .addresses
        .iter()
        .filter(|a| is_inner_address(a) && **a != spec.address)
    {
        out.push(Change::DelInnerAddress {
            name: name(),
            address: *address,
        });
    }
    let routes: BTreeMap<Ipv4Addr, &str> = spec
        .peers
        .iter()
        .map(|p| (p.set.inner, p.peer_name.as_str()))
        .collect();
    for (address, peer) in &routes {
        let have = device.routes.get(address);
        // (Cut by the programs of the devices: no MTU once they are in
        // place. While one is put in place anew the route stays: the one
        // before works until then, and the next round looks again.)
        let mtu = match bundling.get(address) {
            Some(Bundling::Runs) => None,
            Some(Bundling::Coming) if have == Some(&None) => None,
            _ => spec.route_mtu.get(address).copied(),
        };
        if have != Some(&mtu) {
            out.push(Change::AddInnerRoute {
                name: name(),
                address: *address,
                peer: (*peer).to_string(),
                mtu,
            });
        }
    }
    for address in device.routes.keys().filter(|a| !routes.contains_key(a)) {
        out.push(Change::DelInnerRoute {
            name: name(),
            address: *address,
        });
    }
    out
}

/// The changes of the WireGuard device of a network with lanes (`spec`)
/// and of its lane devices: each device made where it is missing (another
/// link of ours with its name goes first; one of another program is left
/// alone: [`reconcile_seen`] takes that as a failure of the lane); then,
/// of each device there, alias, MTU, key and port, the peers that change
/// or go; then the new peers in a [`Change::AddWgPeers`] for the network's
/// device and one for the lane devices (an error of the latter is the
/// lanes'), remote by remote (a remote whose peer on the network's device is new
/// waits until every lane device that carries it is there, so its lanes
/// are made right after it); then, as of a device without lanes, the
/// network's device up with its address and routes, and the lane devices
/// up, those that deliver where they decrypt ([`crate::desired::WgLaneSpec::local`]) with
/// the network's address, the others without (no lane device has a
/// route).
fn wireguard_with_lanes(
    spec: &WgSpec,
    actual: &Actual,
    bundling: &BTreeMap<Ipv4Addr, Bundling>,
    deletes: &mut Vec<Change>,
) -> Result<Vec<Change>, PlanError> {
    let mut pre = Vec::new();
    let mut post = Vec::new();
    let mut lane_ups = Vec::new();
    // The new peers of each device that is there, by device.
    let mut new: BTreeMap<&str, Vec<&WgPeerSpec>> = BTreeMap::new();
    let devices = std::iter::once((spec.name.as_str(), spec.listen_port, spec.peers.as_slice()))
        .chain(
            spec.lanes
                .iter()
                .map(|l| (l.name.as_str(), l.listen_port, l.peers.as_slice())),
        );
    for (name, port, peers) in devices {
        let lane = name != spec.name;
        let create = Change::CreateWireguard {
            name: name.to_string(),
            alias: spec.alias.clone(),
            mtu: spec.mtu,
        };
        let (link, device) = match (actual.links.get(name), actual.wireguard.get(name)) {
            (Some(link), _) if !is_owned(link) => {
                if lane {
                    continue;
                }
                return Err(PlanError::Foreign(link.name.clone()));
            }
            (Some(link), Some(device)) => (link, device),
            (Some(link), None) => {
                deletes.push(Change::DeleteLink {
                    name: link.name.clone(),
                    reason: "it is not a WireGuard device".into(),
                });
                pre.push(create);
                continue;
            }
            (None, _) => {
                pre.push(create);
                continue;
            }
        };
        let own = || name.to_string();
        if link.alias.as_deref() != Some(spec.alias.as_str()) {
            pre.push(Change::SetAlias {
                name: own(),
                alias: spec.alias.clone(),
            });
        }
        if link.mtu != spec.mtu {
            pre.push(Change::SetMtu {
                name: own(),
                mtu: spec.mtu,
            });
        }
        if device.public_key != Some(spec.public_key) || device.listen_port != port {
            pre.push(Change::SetWireguard {
                name: own(),
                private_key: spec.private_key.clone(),
                port,
            });
        }
        let (fresh, upsert): (Vec<&WgPeerSpec>, Vec<&WgPeerSpec>) = peers
            .iter()
            .filter(|p| {
                !device
                    .peer(&p.set.public_key)
                    .is_some_and(|have| peer_holds(have, &p.set))
            })
            .partition(|p| device.peer(&p.set.public_key).is_none());
        let remove: Vec<WgKey> = device
            .peers
            .iter()
            .map(|p| p.public_key)
            .filter(|key| !peers.iter().any(|p| p.set.public_key == *key))
            .collect();
        if !upsert.is_empty() || !remove.is_empty() {
            pre.push(Change::SetWgPeers {
                name: own(),
                upsert: upsert.into_iter().cloned().collect(),
                remove,
            });
        }
        new.insert(name, fresh);
        if lane {
            if !link.admin_up {
                lane_ups.push(Change::SetUp {
                    name: own(),
                    up: true,
                    reason: None,
                });
            }
            // The network's address where it delivers what it decrypts
            // itself (reverse path filtering), no other.
            let local = spec.lanes.iter().any(|l| l.name == name && l.local);
            if local && !device.addresses.contains(&spec.address) {
                lane_ups.push(Change::AddInnerAddress {
                    name: own(),
                    address: spec.address,
                });
            }
            for address in device
                .addresses
                .iter()
                .filter(|a| is_inner_address(a) && !(local && **a == spec.address))
            {
                lane_ups.push(Change::DelInnerAddress {
                    name: own(),
                    address: *address,
                });
            }
        } else {
            // Up, the address and the routes as without lanes (the peers
            // are left out there: they are above and in the burst).
            post.extend(
                wireguard_changes(spec, link, device, bundling)
                    .into_iter()
                    .filter(|c| {
                        !matches!(
                            c,
                            Change::SetAlias { .. }
                                | Change::SetMtu { .. }
                                | Change::SetWireguard { .. }
                                | Change::SetWgPeers { .. }
                        )
                    }),
            );
        }
    }
    // Remote by remote: on the network's device, then on its lanes.
    let missing = |remote: crate::identity::SiteId| {
        spec.lanes.iter().any(|l| {
            l.peers.iter().any(|p| p.peer == remote) && !actual.wireguard.contains_key(&l.name)
        })
    };
    let (mut adds, mut lane_adds) = (Vec::new(), Vec::new());
    for base in &spec.peers {
        let remote = base.peer;
        let base_new = new
            .get(spec.name.as_str())
            .is_some_and(|n| n.iter().any(|p| p.peer == remote));
        if base_new && missing(remote) {
            continue;
        }
        for (dev, peers) in std::iter::once(spec.name.as_str())
            .chain(spec.lanes.iter().map(|l| l.name.as_str()))
            .filter_map(|d| Some((d, new.get(d)?)))
        {
            let to = if dev == spec.name {
                &mut adds
            } else {
                &mut lane_adds
            };
            to.extend(
                peers
                    .iter()
                    .filter(|p| p.peer == remote)
                    .map(|p| (dev.to_string(), (*p).clone())),
            );
        }
    }
    let mut out = pre;
    // Those of the lane devices apart: an error there is the lanes', one
    // of the network's device is not.
    for peers in [adds, lane_adds] {
        if !peers.is_empty() {
            out.push(Change::AddWgPeers { peers });
        }
    }
    out.extend(post);
    out.extend(lane_ups);
    Ok(out)
}

/// The changes of the WireGuard devices (`changes`) with the ports first, in
/// an order the kernel takes: a device gets its port only once the one that
/// has it (of any network of the box) left it. Where they wait for each
/// other all around, one steps aside to a port of the kernel's choice for
/// the others. The devices this plan deletes (`deleted`) went before.
fn ports_in_order(
    changes: Vec<Change>,
    actual: &Actual,
    deleted: &BTreeSet<String>,
) -> Vec<Change> {
    let (mut moves, rest): (Vec<Change>, Vec<Change>) = changes
        .into_iter()
        .partition(|c| matches!(c, Change::SetWireguard { .. }));
    let parts = |c: &Change| match c {
        Change::SetWireguard { name, port, .. } => (name.clone(), *port),
        _ => Default::default(),
    };
    // The port each device has (one that is down has none).
    let mut held: BTreeMap<String, u16> = actual
        .wireguard
        .iter()
        .filter(|(name, _)| !deleted.contains(*name))
        .filter(|(name, _)| actual.links.get(*name).is_some_and(|l| l.admin_up))
        .map(|(name, device)| (name.clone(), device.listen_port))
        .collect();
    let mut out = Vec::new();
    while !moves.is_empty() {
        let holder = |c: &Change| {
            let (name, port) = parts(c);
            held.iter()
                .find(|(dev, has)| **dev != name && **has == port)
                .map(|(dev, _)| dev.clone())
        };
        if let Some(at) = moves.iter().position(|c| holder(c).is_none()) {
            let change = moves.remove(at);
            let (name, port) = parts(&change);
            held.insert(name, port);
            out.push(change);
            continue;
        }
        // One that others wait for, and that waits itself.
        let holders: BTreeSet<String> = moves.iter().filter_map(holder).collect();
        let Some(aside) = moves.iter().find_map(|c| match c {
            Change::SetWireguard {
                name, private_key, ..
            } if holders.contains(name) => Some(Change::SetWireguard {
                name: name.clone(),
                private_key: private_key.clone(),
                port: 0,
            }),
            _ => None,
        }) else {
            // Held by a device that keeps its port: the kernel refuses it.
            out.append(&mut moves);
            break;
        };
        held.remove(&parts(&aside).0);
        out.push(aside);
    }
    out.extend(rest);
    out
}

/// The lanes (tag of the network, lane) a change concerns where it fails:
/// one on a lane device; of new peers of lane devices all of the lanes of
/// their networks from 1 on (which entry failed is not known). An error of
/// the network's device is none of the lanes'.
fn lanes_of(change: &Change) -> Vec<(char, u8)> {
    match change {
        Change::CreateWireguard { name, .. }
        | Change::SetWireguard { name, .. }
        | Change::SetWgPeers { name, .. }
        | Change::SetAlias { name, .. }
        | Change::SetMtu { name, .. }
        | Change::SetUp { name, .. }
        | Change::AddInnerAddress { name, .. }
        | Change::DelInnerAddress { name, .. } => lane_of_name(name).into_iter().collect(),
        Change::AddWgPeers { peers }
            if peers.iter().all(|(dev, _)| lane_of_name(dev).is_some()) =>
        {
            let tags: BTreeSet<char> = peers
                .iter()
                .filter_map(|(dev, _)| lane_of_name(dev))
                .map(|(tag, _)| tag)
                .collect();
            tags.into_iter().map(|tag| (tag, 1)).collect()
        }
        _ => Vec::new(),
    }
}

/// The lane devices of `desired` whose name a link of another program has
/// (by name, with its tag and lane): the lowest of each network.
fn foreign_lanes(desired: &Desired, actual: &Actual) -> Vec<(String, (char, u8))> {
    desired
        .wireguard
        .iter()
        .filter_map(|w| {
            w.lanes.iter().find_map(|l| {
                let link = actual.links.get(&l.name)?;
                if is_owned(link) {
                    None
                } else {
                    Some((l.name.clone(), lane_of_name(&l.name)?))
                }
            })
        })
        .collect()
}

/// The peer `have` of a device is as `want` sets it: its preshared key,
/// keepalive and inner addresses, and where it is, where that is set.
fn peer_holds(have: &WgPeerState, want: &WgPeerSet) -> bool {
    have.psk == want.psk
        && have.keepalive == want.keepalive
        && allows(have, want)
        && want.endpoint.is_none_or(|e| endpoint_holds(have, e))
}

/// The peer `have` takes and sends to the addresses of `want` and no
/// others.
pub(crate) fn allows(have: &WgPeerState, want: &WgPeerSet) -> bool {
    let want: BTreeSet<(IpAddr, u8)> = want
        .allowed()
        .into_iter()
        .map(|(a, prefix)| (IpAddr::V4(a), prefix))
        .collect();
    have.allowed.len() == want.len() && have.allowed.iter().all(|a| want.contains(a))
}

/// The peer `have` sends to `want`, or was set to and sends where its
/// packets come from since: WireGuard follows a peer whose packets come
/// from elsewhere (a NAT in front of it that gives them another source
/// port); set back, it would follow the next one again. Only while the
/// session lives ([`WG_SESSION`]: a handshake since, or it was set since
/// and moved all the same); of a dead one no packet comes from there any
/// more. A wanted endpoint that is another one than it was set to never
/// holds, and one it was drawn back from to where it was set to before is
/// set once more ([`WG_MOVING`] later): what drew it back were the last
/// packets of the peer from there, where nothing is any more.
fn endpoint_holds(have: &WgPeerState, want: SocketAddr) -> bool {
    if have.endpoint == Some(want) {
        return true;
    }
    let Some(set) = have.endpoint_set.filter(|_| have.endpoint.is_some()) else {
        return false;
    };
    let age = set.since.elapsed();
    if have.endpoint == set.before && age >= WG_MOVING {
        return false;
    }
    // (The kernel's wall clock: one stepped back puts the handshake ahead,
    // which counts as just now.)
    let handshake = have.handshake.map(|t| t.elapsed().unwrap_or_default());
    set.at == want && (age < WG_SESSION || handshake.is_some_and(|age| age < WG_SESSION))
}

struct PortWanted<'a> {
    name: &'a str,
    mtu: Option<u32>,
    isolated: bool,
    up: bool,
    up_reason: Option<String>,
    vlans: &'a PortVlans,
}

#[allow(clippy::too_many_arguments)]
fn port_changes(
    want: PortWanted<'_>,
    link: &LinkState,
    bridge_index: Option<u32>,
    bridge: &str,
    actual: &Actual,
    settings: &mut Vec<Change>,
    vlan_dels: &mut Vec<Change>,
    vlan_adds: &mut Vec<Change>,
    ups: &mut Vec<Change>,
) {
    let name = want.name.to_string();
    if let Some(mtu) = want.mtu
        && link.mtu != mtu
    {
        settings.push(Change::SetMtu {
            name: name.clone(),
            mtu,
        });
    }
    let attached = bridge_index.is_some() && link.master == bridge_index;
    if !attached {
        settings.push(Change::Attach {
            name: name.clone(),
            bridge: bridge.to_string(),
        });
    }
    if attached {
        // Port settings and VLANs only exist once the link is a bridge port.
        if link.isolated.unwrap_or(false) != want.isolated {
            settings.push(Change::SetIsolated {
                name: name.clone(),
                isolated: want.isolated,
            });
        }
        let current = actual.vlans_of(link);
        let dels: Vec<u16> = current
            .keys()
            .filter(|vid| !want.vlans.contains_key(vid))
            .copied()
            .collect();
        let adds: Vec<(u16, VlanFlags)> = want
            .vlans
            .iter()
            .filter(|(vid, flags)| current.get(vid) != Some(flags))
            .map(|(vid, flags)| (*vid, *flags))
            .collect();
        if !dels.is_empty() {
            vlan_dels.push(Change::DelVlans {
                port: name.clone(),
                vids: dels,
            });
        }
        if !adds.is_empty() {
            vlan_adds.push(Change::AddVlans {
                port: name.clone(),
                vlans: adds,
            });
        }
    }
    if link.admin_up != want.up {
        ups.push(Change::SetUp {
            name,
            up: want.up,
            reason: want.up_reason,
        });
    }
}

/// Changes that remove everything wanderlan created: all links marked as
/// ours. Deleting the bridge also detaches the trunk.
pub fn plan_teardown(actual: &Actual) -> Vec<Change> {
    let mut tc = Vec::new();
    for (index, state) in &actual.tc {
        let Some(link) = actual.by_index(*index) else {
            continue;
        };
        // An owned link goes with all its filters, and its TCX links (their
        // pins, stale then, go with the next look).
        if (state.nothing_ours() && state.held_switch.is_empty() && state.tcx.is_empty())
            || is_owned(link)
        {
            continue;
        }
        let dev = || link.name.clone();
        tc.extend(state.hooks.iter().map(|(direction, hook)| Change::DelHook {
            dev: dev(),
            direction: *direction,
            old: hook.what(),
            tcx: false,
            moved: false,
        }));
        tc.extend(state.tcx.iter().map(|(direction, hook)| Change::DelHook {
            dev: dev(),
            direction: *direction,
            old: hook.what(),
            tcx: true,
            moved: false,
        }));
        tc.extend(
            state
                .old
                .iter()
                .chain(&state.old_late)
                .map(|rule| Change::DelTcRule {
                    dev: dev(),
                    rule: *rule,
                }),
        );
        if state.old_frag {
            tc.push(Change::DelOldFrag { dev: dev() });
        }
        if state.old_speed {
            tc.push(Change::DelOldSpeed { dev: dev() });
        }
        // The filters of the switch check, also those this daemon holds
        // (else they are a filter of someone else).
        let switch: BTreeSet<SwitchFilter> = state
            .old_switch
            .union(&state.held_switch)
            .copied()
            .collect();
        tc.extend(
            switch
                .into_iter()
                .map(|filter| Change::DelSwitch { dev: dev(), filter }),
        );
        // The qdisc goes where nothing else is on it, also on an uplink,
        // where wanderlan added it (see `hooks::hook_changes`).
        // (Not one with nothing of ours on it besides the TCX links.)
        if state.clsact
            && state.added
            && !(state.nothing_ours() && state.held_switch.is_empty())
            && state.foreign == state.held_switch.len()
            && state.taken.is_empty()
        {
            tc.push(Change::DelClsact { dev: dev() });
        }
    }
    let links: Vec<Change> = actual
        .links
        .values()
        .filter(|l| is_owned(l))
        .map(|l| Change::DeleteLink {
            name: l.name.clone(),
            reason: "wanderlan is stopping".into(),
        })
        .collect();
    // The routers of the breakouts first (see below), then the tunnels
    // (while the split horizon still holds: their programs go with them,
    // the rules of a table of 1.1.x after them), then the nftables tables
    // and the tc rules, the bridges last (that detaches the trunk).
    // A veth goes with its peer: the port end only without its router.
    let links: Vec<Change> = links
        .into_iter()
        .filter(|c| match c {
            Change::DeleteLink { name, .. } if is_port_name(name) => {
                !actual.links.contains_key(&peer_name(name))
            }
            // (Those of the box interfaces are gone before, but where that
            // failed.)
            Change::DeleteLink { name, .. } if crate::boxif::is_port_name(name) => {
                !actual.links.contains_key(&crate::boxif::peer_name(name))
            }
            _ => true,
        })
        .collect();
    let (routers, links): (Vec<Change>, Vec<Change>) = links
        .into_iter()
        .partition(|c| matches!(c, Change::DeleteLink { name, .. } if is_breakout_name(name)));
    let (tunnels, bridges): (Vec<Change>, Vec<Change>) = links
        .into_iter()
        .partition(|c| matches!(c, Change::DeleteLink { name, .. } if is_tunnel_name(name)));
    // The WireGuard devices right after the tunnels in them.
    let (wireguard, bridges): (Vec<Change>, Vec<Change>) = bridges
        .into_iter()
        .partition(|c| matches!(c, Change::DeleteLink { name, .. } if is_wg_device(name)));
    // A trunk port the loop guard shut comes up again, as when it leaves
    // the bridge in a reconcile: after wanderlan nothing would.
    let detach = actual
        .links
        .values()
        .filter(|l| {
            !is_owned(l)
                && !l.admin_up
                && l.master
                    .and_then(|m| actual.by_index(m))
                    .is_some_and(is_owned)
        })
        .map(|l| Change::Detach {
            name: l.name.clone(),
        });
    // No frame goes to a router any more before anything else: the
    // programs of the trunk ports that send frames there go only after the
    // tunnels (their VLAN rules), so the routers go first (a frame still
    // sent to one is then dropped on every other port, by the programs of
    // the tunnels and trunk ports), then what they routed with.
    let mut out = routers;
    // Not read: removed all the same (what can be removed without it is,
    // the sysctls of the uplinks above all).
    if !actual.breakout.is_empty() || actual.breakout_error.is_some() {
        out.push(Change::DeleteBreakout { pause: None });
    }
    out.extend(tunnels);
    out.extend(wireguard);
    if actual.nft.is_some() {
        out.push(Change::DeleteNftTable);
    }
    if actual.learn.is_some() {
        out.push(Change::DeleteLearn);
    }
    out.extend(tc);
    out.extend(detach);
    out.extend(bridges);
    out
}

/// Error from [`reconcile`] or [`teardown`].
#[derive(Debug, thiserror::Error)]
pub enum ReconcileError {
    /// The desired state is not reachable.
    #[error(transparent)]
    Plan(#[from] PlanError),
    /// A system operation failed.
    #[error(transparent)]
    Sys(#[from] SysError),
    /// Changes kept coming back.
    #[error("the system state did not converge after {MAX_ROUNDS} rounds; still pending: {0}")]
    NoConvergence(String),
    /// The teardown removed what it could; these steps failed.
    #[error("not everything could be removed: {0}")]
    Incomplete(String),
}

/// Applies one change.
pub async fn apply<N: System>(net: &N, actual: &Actual, change: &Change) -> Result<(), SysError> {
    let index_of =
        |name: &str| -> Result<u32, SysError> {
            actual.links.get(name).map(|l| l.index).ok_or_else(|| {
                SysError::new(format!("{change}"), format!("interface {name} vanished"))
            })
        };
    match change {
        Change::CreateBridge { name, options } => {
            net.create_bridge(name, options).await?;
            net.label_new(name, OWNER_ALIAS).await?;
        }
        Change::SetBridgeOptions { name, options } => {
            net.set_bridge_options(index_of(name)?, name, options)
                .await?;
        }
        Change::CreateTunnel {
            name,
            params,
            udp_csum,
            alias,
            ..
        } => {
            net.create_vxlan(name, params, *udp_csum, TUNNEL_MTU)
                .await?;
            net.label_new(name, alias).await?;
        }
        Change::SetRemote { name, remote } => {
            let link = actual
                .links
                .get(name)
                .ok_or_else(|| SysError::new(format!("{change}"), "tunnel vanished"))?;
            let LinkKind::Vxlan(params) = link.kind else {
                return Err(SysError::new(format!("{change}"), "not a VXLAN interface"));
            };
            net.set_tunnel_remote(link.index, name, params.port, *remote)
                .await?;
        }
        Change::CreateWireguard { name, alias, mtu } => {
            net.create_wireguard(name, *mtu).await?;
            net.label_new(name, alias).await?;
        }
        Change::SetWireguard {
            name,
            private_key,
            port,
        } => {
            net.set_wireguard(index_of(name)?, name, private_key, *port)
                .await?;
        }
        Change::SetWgPeers {
            name,
            upsert,
            remove,
        } => {
            let sets: Vec<WgPeerSet> = upsert.iter().map(|p| p.set.clone()).collect();
            net.set_wg_peers(index_of(name)?, name, &sets, remove)
                .await?;
        }
        // One message per run of peers of one device, in their order.
        Change::AddWgPeers { peers } => {
            for run in peers.chunk_by(|a, b| a.0 == b.0) {
                let name = &run[0].0;
                let sets: Vec<WgPeerSet> = run.iter().map(|(_, p)| p.set.clone()).collect();
                net.set_wg_peers(index_of(name)?, name, &sets, &[]).await?;
            }
        }
        Change::AddInnerAddress { name, address } => {
            net.add_inner_address(index_of(name)?, name, *address)
                .await?;
        }
        Change::DelInnerAddress { name, address } => {
            net.del_inner_address(index_of(name)?, name, *address)
                .await?;
        }
        Change::AddInnerRoute {
            name, address, mtu, ..
        } => {
            net.set_inner_route(index_of(name)?, name, *address, true, *mtu)
                .await?;
        }
        Change::DelInnerRoute { name, address } => {
            net.set_inner_route(index_of(name)?, name, *address, false, None)
                .await?;
        }
        Change::DeleteLink { name, .. } => net.delete_link(index_of(name)?).await?,
        Change::SetMtu { name, mtu } => {
            let update = LinkUpdate {
                mtu: Some(*mtu),
                ..LinkUpdate::default()
            };
            net.update_link(index_of(name)?, &update).await?;
        }
        Change::SetAlias { name, alias } => {
            let update = LinkUpdate {
                alias: Some(alias.clone()),
                ..LinkUpdate::default()
            };
            net.update_link(index_of(name)?, &update).await?;
        }
        Change::Attach { name, bridge } => {
            let update = LinkUpdate {
                master: Some(Some(index_of(bridge)?)),
                ..LinkUpdate::default()
            };
            net.update_link(index_of(name)?, &update).await?;
        }
        Change::Detach { name } => {
            // Up again: a trunk port is up while it is one, unless the loop
            // guard shut it (which no longer applies off the bridge).
            let update = LinkUpdate {
                master: Some(None),
                up: Some(true),
                ..LinkUpdate::default()
            };
            net.update_link(index_of(name)?, &update).await?;
        }
        Change::SetIsolated { name, isolated } => {
            net.set_port_isolated(index_of(name)?, *isolated).await?;
        }
        Change::SetUp { name, up, .. } => {
            let update = LinkUpdate {
                up: Some(*up),
                ..LinkUpdate::default()
            };
            net.update_link(index_of(name)?, &update).await?;
        }
        Change::AddVlans { port, vlans } => {
            let link = actual
                .links
                .get(port)
                .ok_or_else(|| SysError::new(format!("{change}"), "port vanished"))?;
            let is_bridge = matches!(link.kind, LinkKind::Bridge(_));
            net.add_vlans(link.index, is_bridge, vlans).await?;
        }
        Change::DelVlans { port, vids } => {
            let link = actual
                .links
                .get(port)
                .ok_or_else(|| SysError::new(format!("{change}"), "port vanished"))?;
            let is_bridge = matches!(link.kind, LinkKind::Bridge(_));
            net.del_vlans(link.index, is_bridge, vids).await?;
        }
        Change::AddClsact { dev } => match net.add_clsact(index_of(dev)?).await {
            // Put there since (a check of the switch, a speed test).
            Err(e) if e.already_there() => {}
            other => other?,
        },
        Change::DelClsact { dev } => net.del_clsact(index_of(dev)?).await?,
        Change::DelTcRule { dev, rule } => net.del_tc_rule(index_of(dev)?, rule).await?,
        Change::SetHook {
            dev,
            spec,
            old,
            tcx,
        } => {
            let headers = spec.headers.as_ref();
            crate::sys::headers::attaching(dev, spec.direction, headers, old.is_some());
            if *tcx {
                net.set_tcx_hook(index_of(dev)?, spec).await?;
            } else {
                net.set_hook(index_of(dev)?, spec).await?;
            }
        }
        Change::DelHook {
            dev,
            direction,
            tcx,
            moved,
            ..
        } => {
            if !moved {
                crate::sys::headers::attaching(dev, *direction, None, true);
            }
            if *tcx {
                net.del_tcx_hook(index_of(dev)?, *direction).await?;
            } else {
                net.del_hook(index_of(dev)?, *direction).await?;
            }
        }
        Change::DelOldFrag { dev } => net.del_old_frag(index_of(dev)?).await?,
        Change::DelOldSpeed { dev } => net.del_old_speed(index_of(dev)?).await?,
        Change::DelSwitch { dev, filter } => net.del_switch(index_of(dev)?, *filter).await?,
        Change::DeleteNftTable => net.delete_table().await?,
        Change::SetLearn { table } => net.set_learn(table).await?,
        Change::SetPmtu { table } => net.set_pmtu(table).await?,
        Change::DeleteLearn => net.delete_learn().await?,
        Change::CreateVeth { router, port, mac } => {
            // (A veth goes with its peer, also where a label fails.)
            net.create_veth(router, port, *mac).await?;
            net.label_new(router, OWNER_ALIAS).await?;
            net.label_new(port, OWNER_ALIAS).await?;
        }
        Change::SetBreakout { specs } => net.set_breakout(specs).await?,
        Change::DeleteBreakout { pause } => net.delete_breakout(*pause).await?,
        Change::SetShaper {
            dev,
            rate,
            diffserv4,
            overhead,
        } => {
            net.set_shaper(index_of(dev)?, *rate, *diffserv4, Some(*overhead))
                .await?;
        }
        Change::DelShaper { dev } => net.del_shaper(index_of(dev)?).await?,
        Change::SetFq { dev, options } => net.set_fq(index_of(dev)?, *options).await?,
        Change::DelFq { dev } => net.del_fq(index_of(dev)?).await?,
    }
    Ok(())
}

/// The other end of a breakout interface (router ↔ port).
fn peer_name(name: &str) -> String {
    if let Some(rest) = name.strip_prefix(ROUTER_PREFIX) {
        format!("{PORT_PREFIX}{rest}")
    } else if let Some(rest) = name.strip_prefix(PORT_PREFIX) {
        format!("{ROUTER_PREFIX}{rest}")
    } else {
        String::new()
    }
}

/// Returns true if the change creates or deletes a link, which invalidates
/// interface indices of the current snapshot.
fn changes_links(change: &Change) -> bool {
    creates_link(change) || matches!(change, Change::DeleteLink { .. })
}

/// Returns true if the change creates a link (and labels it as ours).
fn creates_link(change: &Change) -> bool {
    matches!(
        change,
        Change::CreateBridge { .. }
            | Change::CreateTunnel { .. }
            | Change::CreateVeth { .. }
            | Change::CreateWireguard { .. }
    )
}

/// [`apply`] of a change that creates a link, in a task of its own: the
/// kernel takes no label with a new link, and the link and its label come
/// together also where the reconcile is dropped meanwhile (its timeout, the
/// stop of the daemon). An unlabelled link with a name of wanderlan would
/// stop every reconcile after ([`PlanError::Foreign`]).
async fn apply_whole<N: System + Clone + 'static>(
    net: &N,
    change: &Change,
) -> Result<(), SysError> {
    let what = change.to_string();
    let (net, change) = (net.clone(), change.clone());
    tokio::spawn(async move { apply(&net, &Actual::default(), &change).await })
        .await
        .map_err(|e| SysError::new(what, e))?
}

/// All links by name.
async fn links_by_name<N: System>(net: &N) -> Result<BTreeMap<String, LinkState>, SysError> {
    Ok(net
        .links()
        .await?
        .into_iter()
        .map(|l| (l.name.clone(), l))
        .collect())
}

/// Brings the system into the desired state. Calls `log` for every change
/// before it is applied and returns all applied changes.
pub async fn reconcile<N: System + Clone + 'static>(
    net: &N,
    desired: &Desired,
    log: impl FnMut(&Change),
) -> Result<Vec<Change>, ReconcileError> {
    reconcile_seen(net, desired, log)
        .await
        .map(|(applied, _)| applied)
}

/// [`reconcile`], and the state it saw last, in which nothing was left to
/// do (the tc state of the interfaces of wanderlan and of those where
/// something of it is: [`Actual::observe_with`] with the trunk ports).
pub async fn reconcile_seen<N: System + Clone + 'static>(
    net: &N,
    desired: &Desired,
    mut log: impl FnMut(&Change),
) -> Result<(Vec<Change>, Actual), ReconcileError> {
    let mut applied = Vec::new();
    // The table `ip wanderlan` only concerns connection tracking: the rest
    // goes on without it.
    let is_nat = |c: &Change| {
        matches!(
            c,
            Change::SetLearn { .. } | Change::SetPmtu { .. } | Change::DeleteLearn
        )
    };
    let mut nat_failed: Option<SysError> = None;
    // The breakout only concerns the internet of its VLANs: the rest goes
    // on without it (and its VLANs go through the tunnel). Where one of its
    // programs fails, the rest of it stays as it is too: the routers keep
    // what they route with, and their veth pairs stay, while a program may
    // still send frames there.
    let is_breakout = |c: &Change| {
        matches!(
            c,
            Change::SetBreakout { .. } | Change::DeleteBreakout { .. }
        )
    };
    let mut breakout_failed: Option<SysError> = None;
    // A program the kernel refuses that neither maps VLANs nor keeps the
    // split horizon (it clamps the MSS, asks for broadcast DHCP replies,
    // splits packets, holds a tunnel through NAT to its port, learns where
    // the clients behind NAT are): the rest goes on without it, and it is
    // tried again with the next reconcile.
    let mut hook_failed: Option<SysError> = None;
    let mut refused = Refused::default();
    // Clients behind NAT, RPS on the tunnels: the uplinks (and their
    // addresses) are read.
    let uplinks = crate::datapath::wants_uplinks(desired);
    // The table of older versions that cannot be deleted: nothing of this
    // version is in it (its split horizon only drops more), so the rest
    // goes on, and it is tried again with the next reconcile.
    let mut table_failed: Option<SysError> = None;
    // The root qdisc of a tunnel (its shaper, its pacer) only concerns its
    // queue: the rest goes on without it (where the kernel has no module
    // for it, that is no error: the next round leaves it out, and says why
    // for the shapers).
    let is_root_qdisc = |c: &Change| {
        matches!(
            c,
            Change::SetShaper { .. }
                | Change::DelShaper { .. }
                | Change::SetFq { .. }
                | Change::DelFq { .. }
        )
    };
    let mut root_failed: Option<(SysError, Change)> = None;
    // The WireGuard devices only concern the encrypted tunnels: the rest
    // goes on without them, and the encrypted tunnels do not come up.
    let encrypted: BTreeSet<&str> = desired
        .tunnels
        .iter()
        .filter(|t| t.encap.wireguard)
        .map(|t| t.name.as_str())
        .collect();
    // (Those of the lane devices are lanes, [`lanes_of`].)
    let is_wireguard = |c: &Change| match c {
        Change::CreateWireguard { name, .. }
        | Change::SetWireguard { name, .. }
        | Change::SetWgPeers { name, .. }
        | Change::AddInnerAddress { name, .. }
        | Change::DelInnerAddress { name, .. } => !is_lane_name(name),
        Change::AddWgPeers { .. } | Change::AddInnerRoute { .. } | Change::DelInnerRoute { .. } => {
            true
        }
        Change::SetUp { name, up: true, .. } => {
            is_wireguard_name(name) || encrypted.contains(name.as_str())
        }
        Change::SetAlias { name, .. } | Change::SetMtu { name, .. } => is_wireguard_name(name),
        _ => false,
    };
    let mut wg_failed: Option<SysError> = None;
    let sysctls = desired.breakout_sysctls();
    let breakout = (!desired.breakout.is_empty()).then_some(sysctls.as_slice());
    let wanted_pairs: BTreeSet<&str> = desired
        .breakout
        .iter()
        .flat_map(|b| [b.router.as_str(), b.port.as_str()])
        .collect();
    let trunks: BTreeSet<String> = desired.trunks.iter().map(|t| t.name.clone()).collect();
    let observe = || Actual::observe_with(net, breakout, uplinks, Some(&trunks));
    // The WireGuard lanes that failed, by device, with the error: the
    // lanes from there on are left out of the rest of this reconcile
    // (`cut`, the desired state without them); lane 0 goes on.
    let mut lanes_failed: BTreeMap<String, String> = BTreeMap::new();
    let mut cut: Option<Desired> = None;
    let whole = desired;
    'rounds: for _ in 0..MAX_ROUNDS {
        let mut actual = observe().await?;
        // A link of another program with the name of a lane: that lane
        // fails.
        for (name, lane) in foreign_lanes(cut.as_ref().unwrap_or(whole), &actual) {
            let (tag, lane) = lane;
            lanes_failed.insert(
                name.clone(),
                format!("the name {name} belongs to another program"),
            );
            cut = Some(cut.as_ref().unwrap_or(whole).lanes_below(tag, lane));
        }
        let desired = cut.as_ref().unwrap_or(whole);
        actual.lanes_failed.clone_from(&lanes_failed);
        // (Also when the plan stops with an error.)
        let mut left = hooks::left_out(desired, &actual);
        left.extend(shape::left_out(desired, &actual));
        left.extend(hooks::run_before(&actual));
        let reduced = crate::datapath::reduced_notes(desired, &actual);
        *REDUCED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = reduced.clone();
        crate::sys::pacer::set_missing(crate::datapath::pacer_notes(desired, &actual));
        left.extend(reduced);
        note_left_out(&left);
        let mut changes = plan(desired, &actual)?;
        if nat_failed.is_some() {
            changes.retain(|c| !is_nat(c));
        }
        if root_failed.is_some() {
            changes.retain(|c| !is_root_qdisc(c));
        }
        if wg_failed.is_some() {
            changes.retain(|c| !is_wireguard(c));
        }
        if breakout_failed.is_some() {
            changes.retain(|c| !is_breakout(c));
        }
        changes.retain(|c| !refused.holds(c));
        if table_failed.is_some() {
            changes.retain(|c| !matches!(c, Change::DeleteNftTable));
        }
        // The pair of a breakout that goes is deleted after the rules that
        // send frames to it, and only once they are gone: else frames for
        // its router would flood the tunnels.
        let going = |c: &Change| {
            matches!(c, Change::DeleteLink { name, .. }
                if is_breakout_name(name) && !wanted_pairs.contains(name.as_str()))
        };
        if breakout_failed.is_some() || actual.breakout_error.is_some() {
            changes.retain(|c| !going(c));
        }
        changes.sort_by_key(going);
        if changes.is_empty() {
            // Not read: a problem while there is a breakout, wanted or one
            // that waits to be removed (its pairs stay until it is read).
            let has_breakout = !desired.breakout.is_empty()
                || actual
                    .links
                    .values()
                    .any(|l| is_owned(l) && is_breakout_name(&l.name));
            let breakout_error = breakout_failed.or_else(|| {
                has_breakout
                    .then_some(())
                    .and(actual.breakout_error.clone())
                    .map(|e| SysError::new("read the local breakout", e))
            });
            note_unread_table(actual.nft_error.as_deref());
            let root_failed = root_failed
                .filter(|(_, c)| shape::module_missing(c, &actual.shape).is_none())
                .map(|(e, _)| e);
            // Not read: a problem while there is an encrypted tunnel.
            let wg_error = wg_failed.or_else(|| {
                (!desired.wireguard.is_empty())
                    .then_some(())
                    .and(actual.wireguard_error.clone())
                    .map(|e| SysError::new("read the WireGuard devices", e))
            });
            return match (nat_failed.or(wg_error), breakout_error) {
                (Some(e), _) | (None, Some(e)) => Err(e.into()),
                (None, None) => match hook_failed.or(table_failed).or(root_failed) {
                    Some(e) => Err(e.into()),
                    None => Ok((applied, actual)),
                },
            };
        }
        let first = loaded_first(&changes);
        for (change, first) in changes.into_iter().zip(first) {
            // (A program of the breakout that failed earlier in this round
            // holds the rest back at once: a router keeps its routes while a
            // program may still send it frames.)
            let frozen = going(&change) || is_breakout(&change);
            if (frozen && breakout_failed.is_some())
                || refused.holds(&change)
                || (wg_failed.is_some() && is_wireguard(&change))
            {
                continue;
            }
            // The new program of a move that takes the old one away first,
            // loaded before it goes: where that fails, the old one stays
            // (and the log says nothing of a move), and the move fails as
            // the new one would.
            let loaded = match &first {
                Some(Change::SetHook { spec, .. }) => net.load_hook(spec),
                _ => Ok(()),
            };
            let (failing, result) = match (loaded, &first) {
                (Err(e), Some(set)) => (set, Err(e)),
                _ if creates_link(&change) => {
                    log(&change);
                    (&change, apply_whole(net, &change).await)
                }
                _ => {
                    log(&change);
                    (&change, apply(net, &actual, &change).await)
                }
            };
            match result {
                Ok(()) => {}
                // The kernel turned out to run no BPF programs: the next
                // round says why (VLAN mappings, the split horizon) or goes
                // on without them (MSS clamping, splitting packets, broadcast
                // DHCP replies).
                Err(_) if actual.bpf_unavailable.is_none() && net.bpf_unavailable().is_some() => {
                    continue 'rounds;
                }
                // A TCX link failed: the next round puts the programs on
                // filters of cls_bpf (those on TCX links move there).
                Err(_) if actual.tcx && !net.tcx() => continue 'rounds,
                Err(e) if is_nat(failing) => {
                    nat_failed = Some(e);
                    continue;
                }
                Err(e) if is_breakout(failing) => {
                    breakout_failed = Some(e);
                    continue;
                }
                Err(e) if matches!(failing, Change::DeleteNftTable) => {
                    table_failed = Some(e);
                    continue;
                }
                Err(e) if is_root_qdisc(failing) => {
                    root_failed = Some((e, failing.clone()));
                    continue;
                }
                // A lane failed: the next round plans without it and the
                // lanes after it (their peers and devices go), lane 0 and
                // the lanes below go on.
                Err(e) if !lanes_of(failing).is_empty() => {
                    tracing::warn!("{e}");
                    let mut next = desired.clone();
                    for (tag, lane) in lanes_of(failing) {
                        lanes_failed.insert(crate::topology::lane_name(tag, lane), e.to_string());
                        next = next.lanes_below(tag, lane);
                    }
                    cut = Some(next);
                    continue 'rounds;
                }
                Err(e) if is_wireguard(failing) => {
                    wg_failed = Some(e);
                    continue;
                }
                // Not a trunk port or tunnel of wanderlan (an uplink, a
                // breakout port): the rest goes on, its programs are tried
                // again with the next reconcile; one that went away
                // meanwhile (a container, a dial-up connection) is no error
                // at all.
                Err(e) if tc_dev(failing).is_some_and(|dev| !is_port(desired, dev)) => {
                    let dev = tc_dev(failing).unwrap_or_default().to_string();
                    if is_breakout_name(&dev) {
                        // What may reach a router is not in place there.
                        breakout_failed = Some(e);
                    } else if net.links().await?.iter().any(|l| l.name == dev) {
                        hook_failed = Some(e);
                    } else {
                        tracing::debug!("{dev} went away meanwhile: {e}");
                    }
                    refused.uplinks.insert(dev);
                    continue;
                }
                // The kernel refused the program of a tunnel with the split
                // horizon: the next round puts that alone in place
                // (`datapath::hooks`); the port stays isolated until then.
                Err(e)
                    if matches!(failing, Change::SetHook { spec, .. } if !spec.split.is_empty())
                        && net.hooks_refused() != actual.hooks_refused =>
                {
                    tracing::warn!("{e}");
                    continue 'rounds;
                }
                // The kernel refused the program of a tunnel with the
                // measuring of the pacer (or there are no maps for it), or
                // one with the learning of the devices, or that of a
                // WireGuard device with the bundling, the packets of the
                // legs without their option or the send limit: the next
                // round puts it in place without that (`datapath::hooks`),
                // all else of it stays.
                Err(e)
                    if matches!(failing, Change::SetHook { spec, .. }
                        if spec.pacer
                            || spec.neigh.is_some()
                            || spec.bundle.is_some()
                            || spec.headers.is_some()
                            || spec.limit.is_some())
                        && net.hooks_refused() != actual.hooks_refused =>
                {
                    tracing::warn!("{e}");
                    continue 'rounds;
                }
                Err(e) => match failing {
                    Change::SetHook { dev, spec, old, .. }
                        if spec.vlan.is_empty() && spec.split.is_empty() =>
                    {
                        refused.hooks.insert((dev.clone(), spec.direction));
                        if spec.breakout != BreakoutHook::default()
                            || old.as_ref().is_some_and(|o| o.breakout)
                        {
                            breakout_failed = Some(e);
                        } else {
                            hook_failed = Some(e);
                        }
                        continue;
                    }
                    _ => return Err(e.into()),
                },
            }
            if changes_links(&change) {
                // Only the links are read anew: `apply` needs no more (the
                // indexes), the rest of the round goes by what it saw at its
                // start, and the next round reads all.
                actual.links = links_by_name(net).await?;
            }
            applied.push(change);
        }
    }
    let mut actual = observe().await?;
    actual.lanes_failed = lanes_failed;
    let mut pending = plan(cut.as_ref().unwrap_or(whole), &actual)?;
    pending.retain(|c| {
        !refused.holds(c)
            && !(table_failed.is_some() && matches!(c, Change::DeleteNftTable))
            && !(root_failed.is_some() && is_root_qdisc(c))
            && !(wg_failed.is_some() && is_wireguard(c))
    });
    if pending.is_empty() {
        Ok((applied, actual))
    } else {
        let list: Vec<String> = pending.iter().map(ToString::to_string).collect();
        Err(ReconcileError::NoConvergence(list.join("; ")))
    }
}

/// The changes of the programs that are not tried again in this reconcile.
#[derive(Debug, Default)]
struct Refused {
    /// Programs the kernel refused (interface and direction): the filter of
    /// an older version that splits the packets stays where it was to be
    /// replaced, and so does a program on the other way that was to move.
    /// One that maps VLANs or keeps the split horizon is always tried
    /// (refused, it stops the reconcile; that of a tunnel is reduced to its
    /// split horizon first, [`crate::datapath::hooks`]).
    hooks: BTreeSet<(String, Direction)>,
    /// Interfaces that are no trunk port or tunnel of wanderlan where a
    /// change of the programs failed: nothing more there.
    uplinks: BTreeSet<String>,
}

impl Refused {
    /// The change is not tried again.
    fn holds(&self, change: &Change) -> bool {
        if tc_dev(change).is_some_and(|dev| self.uplinks.contains(dev)) {
            return true;
        }
        match change {
            Change::SetHook { dev, spec, .. } => {
                spec.vlan.is_empty()
                    && spec.split.is_empty()
                    && self.hooks.contains(&(dev.clone(), spec.direction))
            }
            Change::DelOldFrag { dev } => self.hooks.contains(&(dev.clone(), Direction::Egress)),
            Change::DelHook {
                dev,
                direction,
                moved: true,
                ..
            } => self.hooks.contains(&(dev.clone(), *direction)),
            // The qdisc would take the filters that stay with it.
            Change::DelClsact { dev } => self.hooks.iter().any(|(d, _)| d == dev),
            _ => false,
        }
    }
}

/// For each change, the [`Change::SetHook`] whose program is loaded before
/// it: that of a move that takes the old program away first (a
/// [`Change::DelHook`] with `moved`, the program of the same interface and
/// direction put in place after it; see [`hooks`]). Where it cannot be
/// loaded, the old one stays; and the gap of the move is that of the two
/// calls, without the verifier.
fn loaded_first(changes: &[Change]) -> Vec<Option<Change>> {
    changes
        .iter()
        .enumerate()
        .map(|(at, change)| {
            let Change::DelHook {
                dev,
                direction,
                moved: true,
                ..
            } = change
            else {
                return None;
            };
            changes[at + 1..]
                .iter()
                .find(|c| {
                    matches!(c, Change::SetHook { dev: d, spec, .. }
                        if d == dev && spec.direction == *direction)
                })
                .cloned()
        })
        .collect()
}

/// The interface a change of the programs (or their qdisc) is on.
fn tc_dev(change: &Change) -> Option<&str> {
    match change {
        Change::AddClsact { dev }
        | Change::DelClsact { dev }
        | Change::SetHook { dev, .. }
        | Change::DelHook { dev, .. }
        | Change::DelTcRule { dev, .. }
        | Change::DelOldFrag { dev }
        | Change::DelOldSpeed { dev }
        | Change::DelSwitch { dev, .. } => Some(dev),
        _ => None,
    }
}

/// `dev` is a trunk port or a tunnel of the desired state.
fn is_port(desired: &Desired, dev: &str) -> bool {
    desired.trunks.iter().any(|t| t.name == dev) || desired.tunnels.iter().any(|t| t.name == dev)
}

/// Logs that the table `bridge wanderlan` of older versions could not be
/// read (`why`; `None`: it could), once per reason: nothing this version
/// wants is there, so the reconcile goes on, and what an older version left
/// there stays.
fn note_unread_table(why: Option<&str>) {
    static LAST: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
    let mut last = LAST
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if last.as_deref() != why {
        if let Some(why) = why {
            tracing::warn!(
                "nftables table bridge wanderlan not read (what an older version left there stays): {why}"
            );
        }
        *last = why.map(str::to_string);
    }
}

/// The programs of the tunnels the last round of a reconcile in this
/// process found reduced to their split horizon
/// ([`crate::datapath::reduced_notes`]), for the status.
static REDUCED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// [`REDUCED`]: what the status says of the programs of the tunnels the
/// kernel refused.
pub fn reduced_notes() -> Vec<String> {
    REDUCED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

/// Logs the programs a filter of someone else (or a classic ingress qdisc)
/// keeps out (`left`, see [`hooks::left_out`]), and those that programs of
/// other software run before ([`hooks::run_before`]), each once: the rest
/// goes on without them.
fn note_left_out(left: &[String]) {
    static LAST: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
    let mut last = LAST
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if *last != left {
        for what in left.iter().filter(|w| !last.contains(w)) {
            tracing::warn!("{what}");
        }
        *last = left.to_vec();
    }
}

/// Returns true if the changes alter which tunnel ports exist or how they
/// forward (creation, deletion, isolation, attaching).
pub fn ports_changed(changes: &[Change]) -> bool {
    changes.iter().any(|c| match c {
        Change::CreateTunnel { .. }
        | Change::SetIsolated { .. }
        | Change::Attach { .. }
        | Change::Detach { .. } => true,
        Change::DeleteLink { name, .. } | Change::SetUp { name, .. } => is_tunnel_name(name),
        _ => false,
    })
}

/// Flushes the learned MAC addresses of the bridge. After a topology change
/// entries can point to a port through which the address is no longer
/// reachable (split horizon would drop the frames there); flushing makes the
/// bridge flood once and learn the new paths.
pub async fn flush_learned<N: System>(net: &N, bridge: &str) -> Result<(), SysError> {
    let links = net.links().await?;
    if let Some(link) = links.iter().find(|l| l.name == bridge && is_owned(l)) {
        net.flush_fdb(link.index, bridge).await?;
    }
    Ok(())
}

/// Removes everything wanderlan created. A step that fails does not stop
/// the others: the remaining tunnels, rules and bridges are still removed,
/// the failed step is tried once more, and the error then lists what failed.
pub async fn teardown<N: System>(
    net: &N,
    log: impl FnMut(&Change),
) -> Result<Vec<Change>, ReconcileError> {
    teardown_for(net, None, log).await
}

/// [`teardown`] where the next start may come soon: with `pause` the
/// connections of the breakouts outlive it for so many seconds
/// ([`crate::sys::pause`]).
pub async fn teardown_for<N: System>(
    net: &N,
    pause: Option<u32>,
    mut log: impl FnMut(&Change),
) -> Result<Vec<Change>, ReconcileError> {
    let mut applied = Vec::new();
    let mut failed = Vec::new();
    // The rules in Docker's chain, also where no breakout was in place, and
    // before what may fail.
    net.delete_docker_accept().await;
    let mut last = observe_for_teardown(net).await?;
    for _ in 0..2 {
        let changes = plan_teardown(&last.0);
        if changes.is_empty() {
            break;
        }
        failed.clear();
        // Deleting links does not change the indices of the remaining ones.
        for mut change in changes {
            if let Change::DeleteBreakout { pause: its } = &mut change {
                *its = pause;
            }
            log(&change);
            match apply(net, &last.0, &change).await {
                Ok(()) => applied.push(change),
                Err(e) => failed.push(e.to_string()),
            }
        }
        last = observe_for_teardown(net).await?;
    }
    let (actual, problems) = last;
    let pending = plan_teardown(&actual);
    if pending.is_empty() {
        // What failed before went in the second round.
        failed.clear();
    }
    failed.extend(problems);
    if !failed.is_empty() {
        return Err(ReconcileError::Incomplete(failed.join("; ")));
    }
    if pending.is_empty() {
        Ok(applied)
    } else {
        let list: Vec<String> = pending.iter().map(ToString::to_string).collect();
        Err(ReconcileError::NoConvergence(list.join("; ")))
    }
}

/// What the teardown needs to know, and what could not be read. The links
/// say what is wanderlan's; the VLAN entries are not needed for removing,
/// and without the tc state the rest is still removed (only rules on the
/// trunk may then stay, which is reported).
async fn observe_for_teardown<N: System>(net: &N) -> Result<(Actual, Vec<String>), SysError> {
    let links = links_by_name(net).await?;
    let mut problems = Vec::new();
    let tc = net.tc_state().await.unwrap_or_else(|e| {
        problems.push(e.to_string());
        BTreeMap::new()
    });
    let (nft, nft_error) = match net.nft_state().await {
        Ok(nft) => (nft, None),
        Err(e) => (None, Some(e.to_string())),
    };
    // Not read: the table bridge wanderlan an older version left may stay
    // (its split horizon, what else it had in it), so the teardown is not
    // done.
    if let Some(e) = &nft_error {
        problems.push(e.clone());
    }
    let (learn, nat_error) = match net.learn_state().await {
        Ok(learn) => (learn, None),
        Err(e) => (None, Some(e.to_string())),
    };
    if let Some(e) = &nat_error {
        problems.push(e.clone());
    }
    let (breakout, breakout_error) = match net.breakout_state(&[]).await {
        Ok(state) => (state, None),
        Err(e) => (BreakoutState::default(), Some(e.to_string())),
    };
    if let Some(e) = &breakout_error {
        problems.push(e.clone());
    }
    let actual = Actual {
        links,
        vlans: BTreeMap::new(),
        ipv4: BTreeSet::new(),
        ipv6: BTreeSet::new(),
        tc,
        nft,
        nft_error,
        remotes: BTreeMap::new(),
        learn,
        nat_error,
        breakout,
        breakout_error,
        bridge_netfilter: false,
        bpf_unavailable: None,
        access: Access::Helper,
        direct_refused: BTreeSet::new(),
        hooks_refused: BTreeMap::new(),
        ack_hold: None,
        detour: None,
        bundle: None,
        lane_reseq: None,
        relay_keep: None,
        relay: None,
        headers: BTreeMap::new(),
        // (The tunnels take their shapers along.)
        shape: ShapeState::default(),
        tcx: false,
        wireguard: BTreeMap::new(),
        wireguard_error: None,
        lanes_failed: BTreeMap::new(),
    };
    Ok((actual, problems))
}

#[cfg(test)]
mod tests;
