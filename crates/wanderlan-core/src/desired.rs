//! Desired system state derived from the configuration.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use crate::boxif::IpNet;
use crate::config::{
    Config, ConntrackSkip, Fragments, Local, LocalVid, NATIVE_VID, Network, PathGuard,
    SHAPE_AUTO_PERCENT, SHAPE_MIN, Shape, SplitSize, TunnelMode, control_ports_needing,
};
use crate::forwarding;
use crate::identity::{KEY_LEN, PeerIdentity, SiteId, WgSecret};
use crate::mtu;
use crate::sys::breakout::{BreakoutSpec, Egress, Uplinks, conf, nameable};
use crate::sys::hook::BundlePeer;
use crate::sys::nft::{DhcpRule, MssRule, PortDir, SplitRule};
use crate::sys::nft_ip::{FixedRule, LearnRule, LearnTable};
use crate::sys::nft_ip::{FragGuard, Guard, PmtuGuard, Senders, Shield, pmtu_floor};
use crate::sys::tc::{Direction, TcAction, TcRule};
use crate::sys::{BridgeOptions, PortVlans, VlanFlags, VxlanParams, WgKey, WgPeerSet};
use crate::topology::{self, TunnelKind};

/// Alias that marks interfaces created by wanderlan.
pub const OWNER_ALIAS: &str = "wanderlan";

/// The alias of a tunnel interface: the owner mark and the name of its peer,
/// so that `ip link` tells which site it leads to.
pub fn tunnel_alias(peer: &str) -> String {
    let peer: String = peer
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    format!("{OWNER_ALIAS} {peer}")
}

/// True for the alias of an interface wanderlan made: [`OWNER_ALIAS`], or
/// that and a name ([`tunnel_alias`]).
pub fn is_owner_alias(alias: Option<&str>) -> bool {
    alias.is_some_and(|a| {
        a == OWNER_ALIAS
            || a.strip_prefix(OWNER_ALIAS)
                .is_some_and(|rest| rest.starts_with(' '))
    })
}
/// MTU of the tunnel interfaces: full Ethernet frames. On a smaller path
/// the tunnel packets are fragmented outside (the VXLAN interface sends
/// without DF; the frames in it are tagged, so the kernel's path MTU
/// discovery for bridged frames leaves them alone, also those with DF), or
/// where fragments are lost the IPv4 packets inside (see
/// [`crate::sys::frag`]).
pub const TUNNEL_MTU: u32 = 1500;

/// The persistent keepalive through WireGuard (seconds) of every peer
/// whose endpoint is set (a client's server, the servers among each
/// other): the mapping of a NAT in front of a client stays, so its server
/// can always send to it, and every session is renewed before it expires
/// (a handshake older than a few minutes tells of a closed port, see
/// [`crate::api::WgPeerStatus::stuck`]).
pub const WG_KEEPALIVE: u16 = 25;

/// The last control ports of its server a client remembers
/// ([`Runtime::note_server_ports`]).
const SERVER_PORTS: usize = 8;

/// Prefix of the bridges of additional trunks (`wl-<trunk>`). The default
/// trunk is in the bridge `bridge` of `local.toml` ([`crate::BRIDGE_NAME`]
/// by default).
pub const SEGMENT_PREFIX: &str = "wl-";
/// Longest interface name Linux accepts.
const IFNAME_MAX: usize = 15;

/// Options wanderlan sets on its bridges.
pub const BRIDGE_OPTIONS: BridgeOptions = BridgeOptions {
    vlan_filtering: true,
    stp: false,
    default_pvid: 0,
    nf_call: false,
    vlan_stats: true,
};

/// A trunk port and its bridge: one segment of this site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrunkSpec {
    /// Interface name.
    pub name: String,
    /// The bridge of this trunk and its tunnels.
    pub bridge: String,
    /// VLAN membership.
    pub vlans: PortVlans,
    /// VLAN translation rules (tc), sorted.
    pub tc: Vec<TcRule>,
    /// Only the main port of the default segment must exist; a missing
    /// further port (e.g. an unplugged USB adapter) is left out.
    pub required: bool,
    /// Why the port is down (blocked by the loop guard), if it is.
    pub down_reason: Option<String>,
}

/// One tunnel port (VXLAN).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelSpec {
    /// Interface name (`vx` and the start of the peer's identity).
    pub name: String,
    /// Remote site.
    pub peer: SiteId,
    /// How the remote site is called (for messages).
    pub peer_name: String,
    /// The alias of the interface ([`tunnel_alias`]).
    pub alias: String,
    /// The bridge (segment) the tunnel belongs to: that of its trunk.
    pub bridge: String,
    /// VXLAN parameters.
    pub params: VxlanParams,
    /// A UDP checksum outside: where the tunnel leaves by an Ethernet
    /// interface ([`Runtime::underlay_ether`]). The NIC computes it; the NIC
    /// of the other end checks it, and the kernel there takes from it the
    /// sum over the whole packet, so the checksum of the inner TCP or UDP
    /// needs no pass over the data of its own. Not through an interface of
    /// IP packets (WireGuard, PPP, tun): WireGuard would compute it in
    /// software, and gains nothing on the way in. Nor where the cards below
    /// segment tunnel packets only without one: with it, the CPU would
    /// segment them. Older versions send none; either end takes tunnel
    /// packets with and without one (IPv4). Set only when the tunnel is
    /// made (see [`crate::reconcile`]). Over IPv6 a tunnel without one
    /// sends a zero checksum, and every tunnel over IPv6 takes such packets.
    /// Never inside WireGuard (it checks its packets by their tag).
    pub udp_csum: bool,
    /// How its packets are wrapped on the path: the family of the tunnel,
    /// and whether the tunnel runs inside the WireGuard device of the
    /// network ([`WgSpec`]; its VXLAN then runs between the inner addresses
    /// over IPv4, on the inner port, see [`crate::config::inner_port_for`]).
    /// The overhead of MSS clamping, splitting and shaping follows it.
    pub encap: mtu::Encap,
    /// Where the tunnel sends to; `None` until a client behind NAT has
    /// shown where its packets come from.
    pub remote: Option<SocketAddr>,
    /// Split horizon: isolated ports do not forward to each other. Every
    /// tunnel port is isolated, so frames from one tunnel never enter another.
    pub isolated: bool,
    /// Whether the port should be up.
    pub enabled: bool,
    /// Why it is down: blocked by the loop guard, or a site is offline.
    pub down_reason: Option<String>,
    /// VLAN membership: the VLANs both ends take part in.
    pub vlans: PortVlans,
    /// The rate of its shaper in bit/s (`shape`), if it has one.
    pub shape: Option<u64>,
    /// RPS may be on for its interface (`rps_tunnel` not `off`): the
    /// uplinks clear the flow hash of the tunnel packets as they come in,
    /// so that its frames are spread by their own flows once unpacked
    /// ([`crate::sys::rehash`]).
    pub rps: bool,
    /// The limits of the broadcast and multicast frames into it per VLAN
    /// (`storm`, `[storm_vlans]`, [`crate::sys::storm`]), if there are any.
    pub storm: Option<crate::sys::storm::StormLimits>,
    /// The classes of VLANs in its shaper (`[priority]`, where `shape` is
    /// not off; [`crate::sys::prio`]), sorted by VLAN; empty: none (its
    /// cake has one tin then, else four).
    pub priority: Vec<(u16, crate::config::Priority)>,
}

/// The WireGuard device of a network with encrypted tunnels: their VXLAN
/// tunnels run inside it, between the inner addresses of the sites
/// ([`topology::inner_address`]), one peer per encrypted tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WgSpec {
    /// Interface name ([`topology::wireguard_name`]).
    pub name: String,
    /// Its alias: the owner mark, and the name of the network but the
    /// default one.
    pub alias: String,
    /// The UDP port it listens on and sends from
    /// ([`crate::config::wireguard_port_for`]).
    pub listen_port: u16,
    /// The port of the VXLAN tunnels inside it
    /// ([`crate::config::inner_port_for`]): only what comes out of the
    /// device reaches it ([`Guard`]).
    pub inner_port: u16,
    /// Its private key (derived from the identity); never in the debug
    /// output.
    pub private_key: WgSecret,
    /// The public key of that (what the device shows).
    pub public_key: WgKey,
    /// The inner address of this site on it (/32).
    pub address: Ipv4Addr,
    /// Its MTU ([`mtu::WIREGUARD_MTU`]: a full frame in its VXLAN packet).
    pub mtu: u32,
    /// The peers whose keys are known, by the name of their tunnel.
    pub peers: Vec<WgPeerSpec>,
    /// Its lane devices ([`crate::lanes`]): one per lane that a tunnel of
    /// the network has, by lane; empty without lanes. Key, alias and MTU
    /// are those of this device.
    pub lanes: Vec<WgLaneSpec>,
    /// The tunnels with lanes, as the programs of the lanes need them
    /// (in the order of the peers); empty without lanes.
    pub lane_tunnels: Vec<LaneTunnelSpec>,
    /// The MTU of the route to the inner address of a peer whose tunnel
    /// splits between the boxes ([`Desired::whole`]): what WireGuard
    /// carries over the path to it ([`crate::relay::leg_mtu`]), so that the
    /// kernel fragments a larger VXLAN packet before WireGuard. The routes
    /// to the other peers have none (the device's).
    pub route_mtu: BTreeMap<Ipv4Addr, u16>,
    /// The peers whose VXLAN packets are compressed on their way into the
    /// device ([`crate::sys::compress`]): those that said they decode
    /// ([`Runtime::decoders`]), unless this box turned the compression off
    /// ([`Runtime::compress_off`]); by inner address, with the port of
    /// their tunnels inside. Every device decodes, whatever it sends.
    pub compress: Vec<(Ipv4Addr, u16)>,
    /// Those of [`WgSpec::compress`] that the table of the compression
    /// goes to ([`crate::sys::ctable`]): they said they decode it
    /// ([`Runtime::table_peers`]) and have a slot here
    /// ([`Runtime::table_slots`]), unless the table is off here
    /// ([`Runtime::table_off`]); with their slot.
    pub table: Vec<(Ipv4Addr, u8)>,
    /// The peers whose packets of the table write and read their entries
    /// here: every encrypted peer with a slot, unless the table is off
    /// here; by inner address, with the slot.
    pub decode_table: Vec<(Ipv4Addr, u8)>,
    /// The peers whose tunnel packets too large for the path are cut on the
    /// device, the rest of one in the packet of the next
    /// ([`crate::sys::bundle`]): of those in [`WgSpec::route_mtu`] the ones
    /// that said they put them together ([`Runtime::unbundlers`]), unless
    /// the bundling is off here ([`Runtime::bundle_off`]). The route to one
    /// has its MTU only until the programs that do it are in place
    /// ([`crate::datapath::bundling`]).
    pub bundle: Vec<BundlePeer>,
    /// The peers whose bundles the device takes: every encrypted peer,
    /// unless the bundling is off here.
    pub unbundle: Vec<BundlePeer>,
    /// The tunnels with a send limit, or that learn one ([`limited`],
    /// [`crate::sys::limit`]): by the inner address of the peer, with its
    /// slot ([`Runtime::limit_slots`]). Everything into them is counted as
    /// it leaves this device and its lane devices, and wanderlan's fq on
    /// them keeps it until its time.
    pub limit: Vec<crate::sys::limit::LimitPeer>,
    /// The peers whose packets are counted as they arrive on those devices
    /// ([`crate::sys::limit::emit_count`]), for the send limits they learn:
    /// every encrypted peer with a slot ([`Runtime::got_slots`]), whatever
    /// is set here.
    pub counted: Vec<crate::sys::limit::LimitPeer>,
}

impl WgSpec {
    /// Its peer for `site`.
    pub fn peer(&self, site: SiteId) -> Option<&WgPeerSpec> {
        self.peers.iter().find(|p| p.peer == site)
    }

    /// Its lane device of lane `lane`.
    pub fn lane(&self, lane: u8) -> Option<&WgLaneSpec> {
        self.lanes.iter().find(|l| l.lane == lane)
    }

    /// Its device and those of its lanes, by name.
    pub fn devices(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.name.as_str()).chain(self.lanes.iter().map(|l| l.name.as_str()))
    }

    /// The same without the lanes `from` and above (`1`: none), the
    /// tunnels with lanes cut to below it: where a lane failed.
    pub fn lanes_below(&self, from: u8) -> Self {
        let mut out = self.clone();
        out.lanes.retain(|l| l.lane < from);
        for t in &mut out.lane_tunnels {
            t.lanes = t.lanes.min(from);
            t.live.retain(|l| *l < from);
            t.wire_ports.retain(|l, _| *l < from);
            t.wire_old.retain(|l, _| *l < from);
        }
        out.lane_tunnels.retain(|t| t.lanes > 1);
        out
    }
}

/// A lane device of a network ([`crate::lanes`]): one more WireGuard device
/// with the network's key, a port of its own on the box, and a peer for
/// each tunnel that has the lane. It has no route: what it decrypts goes
/// to the inner port where it comes in (with the network's address on
/// it), or as if it came out of the network's device (without)
/// ([`Self::local`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WgLaneSpec {
    /// The lane, 1 to [`crate::lanes::LANES_MAX`] − 1.
    pub lane: u8,
    /// Interface name ([`topology::lane_name`]).
    pub name: String,
    /// The UDP port it listens on and sends from on the box
    /// ([`crate::config::lane_port_for`]).
    pub listen_port: u16,
    /// What it decrypts is taken where it comes in, in the order WireGuard
    /// delivers it (the guard of the inner port lets it in, [`Guard`]). It
    /// then carries the inner address of the network's device
    /// ([`WgSpec::address`]): loose reverse path filtering drops what comes
    /// in on a device without an IPv4 address unless the route back to its
    /// source leaves there, and the route to the peer's inner address
    /// leaves through the network's device. Where strict reverse path
    /// filtering holds
    /// ([`Runtime::lanes_rp_strict`]) the kernel would drop it there (the
    /// inner address of the peer is routed through the network's device),
    /// so it goes to the ingress of that device instead
    /// ([`crate::sys::lanes::emit_to_base`]): a redirect, which hands each
    /// packet to the backlog of the CPU that decrypted it last, and lets a
    /// connection's segments overtake each other where WireGuard's
    /// delivery moves between CPUs.
    pub local: bool,
    /// Its peers: the tunnels with this lane, with the preshared key of
    /// the lane ([`crate::lanes::lane_psk`]); at the lane client where the
    /// lane server's device of the lane is (its port on the server's box,
    /// which the programs of the uplinks translate), at the lane server
    /// learned from the handshakes.
    pub peers: Vec<WgPeerSpec>,
}

/// An encrypted tunnel with lanes, as the programs of the lanes need it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaneTunnelSpec {
    /// The remote site.
    pub peer: SiteId,
    /// The tunnel (VXLAN) inside.
    pub tunnel: String,
    /// The inner address of the peer: where the flows to steer go.
    pub inner: Ipv4Addr,
    /// The part of this site.
    pub role: crate::lanes::Role,
    /// The lanes both ends agree on, lane 0 included (2 or more; devices
    /// and peers may stay for more a while, [`Runtime::lanes_kept`]).
    pub lanes: u8,
    /// The lanes (beyond 0, below `lanes`) that take new flows
    /// ([`Runtime::lanes_live`]).
    pub live: BTreeSet<u8>,
    /// At the lane client: the peer's WireGuard port, where all its lanes
    /// reach it on the wire; `None` at the lane server.
    pub server: Option<SocketAddr>,
    /// The tunnel port of the peer: its lane `L` listens on
    /// [`crate::config::lane_port_for`] of it on its box.
    pub peer_tunnel_port: u16,
    /// At the lane client, by lane (1 on): the source port the lane takes
    /// on the wire ([`Runtime::lane_ports`]); a lane without one has no
    /// peer yet.
    pub wire_ports: BTreeMap<u8, u16>,
    /// At the lane client, by lane: the port on the wire a lane had before
    /// it took another ([`Runtime::lane_ports_old`]), whose replies the
    /// programs still take for it.
    pub wire_old: BTreeMap<u8, u16>,
    /// The lane a new flow takes before the daemon weighs the lanes: the
    /// one with the least round trip as far as it is known
    /// ([`Runtime::lane_first`]), else 0.
    pub first: u8,
    /// The skbs of a flow its steering sends through one lane before the
    /// next takes over (an experiment, [`Runtime::lane_stripe`]); 0: every
    /// flow on its one lane. With a stripe the pacer runs the tunnel as one
    /// path (its programs know no lanes, [`crate::datapath`]).
    pub stripe: u8,
}

/// A peer of a WireGuard device: the site at the other end of an encrypted
/// tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WgPeerSpec {
    /// The tunnel (VXLAN) it carries.
    pub tunnel: String,
    /// The remote site.
    pub peer: SiteId,
    /// How it is called (for messages).
    pub peer_name: String,
    /// What the device gets for it: servers know where each other are, a
    /// client knows its server, both with a keepalive ([`WG_KEEPALIVE`]);
    /// a server learns where its clients are from their handshakes.
    pub set: WgPeerSet,
}

/// Everything wanderlan manages on one site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Desired {
    /// Bridge options (the same for every bridge).
    pub bridge_options: BridgeOptions,
    /// The trunks, each with a bridge of its own: the default trunk (in
    /// the bridge of `local.toml`, [`crate::BRIDGE_NAME`] by default) first,
    /// then the trunks of single tunnels by name.
    pub trunks: Vec<TrunkSpec>,
    /// Tunnels to the peer sites, sorted by name.
    pub tunnels: Vec<TunnelSpec>,
    /// Address of the site in the network.
    pub local_address: IpAddr,
    /// TCP MSS clamping rules (the BPF programs of the tunnels,
    /// [`crate::datapath`]).
    pub mss: BTreeSet<MssRule>,
    /// Split horizon in the BPF programs of the tunnels instead of
    /// `isolated` ports, where this site passes VLANs on between server
    /// tunnels (see [`forwarding`], [`crate::datapath`]).
    pub split: BTreeSet<SplitRule>,
    /// Broadcast DHCP replies for the mapped VLANs whose DHCP replies went
    /// missing (see [`Runtime::dhcp_broadcast`]).
    pub dhcp: BTreeSet<DhcpRule>,
    /// The UDP port of the tunnels.
    pub tunnel_port: u16,
    /// The control port (UDP probes, TCP sync) of the site.
    pub control_port: u16,
    /// Tunnels that cannot be built, by peer, with the reason.
    pub unbuilt: BTreeMap<SiteId, String>,
    /// Of those, the peers whose identity collides with that of another
    /// tunnel of this site, or with this box ([`collisions`]).
    pub collisions: BTreeSet<SiteId>,
    /// The clients behind NAT (see [`crate::sys::nft_ip`]): those whose
    /// endpoints are learned (the BPF programs of the uplinks), the tunnels
    /// through NAT (their programs send from the tunnel port, see
    /// [`crate::datapath`]), and the tunnel packets that skip connection
    /// tracking (only where it is loaded; the table `ip wanderlan`).
    pub learn: LearnTable,
    /// The local breakouts (see [`crate::breakout`]), one per segment with
    /// a tunnel and VLAN with a breakout.
    pub breakout: Vec<BreakoutSpec>,
    /// The tunnels whose IPv4 packets this box splits itself, by name, with
    /// the largest IP packet that fits (see [`crate::sys::frag`]).
    pub frag: BTreeMap<String, u16>,
    /// Of those, the encrypted tunnels to peers that take their tunnel
    /// packets in parts ([`Runtime::reassemblers`]): a frame of up to a full
    /// one goes whole, its VXLAN packet split between the two boxes inside
    /// WireGuard (the route to the peer has the MTU of the path,
    /// [`WgSpec::route_mtu`]); only a larger one is split by this box.
    pub whole: BTreeSet<String>,
    /// Of those, the tunnels whose packets are cut on the WireGuard device
    /// ([`WgSpec::bundle`]): a frame whose checksum is still to be computed
    /// goes through the detour before.
    pub bundled: BTreeSet<String>,
    /// The programs of the trunk ports and tunnels learn the devices
    /// ([`Runtime::learn_devices`]).
    pub learn_devices: bool,
    /// Whether they compare the spanning tree messages of the switches
    /// (`spanning_tree`, [`crate::sys::spantree`]; with the learning of the
    /// devices, whose block reads these frames).
    pub spanning_tree: crate::config::SpanningTree,
    /// The WireGuard devices of the encrypted tunnels: one per network
    /// with such a tunnel (the box puts the networks together).
    pub wireguard: Vec<WgSpec>,
    /// The addresses of this box in VLANs of the network. Not part of the
    /// reconcile: the daemon puts them in place beside it, so a failure of
    /// one never stops a tunnel.
    pub boxes: crate::boxif::Boxes,
}

impl Desired {
    /// Names of the bridges, each once (several trunk ports share one).
    pub fn bridges(&self) -> impl Iterator<Item = &str> {
        let mut seen = BTreeSet::new();
        self.trunks
            .iter()
            .map(|t| t.bridge.as_str())
            .filter(move |b| seen.insert(*b))
    }

    /// The default trunk.
    pub fn default_trunk(&self) -> Option<&TrunkSpec> {
        self.trunks.first()
    }

    /// The same without the WireGuard lanes `from` and above of the
    /// network with `tag` (`1`: none): where a lane failed. The guard of
    /// its inner port no longer lets them in (a link of another program
    /// may have the name of one).
    pub fn lanes_below(&self, tag: char, from: u8) -> Self {
        let name = topology::wireguard_name(tag);
        let mut out = self.clone();
        for w in &mut out.wireguard {
            if w.name == name {
                *w = w.lanes_below(from);
            }
        }
        let below = |l: &String| topology::lane_of_name(l).is_some_and(|(_, lane)| lane < from);
        out.learn.guards = std::mem::take(&mut out.learn.guards)
            .into_iter()
            .map(|mut g| {
                if g.dev == name {
                    g.lanes.retain(below);
                }
                g
            })
            .collect();
        out.learn.frag_guards = std::mem::take(&mut out.learn.frag_guards)
            .into_iter()
            .map(|mut g| {
                if g.dev == name {
                    g.lanes.retain(below);
                }
                g
            })
            .collect();
        out.learn.shield.senders = std::mem::take(&mut out.learn.shield.senders)
            .into_iter()
            .map(|mut s| {
                if s.devices.contains(&name) {
                    s.devices.retain(|d| *d == name || below(d));
                }
                s
            })
            .collect();
        out
    }

    /// The sysctls the breakouts set (to read before comparing).
    pub fn breakout_sysctls(&self) -> Vec<String> {
        let paths: BTreeSet<&String> = self
            .breakout
            .iter()
            .flat_map(|b| b.sysctls.keys())
            .collect();
        paths.into_iter().cloned().collect()
    }
}

/// The bridge of `trunk`: `bridge` for the default trunk `default_trunk`
/// (none if it is empty), `wl-<trunk>` for every other (`wl-` and a hash if
/// the name is too long).
pub fn bridge_for(trunk: &str, default_trunk: &str, bridge: &str) -> String {
    if !default_trunk.is_empty() && trunk == default_trunk {
        return bridge.to_string();
    }
    let name = format!("{SEGMENT_PREFIX}{trunk}");
    if name.len() <= IFNAME_MAX {
        return name;
    }
    // FNV-1a: stable across versions and platforms.
    let hash = trunk.bytes().fold(0x811c_9dc5_u32, |h, b| {
        (h ^ u32::from(b)).wrapping_mul(0x0100_0193)
    });
    format!("{SEGMENT_PREFIX}{:08x}", hash)
}

/// Runtime information that, besides the configuration, shapes the desired
/// state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Runtime {
    /// Tunnel interfaces shut down by the loop guard.
    pub blocked: BTreeSet<String>,
    /// Usable outer MTU per peer, after the local route checks.
    pub pmtu: BTreeMap<SiteId, u16>,
    /// Entries in `pmtu` that are only local budgets so far. They bound
    /// their own tunnel but are not measurements for the preliminary MSS.
    pub provisional_pmtu: BTreeSet<SiteId>,
    /// A smaller local limit still applies, even if the DF probes or
    /// the test of fragments would allow larger packets.
    pub mtu_held: BTreeSet<SiteId>,
    /// What the last DF search towards the present address of a peer found,
    /// whatever the kernel keeps for the route there (`pmtu` is the smaller
    /// of the two): the floor below which no ICMP message lowers the latter
    /// comes from this alone.
    pub df_pmtu: BTreeMap<SiteId, u16>,
    /// The address of the peer that search went to.
    pub df_address: BTreeMap<SiteId, IpAddr>,
    /// The largest packets that arrive in order at a peer, where those of
    /// the path MTU do not (the probes found out; see [`split_size`]).
    pub in_order: BTreeMap<SiteId, u16>,
    /// The peers whose path loses fragments: tunnel packets larger than
    /// the path, fragmented, do not arrive (the probes found out).
    pub fragments_lost: BTreeSet<SiteId>,
    /// Interface MTU from the preliminary address lookup. UDP policy and
    /// learned endpoints can send the actual packets another way.
    pub underlay_mtu: BTreeMap<SiteId, u16>,
    /// The peers whose tunnel leaves by an Ethernet interface (as the kernel
    /// routes its packets now): their tunnels get a UDP checksum
    /// ([`TunnelSpec::udp_csum`]). Not those through an interface of IP
    /// packets (WireGuard, PPP, tun), nor those whose route is not known,
    /// nor those whose cards segment tunnel packets only without one.
    pub underlay_ether: BTreeSet<SiteId>,
    /// VNIs of the tunnels to peers whose identity is known (both sites
    /// have one, the keys derive from them); there is no tunnel to the
    /// others.
    pub vnis: BTreeMap<SiteId, u32>,
    /// What the probes found about the identity of the peers with a key. A
    /// tunnel with a key comes up only once its peer is confirmed.
    pub identity: BTreeMap<SiteId, PeerIdentity>,
    /// The private key of this site's WireGuard device
    /// ([`crate::identity::Identity::wireguard_secret`]); `None`: no
    /// encrypted tunnel can come up.
    pub wg_private: Option<WgSecret>,
    /// The public WireGuard keys of the peers, as their encrypted probes
    /// tell them. An encrypted tunnel waits for the key of its peer.
    pub wg_keys: BTreeMap<SiteId, [u8; KEY_LEN]>,
    /// The preshared keys of the WireGuard peers
    /// ([`crate::identity::PairKeys::wireguard_psk`]), by peer: with the
    /// VNIs, from the two identities.
    pub wg_psks: BTreeMap<SiteId, WgSecret>,
    /// Why this kernel has no WireGuard, once that turned out: no
    /// encrypted tunnel is built.
    pub wg_unavailable: Option<String>,
    /// Where the tunnel packets of the clients of this site come from (the
    /// NAT in front of them chooses the port; over IPv6 a stateful firewall
    /// lets the server's packets in only from there), learned from their
    /// keepalives.
    pub endpoints: BTreeMap<SiteId, SocketAddr>,
    /// The clients of this site that it reaches directly, at this address
    /// (they passed the test of `wanderlan_core::nat`): their tunnels run
    /// direct.
    pub direct: BTreeMap<SiteId, IpAddr>,
    /// The uplink of this site (a client) reaches it directly and runs the
    /// tunnel direct.
    pub uplink_direct: bool,
    /// A client over IPv6 whose address in the network is not on the box
    /// (its prefix changed; that entry is its server's): the address it
    /// sends from instead ([`fallback_source`]).
    pub source6: Option<std::net::Ipv6Addr>,
    /// Connection tracking is loaded (it would cost every tunnel packet).
    pub conntrack: bool,
    /// The interfaces the breakouts can leave by.
    pub uplinks: Uplinks,
    /// The current values of the sysctls the breakouts depend on (path
    /// below `/proc/sys/net`, see [`breakout_sysctl_paths`]).
    pub sysctls: BTreeMap<String, String>,
    /// The sysctls can be written (not in a container).
    pub sysctl_writable: bool,
    /// The kernel has no IPv6 (`ipv6.disable=1`): no IPv6 sysctls either.
    pub ipv6_disabled: bool,
    /// Why this kernel runs no BPF programs of wanderlan, once that turned
    /// out: nothing breaks out (which frames go to a router is up to them).
    pub bpf_unavailable: Option<String>,
    /// Why this box cannot hold new connections
    /// ([`crate::fwcheck::strict`]), once that turned out: a strict
    /// breakout stays in the tunnel.
    pub strict_unavailable: Option<String>,
    /// The ports (control, tunnel) the direct peers say they use now, in
    /// their probes: they win over their entries in the network, which
    /// learn a change only with the sync.
    pub peer_ports: BTreeMap<SiteId, (u16, u16)>,
    /// The control ports at which this site knew its server so far, newest
    /// last (see [`Self::note_server_ports`]).
    pub server_ports: BTreeMap<SiteId, Vec<u16>>,
    /// The version of wanderlan the direct peers say they run, in their
    /// probes (empty: they say none, they run a version before that).
    pub peer_versions: BTreeMap<SiteId, String>,
    /// (trunk, VLAN of the network) whose DHCP requests ask for broadcast
    /// replies: the mapped VLAN also arrives as it is at the trunk (it is
    /// in one switch network with a peer, see [`dropped_mappings`]) and
    /// DHCP requests from there went unanswered.
    pub dhcp_broadcast: BTreeSet<(String, u16)>,
    /// The ports the devices of a breakout with UPnP opened, by its number
    /// ([`crate::breakout::id`]).
    pub upnp: BTreeMap<u16, Vec<crate::upnp::PortMapping>>,
    /// The established connections of the breakouts take the fast path
    /// ([`crate::sys::breakout`]): the kernel has flowtables and the
    /// setting `breakout_fastpath` is on.
    pub breakout_fastpath: bool,
    /// What the latest speed test or calibration measured through the
    /// tunnel to a peer towards it (bit/s of the frames in the tunnel): the
    /// capacity `shape = "auto"` shapes below. The daemon keeps it for its
    /// next start.
    pub measured_up: BTreeMap<SiteId, u64>,
    /// The peers whose tunnel is measured right now (a speed test or a
    /// calibration, by either side): no shaper on it meanwhile, else the
    /// measurement would see the shaper's rate, not the tunnel's.
    pub unshaped: BTreeSet<SiteId>,
    /// The programs of the trunk ports and tunnels learn the IP addresses
    /// and DHCP names of the devices for the MAC table
    /// ([`crate::sys::neigh`]). The daemon turns it on.
    pub learn_devices: bool,
    /// What this box offers of WireGuard lanes per encrypted tunnel, by
    /// peer ([`crate::lanes`]); a peer without an entry gets one lane.
    pub lane_offers: BTreeMap<SiteId, crate::lanes::LaneOffer>,
    /// What the peers offer of WireGuard lanes for their tunnel to this
    /// site, as their probes say it; a peer without an entry says nothing.
    pub peer_lanes: BTreeMap<SiteId, crate::lanes::LaneOffer>,
    /// What this box tells the peers that read it about its lanes beyond
    /// the offers ([`crate::lanes::LaneNote`]).
    pub lane_notes: BTreeMap<SiteId, crate::lanes::LaneNote>,
    /// The last note of each peer that told one.
    pub peer_lane_notes: BTreeMap<SiteId, crate::lanes::LaneNote>,
    /// Lanes a tunnel keeps for a while beyond its agreement (devices and
    /// peers; no new flow goes there): after this box's offer for it
    /// dropped, the peer stops sending on them before they go.
    pub lanes_kept: BTreeMap<SiteId, u8>,
    /// At the lane client of a tunnel: the source port of each lane on the
    /// wire, by (peer, lane), as the port trials chose it. A lane peer of
    /// the lane client waits for its port.
    pub lane_ports: BTreeMap<(SiteId, u8), u16>,
    /// At the lane client, by (peer, lane): the port on the wire a lane
    /// left a moment ago (it took another, the daemon's re-roll). The
    /// lane server sends there until a packet from the new port reached
    /// it: the programs of the uplinks still take its replies for the
    /// lane meanwhile.
    pub lane_ports_old: BTreeMap<(SiteId, u8), u16>,
    /// The lanes (beyond 0) of each tunnel that take new flows: those that
    /// shook hands and did not stall ([`LaneTunnelSpec::live`]).
    pub lanes_live: BTreeMap<SiteId, BTreeSet<u8>>,
    /// At the lane client, by (peer, lane): the lanes whose mark the
    /// programs of the uplinks carry ([`crate::datapath::LanesApplied`]).
    /// A lane peer gets its endpoint only then: its first handshake would
    /// else leave unmarked, to the lane's own port on the server.
    pub lane_marked: BTreeSet<(SiteId, u8)>,
    /// The lane of each tunnel with the least round trip, where the daemon
    /// knows it ([`LaneTunnelSpec::first`]).
    pub lane_first: BTreeMap<SiteId, u8>,
    /// Strict reverse path filtering holds for the lane devices of this
    /// box ([`crate::sys::lanes::rp_strict`]): what a lane decrypts goes to
    /// the network's device ([`WgLaneSpec::local`]).
    pub lanes_rp_strict: bool,
    /// The lanes of every tunnel stripe its flows, this many skbs through
    /// one lane before the next takes over (an experiment the daemon reads
    /// at its start, [`crate::sys::lanes::STRIPE_ENV`]); 0: each flow stays
    /// on its lane.
    pub lane_stripe: u8,
    /// The peers that decode the compressed VXLAN packets of the encrypted
    /// tunnel to them, as their answers to the probes say
    /// ([`crate::mtu::wire::FLAG_DECODES`]).
    pub decoders: BTreeSet<SiteId>,
    /// The peers that take the VXLAN packets of the encrypted tunnel to
    /// them in parts and put them together with limits of their own, as
    /// their answers to the probes say
    /// ([`crate::mtu::wire::MORE_REASSEMBLES`]): towards them a frame too
    /// large for the path goes whole, split between the boxes
    /// ([`Desired::whole`]).
    pub reassemblers: BTreeSet<SiteId>,
    /// The peers that put the bundles of this box together, as their
    /// answers to the probes say ([`crate::mtu::wire::MORE_UNBUNDLES`]).
    pub unbundlers: BTreeSet<SiteId>,
    /// The bundling is off here ([`crate::sys::bundle::ENV`], read at the
    /// start): this box sends none and does not say it takes them.
    pub bundle_off: bool,
    /// This box compresses nothing and does not say it decodes
    /// ([`crate::sys::compress::ENV`], read at the start); it decodes all
    /// the same.
    pub compress_off: bool,
    /// The table of the compression is off here
    /// ([`crate::sys::ctable::ENV`], or the compression is off): the
    /// stateless compression only, to every peer.
    pub table_off: bool,
    /// The peers that decode the table of the compression, as their
    /// answers to the probes say ([`crate::mtu::wire::FLAG_TABLE`]).
    pub table_peers: BTreeSet<SiteId>,
    /// The slot of the table of each encrypted peer here
    /// ([`crate::sys::ctable::assign`]).
    pub table_slots: BTreeMap<SiteId, u8>,
    /// The slots of the send limits ([`crate::sys::limit::assign`]) by the
    /// peer of their tunnel: those of [`limited`], as far as slots last.
    pub limit_slots: BTreeMap<SiteId, u8>,
    /// The slots of the counts of what arrives
    /// ([`crate::sys::limit::assign_got`]) by the peer it comes from: every
    /// encrypted one, as far as slots last.
    pub got_slots: BTreeMap<SiteId, u8>,
    /// The machine id and the serial number of the box, for the derived
    /// MAC addresses of the box interfaces.
    pub hardware: crate::boxif::hardware::Hardware,
    /// The peers whose tunnel passes packets now: they answer the probes,
    /// and of an encrypted tunnel WireGuard shook hands a while ago at most
    /// (kept only while there are box interfaces).
    pub carrying: BTreeSet<SiteId>,
    /// The public addresses the box itself has in VLANs of its networks:
    /// no breakout takes what goes there.
    pub box_addresses: BTreeSet<IpAddr>,
}

impl Runtime {
    /// The control port of `peer`: the one it uses now, else its entry.
    pub fn control_port_of(&self, network: &Network, peer: SiteId) -> u16 {
        self.peer_ports
            .get(&peer)
            .map_or_else(|| network.control_port_of(peer), |p| p.0)
    }

    /// Notes where `peer`, the server of this site, is now: the control port
    /// of its entry and the one it told. The last [`SERVER_PORTS`] stay.
    pub fn note_server_ports(&mut self, network: &Network, peer: SiteId) {
        let at = self.control_port_of(network, peer);
        self.server_ports.retain(|id, _| *id == peer);
        let ports = self.server_ports.entry(peer).or_default();
        for port in [network.control_port_of(peer), at] {
            ports.retain(|p| *p != port);
            ports.push(port);
        }
        ports.drain(..ports.len().saturating_sub(SERVER_PORTS));
    }

    /// The other control ports where `peer`, the server of this site, may be
    /// while it does not answer at [`Self::control_port_of`]: it never
    /// contacts a client first, so a client that did not hear of a move
    /// looks for it. The one of its entry and those it was at before (it
    /// took back a change of its ports that it had told this site, maybe the
    /// last of several), and those from which a site needs the port this
    /// site knows for its tunnels (moved there, it closed that one at once).
    pub fn control_ports_elsewhere(&self, network: &Network, peer: SiteId) -> BTreeSet<u16> {
        let at = self.control_port_of(network, peer);
        let listed = network.control_port_of(peer);
        let before = self.server_ports.get(&peer).into_iter().flatten().copied();
        [at, listed]
            .into_iter()
            .flat_map(|port| std::iter::once(port).chain(control_ports_needing(port)))
            .chain(before)
            .filter(|port| *port != at)
            .collect()
    }

    /// The tunnel port of `peer`: the one it uses now, else its entry.
    pub fn tunnel_port_of(&self, network: &Network, peer: SiteId) -> u16 {
        self.peer_ports
            .get(&peer)
            .map_or_else(|| network.tunnel_port_of(peer), |p| p.1)
    }

    /// The WireGuard lanes of the tunnel to `peer` both ends agree on
    /// (lane 0 included): by the notes of both where both told one
    /// ([`crate::lanes::there`]), else by the offers in the probes
    /// ([`crate::lanes::agreed`]).
    pub fn lanes_agreed(&self, peer: SiteId) -> u8 {
        if let (Some(own), Some(theirs)) =
            (self.lane_notes.get(&peer), self.peer_lane_notes.get(&peer))
        {
            return crate::lanes::there(own, theirs);
        }
        crate::lanes::agreed(
            self.lane_offers
                .get(&peer)
                .copied()
                .unwrap_or(crate::lanes::LaneOffer::ONE),
            self.peer_lanes.get(&peer).copied(),
        )
    }

    /// The lanes of the tunnel to `peer` that have devices and peers: the
    /// agreed ones, or more while it keeps them ([`Self::lanes_kept`]).
    pub fn lanes_built(&self, peer: SiteId) -> u8 {
        self.lanes_agreed(peer)
            .max(self.lanes_kept.get(&peer).copied().unwrap_or(1))
            .min(crate::lanes::LANES_MAX)
    }

    /// How the tunnel `t` runs: through NAT where `local` says so
    /// ([`Local::tunnel_modes`]), else servers among each other direct, a
    /// client tunnel direct once the server reached the client directly.
    pub fn mode(&self, t: &topology::Tunnel<'_>, local: &Local) -> TunnelMode {
        if local.pinned_nat(t.peer.id) {
            return TunnelMode::Nat;
        }
        let direct = match t.kind {
            TunnelKind::Server => true,
            TunnelKind::Uplink => self.uplink_direct,
            TunnelKind::Client => self.direct.contains_key(&t.peer.id),
        };
        if direct {
            TunnelMode::Direct
        } else {
            TunnelMode::Nat
        }
    }
}

/// Which network of the box a desired state is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scope {
    /// Its tag in the names of its tunnels.
    pub tag: char,
    /// Its name, in the aliases of its tunnels (`<name>/<peer>`); `None`
    /// for the default network (`<peer>`).
    pub name: Option<String>,
}

impl Default for Scope {
    fn default() -> Self {
        Self {
            tag: topology::DEFAULT_TAG,
            name: None,
        }
    }
}

/// The peers of this site whose tunnel collides with another tunnel of it,
/// with why: the same VNI (one per port on a box), for an encrypted tunnel
/// the same inner address (one peer per address in WireGuard) or WireGuard
/// key (one peer per key), or this box's own (`inner`, its key). A
/// collision comes by chance or from an identity chosen for it: neither of
/// two such tunnels is built, so that none takes the traffic of the other.
fn collisions(cfg: &Config, runtime: &Runtime, inner: Ipv4Addr) -> BTreeMap<SiteId, String> {
    let network = &cfg.network;
    let me = cfg.self_id();
    let mut vnis: BTreeMap<u32, Vec<SiteId>> = BTreeMap::new();
    let mut inners: BTreeMap<Ipv4Addr, Vec<SiteId>> = BTreeMap::new();
    let mut keys: BTreeMap<WgKey, Vec<SiteId>> = BTreeMap::new();
    for t in topology::tunnels_for(network, me) {
        let peer = t.peer.id;
        let Some(vni) = runtime.vnis.get(&peer) else {
            continue;
        };
        vnis.entry(*vni).or_default().push(peer);
        if network.tunnel_encrypted(me, peer) {
            inners
                .entry(topology::inner_address(&peer))
                .or_default()
                .push(peer);
            if let Some(key) = runtime.wg_keys.get(&peer) {
                keys.entry(*key).or_default().push(peer);
            }
        }
    }
    let own_key = runtime.wg_private.as_ref().map(WgSecret::public_key);
    // The others of a group, by name; "this box" first where it is one.
    let others = |ids: &[SiteId], peer: SiteId, own: bool| {
        let mut names: Vec<String> = own.then(|| "this box".to_string()).into_iter().collect();
        names.extend(
            ids.iter()
                .filter(|id| **id != peer)
                .map(|id| format!("site \"{}\"", network.label(*id))),
        );
        names.join(" and ")
    };
    let again = "a `wanderlan reset` and a new join of one of them gives it another identity";
    let mut out = BTreeMap::new();
    for (vni, ids) in vnis.iter().filter(|(_, ids)| ids.len() > 1) {
        for peer in ids {
            let to = ids
                .iter()
                .filter(|id| *id != peer)
                .map(|id| format!("\"{}\"", network.label(*id)))
                .collect::<Vec<_>>()
                .join(", ");
            out.entry(*peer).or_insert_with(|| {
                format!("its tunnel has the same VNI {vni} as the one to {to}: neither is built; {again}")
            });
        }
    }
    for (address, ids) in &inners {
        let own = *address == inner;
        if ids.len() < 2 && !own {
            continue;
        }
        for peer in ids {
            out.entry(*peer).or_insert_with(|| {
                format!(
                    "its inner address {address} is that of {} too: no tunnel with it is built; {again}",
                    others(ids, *peer, own)
                )
            });
        }
    }
    for (key, ids) in &keys {
        let own = own_key.as_ref() == Some(key);
        if ids.len() < 2 && !own {
            continue;
        }
        for peer in ids {
            out.entry(*peer).or_insert_with(|| {
                format!(
                    "it announces the WireGuard key of {}: no tunnel with that key is built",
                    others(ids, *peer, own)
                )
            });
        }
    }
    out
}

/// Computes the desired state of the default network.
pub fn derive(cfg: &Config, runtime: &Runtime) -> Desired {
    derive_in(&Scope::default(), cfg, runtime)
}

/// Computes the desired state of the network `scope` (only the default
/// network has its main trunk in the bridge of `local.toml`; the others in
/// `wl-<trunk>`).
pub fn derive_in(scope: &Scope, cfg: &Config, runtime: &Runtime) -> Desired {
    let tag = scope.tag;
    let blocked = &runtime.blocked;
    let network = &cfg.network;
    let me = cfg.self_id();
    let local_address = cfg
        .self_site()
        .map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |s| s.address);
    // The families this site has an address of: its tunnels run over those,
    // each over one ([`crate::config::Site::address_toward`]).
    let over = |v6: bool| match cfg.self_site() {
        Some(site) => site.address_of(v6).is_some(),
        None => !v6,
    };
    let inner = topology::inner_address(&me);

    let own = cfg
        .self_site()
        .map(|s| network.effective_vlans(s))
        .unwrap_or_default();
    // The site's own VLANs: on its trunk and towards its own clients only.
    let own_extra = cfg
        .self_site()
        .map(|s| network.own_vlans(s))
        .unwrap_or_default();
    let downwards: crate::config::VlanSet = own.iter().chain(own_extra.iter()).collect();
    // The native VLAN leaves the trunk untagged (and untagged frames belong
    // to it); on the tunnels every VLAN is tagged.
    let shared: PortVlans = downwards
        .iter()
        .map(|v| {
            let flags = if v == NATIVE_VID {
                VlanFlags::NATIVE
            } else {
                VlanFlags::TAGGED
            };
            (v, flags)
        })
        .collect();
    let (trunk_vlans, tc) = trunk_mapping(cfg, &shared);
    let default_trunk = if tag == topology::DEFAULT_TAG {
        cfg.trunk()
    } else {
        ""
    };
    let bridge = cfg.local.bridge();

    let self_online = cfg.self_site().is_none_or(|s| s.online);
    // This site listens (and through NAT sends) on its own tunnel port; it
    // sends to the one of each peer.
    let tunnel_port = cfg.tunnel_port();
    let passing = forwarding::forwarding(network, me);
    let mut has_clients = false;
    let mut unbuilt = BTreeMap::new();
    let mut learn = BTreeSet::new();
    let collided = collisions(cfg, runtime, inner);
    let mut tunnels: Vec<TunnelSpec> = Vec::new();
    let mut wg_peers: Vec<WgPeerSpec> = Vec::new();
    // Where the box sends to its peers (for the guard of the path MTU).
    let mut outer: BTreeSet<IpAddr> = BTreeSet::new();
    // The peers of the lane devices, by lane, and the tunnels with lanes.
    let mut lane_peers: BTreeMap<u8, Vec<WgPeerSpec>> = BTreeMap::new();
    let mut lane_tunnels: Vec<LaneTunnelSpec> = Vec::new();
    for t in topology::tunnels_for(network, me) {
        let name = t.ifname(tag);
        let peer = t.peer.id;
        let label = network.label(peer);
        // What the tunnel carries: the VLANs both ends take part in (on
        // the way down also the own VLANs of the upper site), at most its
        // own limit.
        let carried = cfg
            .self_site()
            .map(|site| topology::vlans_of(network, site, &t))
            .unwrap_or_default();
        // Only with the keys of the two identities (they give the VNI and
        // prove the peer): none to a site no box has joined as yet, nor
        // before this site carries the identity of this box.
        let Some(vni) = runtime.vnis.get(&peer).copied() else {
            let why = if t.peer.has_identity() {
                format!(
                    "no key towards site \"{label}\" yet: this site does not carry the identity of this box yet"
                )
            } else {
                format!("no box has joined as site \"{label}\" yet")
            };
            unbuilt.insert(peer, why);
            continue;
        };
        // A VNI, an inner address or a WireGuard key another tunnel has
        // too: neither is built.
        if let Some(why) = collided.get(&peer) {
            unbuilt.insert(peer, why.clone());
            continue;
        }
        // Where this box sends to it: its address in the network, or the
        // one `local.toml` sets for it (a router in front of it).
        let at = cfg.reach(t.peer);
        let own_end = cfg.own_toward(t.peer).unwrap_or(local_address);
        let family = mtu::Family::of(own_end);
        // A tunnel over IPv6 sends from the site's address (a client whose
        // address is gone from the box from the one it has now).
        let local = match own_end {
            IpAddr::V6(a) if own_end == local_address => {
                Some(IpAddr::V6(runtime.source6.unwrap_or(a)))
            }
            IpAddr::V6(_) => Some(own_end),
            IpAddr::V4(_) => None,
        };
        // Both ends in one family (the validation sees to it).
        if mtu::Family::of(at) != family {
            unbuilt.insert(
                peer,
                format!(
                    "site \"{label}\" has an {} address and this site an {} one: a tunnel needs one family at both ends",
                    mtu::Family::of(at).name(),
                    family.name()
                ),
            );
            continue;
        }
        // An encrypted tunnel runs inside WireGuard, over IPv4 between the
        // inner addresses (one per site, a hash of its identity: two may
        // meet by chance).
        let encap = mtu::Encap {
            family,
            wireguard: network.tunnel_encrypted(me, peer),
        };
        let peer_inner = topology::inner_address(&peer);
        if encap.wireguard
            && let Some(why) = &runtime.wg_unavailable
        {
            unbuilt.insert(peer, format!("it is encrypted, but {why}"));
            continue;
        }
        // Down while blocked by the loop guard, or while this site or the
        // peer is offline (set up but not taken online yet).
        let identity = runtime.identity.get(&peer).copied();
        let down_reason = if blocked.contains(&name) {
            Some("blocked by the loop guard".to_string())
        } else if !self_online {
            Some("this site is offline".to_string())
        } else if !t.peer.online {
            Some(format!("site \"{label}\" is offline"))
        } else {
            identity_reason(&label, at, identity.unwrap_or_default())
        };
        // An encrypted tunnel waits for the WireGuard key of its peer (its
        // encrypted control probes tell it).
        let wg_key = runtime
            .wg_keys
            .get(&peer)
            .zip(runtime.wg_psks.get(&peer))
            .filter(|_| runtime.wg_private.is_some());
        let down_reason = down_reason.or_else(|| {
            (encap.wireguard && wg_key.is_none()).then(|| {
                format!(
                    "waiting for the WireGuard key of site \"{label}\" (its encrypted control probes)"
                )
            })
        });
        // Servers send directly to each other. Through NAT the client sends
        // from the tunnel port and its server answers where the client's
        // packets come from; a client its server reached directly gets its
        // packets there.
        let mode = runtime.mode(&t, &cfg.local);
        has_clients |= t.kind == TunnelKind::Client;
        outer.extend(match t.kind {
            TunnelKind::Client => runtime
                .direct
                .get(&peer)
                .copied()
                .or_else(|| runtime.endpoints.get(&peer).map(SocketAddr::ip)),
            _ => Some(at),
        });
        outer.extend(runtime.df_address.get(&peer));
        let alias = match &scope.name {
            Some(network) => tunnel_alias(&format!("{network}/{label}")),
            None => tunnel_alias(&label),
        };
        if encap.wireguard {
            let peer_port = runtime.tunnel_port_of(network, peer);
            if let Some((key, psk)) = wg_key {
                // Servers know where each other are, a client knows its
                // server (and keeps its NAT open); a server learns where
                // its clients are from their handshakes.
                let endpoint_at = SocketAddr::new(
                    at.to_canonical(),
                    crate::config::wireguard_port_for(peer_port),
                );
                let (endpoint, keepalive) = match t.kind {
                    TunnelKind::Server | TunnelKind::Uplink => (Some(endpoint_at), WG_KEEPALIVE),
                    TunnelKind::Client => (None, 0),
                };
                wg_peers.push(WgPeerSpec {
                    tunnel: name.clone(),
                    peer,
                    peer_name: label.clone(),
                    set: WgPeerSet {
                        public_key: *key,
                        psk: psk.clone(),
                        endpoint,
                        keepalive,
                        inner: peer_inner,
                        range: None,
                    },
                });
                lane_peers_of(
                    &LaneTunnel {
                        peer,
                        name: &name,
                        label: &label,
                        role: crate::lanes::role(t.kind, me, peer),
                        server: endpoint_at,
                        peer_port,
                        key,
                        psk,
                        inner: peer_inner,
                    },
                    runtime,
                    &mut lane_peers,
                    &mut lane_tunnels,
                );
            }
            // Inside WireGuard: from the inner address and port of this
            // site to those of the peer, from a port per flow, without a
            // checksum, never through NAT.
            tunnels.push(TunnelSpec {
                enabled: down_reason.is_none(),
                down_reason,
                name,
                peer,
                alias,
                peer_name: label,
                bridge: bridge_for(cfg.trunk_for(peer), default_trunk, bridge),
                params: VxlanParams {
                    vni,
                    port: crate::config::inner_port_for(tunnel_port),
                    source_port: None,
                    local: Some(IpAddr::V4(inner)),
                },
                udp_csum: false,
                encap,
                remote: Some(SocketAddr::new(
                    IpAddr::V4(peer_inner),
                    crate::config::inner_port_for(peer_port),
                )),
                isolated: passing.isolated.contains(&peer),
                vlans: carried.iter().map(|v| (v, VlanFlags::TAGGED)).collect(),
                shape: shape_of(cfg, runtime, peer),
                rps: cfg.local.rps_tunnel != crate::config::RpsMode::Off,
                storm: crate::sys::storm::StormLimits::of(cfg.local.storm, &cfg.local.storm_vlans),
                priority: if cfg.local.shape_of(peer) == crate::config::Shape::Off {
                    Vec::new()
                } else {
                    cfg.local.priority.iter().map(|(v, p)| (*v, *p)).collect()
                },
            });
            continue;
        }
        let remote = match (t.kind, mode) {
            (TunnelKind::Client, TunnelMode::Nat) => {
                // The set of a client is named by its tunnel: the name of
                // the client may not be its own.
                learn.insert(LearnRule {
                    client: name.clone(),
                    vni,
                    port: tunnel_port,
                });
                runtime.endpoints.get(&peer).copied()
            }
            (TunnelKind::Client, TunnelMode::Direct) => runtime
                .direct
                .get(&peer)
                .map(|ip| SocketAddr::new(*ip, runtime.tunnel_port_of(network, peer))),
            _ => Some(SocketAddr::new(at, runtime.tunnel_port_of(network, peer))),
        };
        let down_reason = down_reason.or_else(|| {
            remote.is_none().then(|| {
                format!(
                    "waiting for client \"{label}\" to connect (its tunnel packets, UDP {tunnel_port})"
                )
            })
        });
        tunnels.push(TunnelSpec {
            enabled: down_reason.is_none(),
            down_reason,
            name,
            peer,
            alias,
            peer_name: label,
            bridge: bridge_for(cfg.trunk_for(peer), default_trunk, bridge),
            params: VxlanParams {
                vni,
                port: tunnel_port,
                source_port: (mode == TunnelMode::Nat).then_some(tunnel_port),
                local,
            },
            udp_csum: runtime.underlay_ether.contains(&peer),
            encap: mtu::Encap::plain(family),
            remote,
            isolated: passing.isolated.contains(&peer),
            vlans: carried.iter().map(|v| (v, VlanFlags::TAGGED)).collect(),
            shape: shape_of(cfg, runtime, peer),
            rps: cfg.local.rps_tunnel != crate::config::RpsMode::Off,
            storm: crate::sys::storm::StormLimits::of(cfg.local.storm, &cfg.local.storm_vlans),
            priority: if cfg.local.shape_of(peer) == crate::config::Shape::Off {
                Vec::new()
            } else {
                cfg.local.priority.iter().map(|(v, p)| (*v, *p)).collect()
            },
        });
    }

    // Every trunk port carries the same VLANs and mappings; the ports of the
    // default segment always exist, those of a tunnel's own segment while
    // the tunnel does. The first port of a list names its segment's bridge.
    let mut segments: Vec<&[String]> = vec![cfg.local.trunk.as_slice()];
    let mut extra: Vec<&[String]> = tunnels
        .iter()
        .map(|t| cfg.trunk_ports_for(t.peer))
        .filter(|ports| *ports != cfg.local.trunk.as_slice())
        .collect();
    extra.sort_unstable();
    extra.dedup();
    segments.extend(extra);
    let mut trunks: Vec<TrunkSpec> = Vec::new();
    for (s, ports) in segments.into_iter().enumerate() {
        let bridge = bridge_for(
            ports.first().map_or("", String::as_str),
            default_trunk,
            bridge,
        );
        for (i, port) in ports.iter().enumerate() {
            if trunks.iter().any(|t| t.name == *port) {
                continue;
            }
            let port_down = blocked
                .contains(port)
                .then(|| "blocked by the loop guard".to_string());
            trunks.push(TrunkSpec {
                name: port.clone(),
                bridge: bridge.clone(),
                vlans: trunk_vlans.clone(),
                tc: tc.clone(),
                required: s == 0 && i == 0,
                down_reason: port_down,
            });
        }
    }

    // Where connection tracking is loaded, tunnel packets skip it as the
    // site says (`skip_conntrack`): those of the clients on a site with
    // clients (the default), or on a server all of them, both ways (its
    // firewall accepts the tunnel port by port anyway), or none. A client
    // keeps it for its uplink (its firewall may let the answers in by it).
    let skip = cfg.local.skip_conntrack;
    let server = cfg.self_site().is_some_and(topology::is_server);
    let skips = match skip {
        ConntrackSkip::Clients => has_clients,
        ConntrackSkip::All => has_clients || server,
        ConntrackSkip::Off => false,
    };
    // The WireGuard packets of the encrypted tunnels skip it the same way
    // (WireGuard sends from its port).
    let encrypted = tunnels.iter().any(|t| t.encap.wireguard);
    let wg_port = crate::config::wireguard_port_for(tunnel_port);
    let inner_port = crate::config::inner_port_for(tunnel_port);
    let mut notrack: BTreeSet<u16> = (runtime.conntrack && skips)
        .then_some(tunnel_port)
        .into_iter()
        .collect();
    // The lane devices: one per lane that a tunnel has, on its port.
    let lanes: Vec<WgLaneSpec> = lane_peers
        .into_iter()
        .filter_map(|(lane, peers)| {
            Some(WgLaneSpec {
                lane,
                name: topology::lane_name(tag, lane),
                listen_port: crate::config::lane_port_for(tunnel_port, lane)?,
                local: !runtime.lanes_rp_strict,
                peers,
            })
        })
        .collect();
    // A lane server skips it for its WireGuard port also where the setting
    // would not (a server without clients), but `off`, where it runs no
    // lanes (the daemon offers one): the lanes' packets come in there, and
    // for a tracked packet the kernel's NAT drops the socket the program of
    // the uplink chose (its check that early demux found the right socket
    // takes the reply's port for the socket's, which an unconnected socket
    // does not have), so that UDP hands it to lane 0.
    let lane_server = lane_tunnels
        .iter()
        .any(|t| t.role == crate::lanes::Role::Server);
    let wg_skips = skips || (lane_server && skip != ConntrackSkip::Off);
    if runtime.conntrack && wg_skips && encrypted {
        notrack.insert(wg_port);
        // Those of the lanes alike where this box is only the lane server
        // (what comes in comes to the WireGuard port, what goes out leaves
        // from a lane's port on the box, before the program of the uplink
        // gives it the WireGuard port). A lane client keeps tracking them:
        // its replies come back to its lanes' ports on the box (the
        // program gives them back before connection tracking), which a
        // stateful firewall lets in as answers.
        if !lane_tunnels.is_empty()
            && lane_tunnels
                .iter()
                .all(|t| t.role == crate::lanes::Role::Server)
        {
            notrack.extend(lanes.iter().map(|l| l.listen_port));
        }
    }
    // A server sends to the tunnel port of each direct peer from a port per
    // flow (through NAT from its own: the rule above).
    let direct_ports = |v6: bool| -> BTreeSet<u16> {
        if !(runtime.conntrack && server && skip == ConntrackSkip::All) {
            return BTreeSet::new();
        }
        tunnels
            .iter()
            .filter(|t| t.encap.family.is_v6() == v6)
            .filter(|t| t.params.source_port.is_none() && !t.encap.wireguard)
            .filter_map(|t| t.remote.map(|r| r.port()))
            .collect()
    };
    // The rules of the tunnels over IPv6 go into the table `ip6 wanderlan`.
    let (mut notrack_out, notrack_out6) = (direct_ports(false), direct_ports(true));
    let notrack6 = if over(true) {
        notrack.clone()
    } else {
        BTreeSet::new()
    };
    if !over(false) {
        notrack.clear();
    }
    // The tunnels inside WireGuard (always IPv4): to the inner port of this
    // site, and from a port per flow to those of the peers. On every site
    // but with `off`: both ends send from a port per flow to the other's
    // inner port, so the two ways never meet as answers, and each flow
    // would leave two entries that only wait to expire (a firewall lets
    // them in by the WireGuard device anyway, its guard keeps out the
    // rest).
    if runtime.conntrack && skip != ConntrackSkip::Off && encrypted {
        notrack.insert(inner_port);
        notrack_out.extend(
            tunnels
                .iter()
                .filter(|t| t.encap.wireguard)
                .filter_map(|t| t.remote.map(|r| r.port())),
        );
    }
    // The inner port takes only what came out of the WireGuard device (or
    // a lane device that hands it on where it comes in): a VXLAN socket
    // takes every packet to its port, also one from outside with the
    // address of a peer.
    let wg_name = topology::wireguard_name(tag);
    let guards: BTreeSet<Guard> = encrypted
        .then(|| Guard {
            port: inner_port,
            dev: wg_name.clone(),
            lanes: lanes
                .iter()
                .filter(|l| l.local)
                .map(|l| l.name.clone())
                .collect(),
        })
        .into_iter()
        .collect();
    // The fragments to the box's address inside WireGuard, the same: the
    // tunnel packets split between the boxes come so, and the guard of the
    // port sees only the first of each.
    let frag_guards: BTreeSet<FragGuard> = guards
        .iter()
        .map(|g| FragGuard {
            address: inner,
            dev: g.dev.clone(),
            lanes: g.lanes.clone(),
        })
        .collect();
    // What else keeps the tunnels: the WireGuard devices from what the box
    // forwards, the plain tunnels' sockets from what it sends to itself.
    let plain_over = |v6: bool| -> BTreeSet<u16> {
        tunnels
            .iter()
            .filter(|t| !t.encap.wireguard && t.encap.family.is_v6() == v6)
            .map(|t| t.params.port)
            .collect()
    };
    let (plain, plain6) = (plain_over(false), plain_over(true));
    // At the inner port only the peers' own tunnels: each from its inner
    // address with the VNI of its tunnel.
    let peers: BTreeMap<Ipv4Addr, u32> = tunnels
        .iter()
        .filter(|t| t.encap.wireguard)
        .filter_map(|t| match t.remote {
            Some(SocketAddr::V4(at)) => Some((*at.ip(), t.params.vni)),
            _ => None,
        })
        .collect();
    let senders = (!peers.is_empty())
        .then_some(Senders {
            port: inner_port,
            address: inner,
            devices: guards
                .iter()
                .flat_map(|g| std::iter::once(&g.dev).chain(&g.lanes))
                .cloned()
                .collect(),
            peers,
            notrack: false,
        })
        .into_iter()
        .collect();
    // ICMP that would lower the path MTU of the box's sockets below what
    // the paths to the peers take: the lowest floor of the peers, for the
    // ports of the network; a peer not measured yet counts with the
    // default (none at all: the default). A fixed MSS turns the probes off:
    // the path it is for counts where that is below the default. Each family
    // has its own, from the tunnels over it.
    let floor = |v6: bool| {
        let floors: Vec<Option<u16>> = tunnels
            .iter()
            .filter(|t| t.encap.family.is_v6() == v6)
            .map(|t| match cfg.mss() {
                Some(mss) => Some(
                    pmtu_floor(t.encap.pmtu_for_mss(mss), v6).min(PmtuGuard::default().floor(v6)),
                ),
                None => runtime.df_pmtu.get(&t.peer).map(|p| pmtu_floor(*p, v6)),
            })
            .collect();
        floors.iter().any(Option::is_some).then(|| {
            floors
                .iter()
                .map(|f| f.unwrap_or(PmtuGuard::default().floor(v6)))
                .min()
                .unwrap_or_default()
        })
    };
    let mut ports: BTreeSet<u16> = [cfg.control_port(), tunnel_port].into();
    if encrypted {
        ports.insert(wg_port);
    }
    ports.extend(lanes.iter().map(|l| l.listen_port));
    // Nothing the box forwards reaches a plain tunnel's peer at its port.
    let plain_peers: BTreeSet<SocketAddr> = tunnels
        .iter()
        .filter(|t| !t.encap.wireguard)
        .filter_map(|t| t.remote)
        .collect();
    let guard = |v6: bool| {
        let there = tunnels.iter().any(|t| t.encap.family.is_v6() == v6);
        (there && cfg.local.pmtu_guard == PathGuard::On).then(|| PmtuGuard {
            ports: ports.clone(),
            peers: outer
                .iter()
                .map(IpAddr::to_canonical)
                .filter(|p| p.is_ipv6() == v6)
                .collect(),
            floor: floor(v6),
        })
    };
    let (pmtu, pmtu6) = (guard(false), guard(true));
    let shield = Shield {
        wireguard: encrypted,
        plain,
        plain6,
        peers: plain_peers,
        senders,
        pmtu,
        pmtu6,
    };
    let frag = frag_limits(cfg, &tunnels, runtime);
    let whole_split = whole_tunnels(&tunnels, &frag, runtime);
    let whole: BTreeSet<String> = whole_split.keys().cloned().collect();
    let bundle = bundle_tunnels(cfg, &tunnels, &whole_split, runtime);
    let bundled: BTreeSet<String> = bundle.keys().cloned().collect();
    let wireguard: Vec<WgSpec> = match &runtime.wg_private {
        Some(private_key) if encrypted => vec![WgSpec {
            name: wg_name,
            alias: match &scope.name {
                Some(network) => tunnel_alias(network),
                None => OWNER_ALIAS.to_string(),
            },
            listen_port: wg_port,
            inner_port,
            private_key: private_key.clone(),
            public_key: private_key.public_key(),
            address: inner,
            mtu: u32::from(mtu::WIREGUARD_MTU),
            peers: wg_peers,
            lanes,
            lane_tunnels,
            route_mtu: whole_split.values().copied().collect(),
            compress: if runtime.compress_off {
                Vec::new()
            } else {
                tunnels
                    .iter()
                    .filter(|t| t.encap.wireguard && runtime.decoders.contains(&t.peer))
                    .filter_map(|t| match t.remote {
                        Some(SocketAddr::V4(r)) => Some((*r.ip(), r.port())),
                        _ => None,
                    })
                    .collect()
            },
            table: if runtime.compress_off || runtime.table_off {
                Vec::new()
            } else {
                table_of(&tunnels, runtime, true)
            },
            decode_table: if runtime.table_off {
                Vec::new()
            } else {
                table_of(&tunnels, runtime, false)
            },
            bundle: bundle.into_values().collect(),
            unbundle: if runtime.bundle_off {
                Vec::new()
            } else {
                tunnels
                    .iter()
                    .filter(|t| t.encap.wireguard)
                    .filter_map(|t| match t.remote {
                        Some(SocketAddr::V4(r)) => Some(BundlePeer {
                            inner: *r.ip(),
                            port: r.port(),
                            whole: 0,
                            room: 0,
                        }),
                        _ => None,
                    })
                    .collect()
            },
            limit: limit_peers(&tunnels, &runtime.limit_slots, |t| limited(cfg, t.peer)),
            counted: limit_peers(&tunnels, &runtime.got_slots, |_| true),
        }],
        _ => Vec::new(),
    };
    let breakout = breakouts(cfg, runtime, &trunks, &tunnels);
    let boxes = crate::boxif::derive(scope, cfg, runtime, &trunks, &tunnels);
    let fixed = tunnels
        .iter()
        .filter(|t| t.params.source_port.is_some())
        .map(|t| FixedRule {
            port: tunnel_port,
            vni: t.params.vni,
        })
        .collect();
    let dhcp = trunks
        .iter()
        .flat_map(|t| {
            dropped_mappings(&t.tc)
                .into_iter()
                .filter(|m| runtime.dhcp_broadcast.contains(&(t.name.clone(), m.shared)))
                .map(|m| DhcpRule {
                    port: t.name.clone(),
                    vid: m.shared,
                })
        })
        .collect();
    Desired {
        tunnel_port,
        control_port: cfg.control_port(),
        collisions: collided.into_keys().collect(),
        unbuilt,
        learn: LearnTable {
            rules: learn,
            notrack,
            notrack_out,
            notrack6,
            notrack_out6,
            fixed,
            guards,
            frag_guards,
            shield,
        },
        bridge_options: BRIDGE_OPTIONS,
        trunks,
        mss: mss_rules(cfg, &tunnels, runtime),
        frag,
        whole,
        bundled,
        learn_devices: runtime.learn_devices,
        spanning_tree: cfg.local.spanning_tree,
        dhcp,
        split: passing
            .split
            .iter()
            .map(|(peers, vlans)| SplitRule {
                ports: peers
                    .iter()
                    .filter_map(|p| network.site(*p).map(|s| topology::tunnel_name(tag, s)))
                    .collect(),
                vlans: vlans.ranges(),
            })
            .collect(),
        tunnels,
        local_address,
        breakout,
        wireguard,
        boxes,
    }
}

/// An encrypted tunnel whose WireGuard peer is known, for its lanes.
struct LaneTunnel<'a> {
    peer: SiteId,
    name: &'a str,
    label: &'a str,
    role: crate::lanes::Role,
    /// Where the peer's WireGuard port is.
    server: SocketAddr,
    peer_port: u16,
    key: &'a [u8; KEY_LEN],
    psk: &'a WgSecret,
    inner: Ipv4Addr,
}

/// The lane peers of the tunnel `t` (into `peers`, by lane) and the tunnel
/// for the programs of the lanes (into `tunnels`), where it has lanes: the
/// lane client knows where the server's lanes are (their ports on the
/// server's box, which its programs translate to the server's one
/// WireGuard port on the wire) once a port on the wire is chosen for the
/// lane; the lane server learns where the client's lanes are.
/// The peers of the table of the compression on the network's WireGuard
/// device ([`WgSpec::table`] with `send`, else [`WgSpec::decode_table`]):
/// the encrypted tunnels over IPv4 inside with a slot, to send also only
/// those whose peer decodes the compression and its table; by inner
/// address, with the slot.
fn table_of(tunnels: &[TunnelSpec], runtime: &Runtime, send: bool) -> Vec<(Ipv4Addr, u8)> {
    tunnels
        .iter()
        .filter(|t| t.encap.wireguard)
        .filter(|t| {
            !send || (runtime.decoders.contains(&t.peer) && runtime.table_peers.contains(&t.peer))
        })
        .filter_map(|t| match (t.remote, runtime.table_slots.get(&t.peer)) {
            (Some(SocketAddr::V4(r)), Some(slot)) => Some((*r.ip(), *slot)),
            _ => None,
        })
        .collect()
}

/// The tunnel to `peer` has a send limit, or learns one
/// ([`crate::sys::limit`]): it is encrypted and its `shape` is not off. Not
/// where VLANs have a class (`[priority]`): the classes are the tins of
/// cake, so such a tunnel has cake on its interface as a plain one
/// ([`crate::sys::shape`]), and no lane relay, whose connections would pass
/// it by.
pub fn limited(cfg: &Config, peer: SiteId) -> bool {
    cfg.local.shape_of(peer) != Shape::Off
        && cfg.local.priority.is_empty()
        && cfg.network.tunnel_encrypted(cfg.self_id(), peer)
}

/// The encrypted tunnels with a slot in `slots` that `takes` takes, as the
/// programs of the network's WireGuard devices know them
/// ([`WgSpec::limit`], [`WgSpec::counted`]).
fn limit_peers(
    tunnels: &[TunnelSpec],
    slots: &BTreeMap<SiteId, u8>,
    takes: impl Fn(&TunnelSpec) -> bool,
) -> Vec<crate::sys::limit::LimitPeer> {
    use crate::sys::limit::{LimitPeer, OVER_V4, OVER_V6};
    tunnels
        .iter()
        .filter(|t| t.encap.wireguard && takes(t))
        .filter_map(|t| match (t.remote, slots.get(&t.peer)) {
            (Some(SocketAddr::V4(r)), Some(slot)) => Some(LimitPeer {
                inner: *r.ip(),
                slot: *slot,
                over: if t.encap.family.is_v6() {
                    OVER_V6
                } else {
                    OVER_V4
                },
            }),
            _ => None,
        })
        .collect()
}

fn lane_peers_of(
    t: &LaneTunnel<'_>,
    runtime: &Runtime,
    peers: &mut BTreeMap<u8, Vec<WgPeerSpec>>,
    tunnels: &mut Vec<LaneTunnelSpec>,
) {
    use crate::lanes::Role;
    let built = runtime.lanes_built(t.peer);
    if built < 2 {
        return;
    }
    let agreed = runtime.lanes_agreed(t.peer);
    let mut wire_ports = BTreeMap::new();
    let mut wire_old = BTreeMap::new();
    for lane in 1..built {
        let (endpoint, keepalive) = match t.role {
            Role::Client => {
                let (Some(port), Some(wire)) = (
                    crate::config::lane_port_for(t.peer_port, lane),
                    runtime.lane_ports.get(&(t.peer, lane)),
                ) else {
                    continue;
                };
                wire_ports.insert(lane, *wire);
                if let Some(old) = runtime
                    .lane_ports_old
                    .get(&(t.peer, lane))
                    .filter(|old| *old != wire)
                {
                    wire_old.insert(lane, *old);
                }
                // Where it is, once its packets leave marked.
                if runtime.lane_marked.contains(&(t.peer, lane)) {
                    (Some(SocketAddr::new(t.server.ip(), port)), WG_KEEPALIVE)
                } else {
                    (None, 0)
                }
            }
            Role::Server => (None, 0),
        };
        peers.entry(lane).or_default().push(WgPeerSpec {
            tunnel: t.name.to_string(),
            peer: t.peer,
            peer_name: t.label.to_string(),
            set: WgPeerSet {
                public_key: *t.key,
                psk: crate::lanes::lane_psk(t.psk, lane),
                endpoint,
                keepalive,
                inner: t.inner,
                range: None,
            },
        });
    }
    if agreed < 2 {
        return;
    }
    tunnels.push(LaneTunnelSpec {
        peer: t.peer,
        tunnel: t.name.to_string(),
        inner: t.inner,
        role: t.role,
        lanes: agreed,
        live: runtime
            .lanes_live
            .get(&t.peer)
            .map(|l| l.iter().copied().filter(|l| *l < agreed).collect())
            .unwrap_or_default(),
        server: (t.role == Role::Client).then_some(t.server),
        peer_tunnel_port: t.peer_port,
        wire_ports,
        wire_old,
        first: runtime
            .lane_first
            .get(&t.peer)
            .copied()
            .filter(|l| *l < agreed)
            .unwrap_or(0),
        stripe: runtime.lane_stripe,
    });
}

/// The local breakouts of this site: for every segment with its tunnel to
/// its server and every VLAN of the site with a breakout or a port forward
/// that is on (a router without a breakout: only for the forwards). Only a
/// client breaks out and forwards ports; a server (and a client + server
/// in the segments with only its own clients) is where the gateways of its
/// devices are.
fn breakouts(
    cfg: &Config,
    runtime: &Runtime,
    trunks: &[TrunkSpec],
    tunnels: &[TunnelSpec],
) -> Vec<BreakoutSpec> {
    let Some(site) = cfg.self_site() else {
        return Vec::new();
    };
    let Some(server) = site.uplink else {
        return Vec::new();
    };
    // The VLANs with a router: those that break out, and those with a
    // forward that is on (they come in at the uplink of the VLAN: that of
    // its breakout, or that of its forwards; the validation keeps them
    // one).
    let mut routers: BTreeMap<u16, (Option<&crate::config::Breakout>, Option<&str>)> =
        BTreeMap::new();
    for (vid, b) in &site.breakout {
        routers.insert(*vid, (Some(b), b.uplink.as_deref()));
    }
    for f in site.forward.iter().filter(|f| f.enabled) {
        routers.entry(f.vlan).or_insert((None, f.uplink.as_deref()));
    }
    if routers.is_empty() {
        return Vec::new();
    }
    // The segments in the order of the trunks (the default one first).
    let mut segments: Vec<(&str, Vec<String>)> = Vec::new();
    for t in trunks {
        match segments.iter_mut().find(|(b, _)| *b == t.bridge) {
            Some((_, ports)) => ports.push(t.name.clone()),
            None => segments.push((t.bridge.as_str(), vec![t.name.clone()])),
        }
    }
    let trunk_ports: BTreeSet<&str> = trunks.iter().map(|t| t.name.as_str()).collect();
    let own_bridge = cfg.local.bridge();
    let mut out = Vec::new();
    for (position, (bridge, ports)) in segments.iter().enumerate() {
        if !tunnels
            .iter()
            .any(|t| t.bridge == *bridge && t.peer == server)
        {
            continue;
        }
        // Only the segment of the tunnel to the server breaks out: its
        // number in the names, marks and MAC is 0 for the default segment,
        // else 1, wherever the trunks of other tunnels sort in.
        let segment = usize::from(position > 0);
        for (vid, (b, uplink)) in &routers {
            // On a port of the segment: the trunk, or (a mapped VLAN without
            // translation in tc or nftables) a VLAN interface of it.
            if !trunks
                .iter()
                .any(|t| t.bridge == *bridge && t.vlans.contains_key(vid))
            {
                continue;
            }
            let Some(id) = crate::breakout::id(segment, *vid) else {
                continue;
            };
            let (router, port) = crate::breakout::names(segment, *vid);
            let uplink = *uplink;
            let forwards: Vec<crate::forward::Forward> = site
                .forward
                .iter()
                .filter(|f| f.enabled && f.vlan == *vid)
                .cloned()
                .collect();
            // The breakout check as this box runs it.
            let checked = b.map(|b| b.check).unwrap_or_default().on_box(
                cfg.local.breakout_check_mode,
                cfg.local.breakout_check_outage,
            );
            let conflict = checked.strict_conflict(b.is_some_and(|b| b.upnp));
            let check = |v6| -> Result<Egress, String> {
                if v6 && b.is_none() {
                    return Err("only port forwards: IPv6 needs a breakout of the VLAN".into());
                }
                // (The network cannot say it; the box's own setting can.)
                if let Some((_, why)) = conflict {
                    return Err(format!("{why}: the VLAN stays in the tunnel"));
                }
                if checked.strict()
                    && let Some(why) = &runtime.strict_unavailable
                {
                    return Err(format!(
                        "check_mode \"strict\" needs the kernel modules nft_queue and nfnetlink_queue, which this box does not run ({why}): the VLAN stays in the tunnel"
                    ));
                }
                if let Some(why) = &runtime.bpf_unavailable {
                    return Err(format!(
                        "the {} needs BPF programs (cls_bpf), which this kernel does not run: {why}",
                        if b.is_some() {
                            "breakout"
                        } else {
                            "port forward"
                        }
                    ));
                }
                if let Some(dev) = uplink
                    && (trunk_ports.contains(dev) || is_own_interface(dev, own_bridge))
                {
                    return Err(format!(
                        "{dev} is a trunk port or an interface of wanderlan, not an uplink"
                    ));
                }
                if v6 && runtime.ipv6_disabled {
                    return Err("IPv6 is disabled on this box".into());
                }
                let egress = egress(v6, uplink, &runtime.uplinks)?;
                forwarding(v6, egress.dev(), &router, checked.strict(), runtime)?;
                Ok(egress)
            };
            let v4 = check(false);
            let v6 = check(true);
            // Interfaces that are to take no router advertisements: the
            // trunk ports, those wanderlan names (the bridge of the default
            // trunk may hold the box's own address).
            let not_taking = |d: &str| trunk_ports.contains(d) || is_own_name(d);
            let sysctls = breakout_sysctls(
                &v4,
                &v6,
                &router,
                &port,
                checked.strict(),
                runtime,
                &not_taking,
            );
            let next_hops = [(false, &v4), (true, &v6)]
                .into_iter()
                .filter_map(|(v6, e)| next_hop(v6, e.as_ref().ok()?, &runtime.uplinks))
                .collect();
            // Where the VLAN is the native one, its frames come untagged.
            let untagged = trunks
                .iter()
                .filter(|t| t.bridge == *bridge && t.vlans.get(vid).is_some_and(|f| f.pvid))
                .map(|t| t.name.clone())
                .collect();
            out.push(BreakoutSpec {
                bridge: (*bridge).to_string(),
                vid: *vid,
                id,
                mac: crate::breakout::mac(segment, *vid),
                router,
                port,
                trunks: ports.clone(),
                untagged,
                except: b
                    .map(|b| excepted(&b.except, &runtime.box_addresses))
                    .unwrap_or_default(),
                v4,
                v6,
                sysctls,
                upnp: b.is_some_and(|b| b.upnp),
                natpmp: b.is_none_or(|b| b.natpmp),
                mappings: if b.is_some_and(|b| b.upnp) {
                    runtime.upnp.get(&id).cloned().unwrap_or_default()
                } else {
                    Vec::new()
                },
                fastpath: runtime.breakout_fastpath,
                public: b.is_some(),
                forwards,
                next_hops,
                check: checked,
            });
        }
    }
    out
}

/// What a breakout leaves to the tunnel: the exceptions of its VLAN, and
/// the addresses `own` of the box itself (as many as there is room for).
fn excepted(except: &BTreeSet<IpNet>, own: &BTreeSet<IpAddr>) -> BTreeSet<IpNet> {
    let room = crate::breakout::MAX_EXCEPT.saturating_sub(except.len());
    let own = own
        .iter()
        .filter(|a| !except.iter().any(|net| net.contains(*a)))
        .map(|a| IpNet::from(*a))
        .take(room);
    except.iter().copied().chain(own).collect()
}

/// True for the interfaces wanderlan makes itself, `bridge` the bridge of
/// the default trunk.
fn is_own_interface(name: &str, bridge: &str) -> bool {
    name == bridge || is_own_name(name)
}

/// True for the interfaces wanderlan makes itself whose name tells it: the
/// bridges of the other trunks, the tunnels, the breakouts, the box
/// interfaces, the veths of the lane relay, those of the detour of the split
/// and of the timer of the bundling (the bridge of the default trunk can
/// have any name; its alias tells it).
pub fn is_own_name(name: &str) -> bool {
    use crate::sys::{bundle, detour};
    name.starts_with(SEGMENT_PREFIX)
        || topology::is_tunnel_name(name)
        || topology::is_wg_device(name)
        || crate::breakout::is_breakout_name(name)
        || crate::boxif::is_box_name(name)
        || crate::relay::is_wlr_name(name)
        || [
            detour::SEND_DEVICE,
            detour::BACK_DEVICE,
            bundle::SEND_DEVICE,
            bundle::BACK_DEVICE,
        ]
        .contains(&name)
}

/// How one family leaves: by the default route (`uplink` `None`) or out of
/// the chosen interface, or why it cannot. Every uplink that gets into the
/// rules of nftables comes from here.
fn egress(v6: bool, uplink: Option<&str>, uplinks: &Uplinks) -> Result<Egress, String> {
    let family = if v6 { "IPv6" } else { "IPv4" };
    let auto = if v6 { &uplinks.auto6 } else { &uplinks.auto4 };
    let dev = match uplink {
        Some(dev) => dev.to_string(),
        None => auto
            .clone()
            .ok_or_else(|| format!("this box has no {family} default route"))?,
    };
    let Some(info) = uplinks.by_name.get(&dev) else {
        return Err(format!("the uplink {dev} does not exist"));
    };
    if !nameable(&dev) {
        return Err(format!(
            "the rules of nftables cannot name the uplink {dev} (a \" in its name, or a * at the end of it): rename the interface"
        ));
    }
    if !info.up {
        return Err(format!("the uplink {dev} is down"));
    }
    let addressed = if v6 {
        !info.v6.is_empty()
    } else {
        !info.v4.is_empty()
    };
    if !addressed {
        return Err(format!(
            "{dev} has no {}{family} address",
            if v6 { "global " } else { "" }
        ));
    }
    if uplink.is_none() {
        return Ok(Egress::Main { dev });
    }
    let default = if v6 {
        info.default6.map(|g| g.map(std::net::IpAddr::V6))
    } else {
        info.default4.map(|g| g.map(std::net::IpAddr::V4))
    };
    match default {
        Some(gateway) => Ok(Egress::Fixed { dev, gateway }),
        None if info.pointopoint => Ok(Egress::Fixed { dev, gateway: None }),
        None => Err(format!(
            "{dev} has no {family} default route (an uplink needs one of its own, with any metric)"
        )),
    }
}

/// The next hop of a family that leaves by `egress`, as the table of the
/// breakout names it ([`BreakoutSpec::next_hops`]): the gateway of the
/// default route of the uplink, with its MAC address where the box knows
/// it; none straight out of a point-to-point uplink.
fn next_hop(v6: bool, egress: &Egress, uplinks: &Uplinks) -> Option<String> {
    let dev = egress.dev();
    let info = uplinks.by_name.get(dev)?;
    let (default, mac) = if v6 {
        (info.default6.flatten().map(IpAddr::V6), info.gateway_mac6)
    } else {
        (info.default4.flatten().map(IpAddr::V4), info.gateway_mac4)
    };
    let gateway = match egress {
        Egress::Main { .. } => default?,
        Egress::Fixed { gateway, .. } => (*gateway)?,
    };
    Some(match mac.filter(|_| default == Some(gateway)) {
        Some(mac) => format!("{dev} {gateway} {}", crate::breakout::mac_text(&mac)),
        None => format!("{dev} {gateway}"),
    })
}

/// Whether the box can forward a family for the router `router` leaving by
/// `dev`: it is on already, or the sysctls can be written. With `strict`
/// also whether the source checks of both go by the mark of a packet (see
/// [`breakout_sysctls`]).
fn forwarding(
    v6: bool,
    dev: &str,
    router: &str,
    strict: bool,
    runtime: &Runtime,
) -> Result<(), String> {
    if runtime.sysctl_writable {
        return Ok(());
    }
    let value = |path: &str| runtime.sysctls.get(path).map(String::as_str);
    // A new router takes the default of new interfaces.
    let own_or_default = |key: &str, v6: bool| {
        value(&conf(v6, router, key)).or_else(|| value(&conf(v6, "default", key)))
    };
    if v6 {
        if value(&conf(true, "all", "forwarding")) != Some("1") {
            return Err(
                "IPv6 forwarding is off and the sysctls cannot be written (net.ipv6.conf.all.forwarding = 1 is needed)"
                    .into(),
            );
        }
        if own_or_default("disable_ipv6", true) == Some("1") {
            return Err(
                "IPv6 is disabled on new interfaces and the sysctls cannot be written (net.ipv6.conf.default.disable_ipv6 = 0 is needed)"
                    .into(),
            );
        }
    } else {
        if value(&conf(false, dev, "forwarding")) != Some("1")
            || own_or_default("forwarding", false) != Some("1")
        {
            return Err(format!(
                "IPv4 forwarding is off and the sysctls cannot be written (net.ipv4.conf.{dev}.forwarding = 1 and net.ipv4.conf.default.forwarding = 1 are needed)"
            ));
        }
        // The kernel takes the stricter of `all` and the interface: strict
        // source checks drop what the devices send (their addresses are
        // reached through the router, not by a route of the box).
        let level = |v: Option<&str>| v.and_then(|v| v.parse::<u8>().ok()).unwrap_or(0);
        let all = level(value(&conf(false, "all", "rp_filter")));
        let router_rp = all.max(level(own_or_default("rp_filter", false)));
        if router_rp == 1 {
            return Err(
                "strict reverse path filtering is on and the sysctls cannot be written (net.ipv4.conf.all.rp_filter and .default.rp_filter = 2 are needed)"
                    .into(),
            );
        }
        let everywhere = value(&conf(false, "all", "src_valid_mark")) == Some("1");
        let by_mark = |own: Option<&str>| everywhere || own == Some("1");
        let dev_rp = all.max(level(value(&conf(false, dev, "rp_filter"))));
        if strict
            && (dev_rp != 0 && !by_mark(value(&conf(false, dev, "src_valid_mark")))
                || router_rp != 0 && !by_mark(own_or_default("src_valid_mark", false)))
        {
            return Err(format!(
                "check_mode \"strict\": reverse path filtering would drop the answers and the sysctls cannot be written (net.ipv4.conf.{dev}.src_valid_mark = 1 and net.ipv4.conf.default.src_valid_mark = 1 are needed)"
            ));
        }
    }
    Ok(())
}

/// The sysctls of a breakout: forwarding on the router and the uplink,
/// IPv6 forwarding; where the sysctls can be written also what keeps the
/// router quiet and the uplink taking its IPv6 router advertisements. With
/// `strict` the source checks of both go by the mark of a packet.
fn breakout_sysctls(
    v4: &Result<Egress, String>,
    v6: &Result<Egress, String>,
    router: &str,
    port: &str,
    strict: bool,
    runtime: &Runtime,
    not_taking: &dyn Fn(&str) -> bool,
) -> BTreeMap<String, String> {
    let writable = runtime.sysctl_writable;
    let value = |path: &str| runtime.sysctls.get(path).map(String::as_str);
    let mut out = BTreeMap::new();
    let mut set = |path: String, v: &str| {
        out.insert(path, v.to_string());
    };
    if let Ok(egress) = v4 {
        let dev = egress.dev();
        set(conf(false, dev, "forwarding"), "1");
        set(conf(false, router, "forwarding"), "1");
        if writable {
            // Loose source checks: the devices are reached through the
            // router, the internet through the uplink.
            set(conf(false, router, "rp_filter"), "2");
            // The router answers no ARP request (it asks only).
            set(conf(false, router, "arp_ignore"), "8");
            set(conf(false, router, "arp_announce"), "2");
            let strict_source = |d: &str| value(&conf(false, d, "rp_filter")) == Some("1");
            let all = value(&conf(false, "all", "rp_filter"))
                .and_then(|v| v.parse::<u8>().ok())
                .unwrap_or(0);
            if matches!(egress, Egress::Fixed { .. }) && (strict_source(dev) || all == 1) {
                // The answers of a second uplink come in where the main
                // table does not lead.
                set(conf(false, dev, "rp_filter"), "2");
            }
            if strict {
                // The kernel checks the source of a packet by the route
                // back to it, for an answer (and for what a device sends
                // to a forwarded port of its own box) from the router.
                // Without a mark that route is the blackhole for what has
                // no verdict, so the check takes the mark of the packet.
                for d in [dev, router] {
                    set(conf(false, d, "src_valid_mark"), "1");
                }
            }
        }
    }
    if v6.is_ok() {
        set(conf(true, "all", "forwarding"), "1");
        set(conf(true, router, "disable_ipv6"), "0");
        if writable {
            set(conf(true, router, "accept_ra"), "0");
            set(conf(true, router, "autoconf"), "0");
            // Forwarding on: router advertisements count only with 2, on
            // every interface that takes them now (else their default
            // routes go when forwarding is switched on), not only on the
            // uplink of the breakout. Where forwarding was on before (other
            // software), 1 meant none already. Not on the trunk ports and
            // the interfaces wanderlan names: a bridge of a further trunk
            // would take those of its trunk, a router those of its VLAN.
            let off_before = value(&conf(true, "all", "forwarding")) != Some("1");
            let taking: Vec<String> = runtime
                .sysctls
                .iter()
                .filter(|(path, v)| {
                    off_before
                        && v.as_str() == "1"
                        && path.starts_with("ipv6/conf/")
                        && path.ends_with("/accept_ra")
                })
                .map(|(path, _)| path.clone())
                .filter(|path| {
                    path.split('/').nth(2).is_some_and(|d| {
                        d != "all" && d != "default" && d != router && !not_taking(d)
                    })
                })
                .collect();
            for path in taking {
                set(path, "2");
            }
        }
    }
    if writable && (v4.is_ok() || v6.is_ok()) && !runtime.ipv6_disabled {
        // The port end has no address of its own.
        set(conf(true, port, "disable_ipv6"), "1");
    }
    out
}

/// The sysctls the breakouts depend on, for the given interfaces (the
/// uplinks and the routers there are), and `accept_ra` of every other
/// interface of `uplinks` that is set up but loopback and those wanderlan
/// names (an interface that takes router advertisements keeps them with
/// IPv6 forwarding on only with 2, see [`breakout_sysctls`]): what the
/// daemon reads into [`Runtime::sysctls`]. One that is set up counts
/// before it has a carrier, so that it has 2 when the carrier comes (only
/// then does the kernel ask for router advertisements). One that is down
/// takes none for now: left out, interfaces that come and go (those of
/// containers, made down and set up later) change the breakouts less
/// often.
pub fn breakout_sysctl_paths<'a>(
    devs: impl IntoIterator<Item = &'a str>,
    uplinks: &Uplinks,
) -> Vec<String> {
    let mut out = BTreeSet::new();
    for dev in devs.into_iter().chain(["all", "default"]) {
        for key in ["forwarding", "rp_filter", "src_valid_mark"] {
            out.insert(conf(false, dev, key));
        }
        for key in ["forwarding", "accept_ra", "disable_ipv6"] {
            out.insert(conf(true, dev, key));
        }
    }
    for (name, uplink) in &uplinks.by_name {
        if uplink.admin_up && name != "lo" && !is_own_name(name) {
            out.insert(conf(true, name, "accept_ra"));
        }
    }
    out.into_iter().collect()
}

/// Where `site` sends from over IPv6 instead of its address in the network
/// (`on_box`: whether the box has that address): a client whose address is
/// gone (a new prefix of its provider; the entry is its server's to change)
/// takes `toward_uplink`, the address the box has now towards its server
/// (a public one, not a temporary one). Its probes, its tunnel and its
/// connections all leave from there, so its server finds it as it finds a
/// client behind NAT: where its authenticated probes come from, and its
/// keepalives from the same address. `None` where its own address serves:
/// over IPv4, on a server (the other sites send to its address, which no
/// other address replaces), where the box has it, or without another one.
pub fn fallback_source(
    site: &crate::config::Site,
    on_box: bool,
    toward_uplink: Option<std::net::Ipv6Addr>,
) -> Option<std::net::Ipv6Addr> {
    match site.address {
        IpAddr::V6(own) if site.uplink.is_some() && !on_box => toward_uplink.filter(|a| *a != own),
        _ => None,
    }
}

/// Why a tunnel with a key is down: its peer has not proven its identity.
fn identity_reason(peer: &str, address: IpAddr, state: PeerIdentity) -> Option<String> {
    match state {
        PeerIdentity::Confirmed => None,
        PeerIdentity::Waiting => Some(format!(
            "the identity of site \"{peer}\" is not confirmed yet (no authenticated answer to the control probes)"
        )),
        PeerIdentity::WrongKey => Some(format!(
            "the box at {address} answers with another key than site \"{peer}\" has (another box at that address, or one that was reset?)"
        )),
    }
}

/// Tests: `runtime` with a key for every peer of `cfg` that has none (its
/// identity confirmed, the VNI from the two names), as the sites of the
/// tests have no identities of their own.
#[cfg(test)]
pub(crate) fn keyed(cfg: &Config, runtime: &Runtime) -> Runtime {
    let mut out = runtime.clone();
    let me = cfg.self_name();
    for t in topology::tunnels_for(&cfg.network, cfg.self_id()) {
        if out.vnis.contains_key(&t.peer.id) {
            continue;
        }
        let (low, high) = if *me < *t.peer.name {
            (me, t.peer.name.as_str())
        } else {
            (t.peer.name.as_str(), me)
        };
        let hash = format!("wanderlan {low}\0{high}")
            .bytes()
            .fold(0x811c_9dc5_u32, |h, byte| {
                (h ^ u32::from(byte)).wrapping_mul(0x0100_0193)
            });
        out.vnis.insert(t.peer.id, (hash & 0x00ff_ffff).max(1));
        out.identity
            .entry(t.peer.id)
            .or_insert(PeerIdentity::Confirmed);
    }
    out
}

/// MSS clamping per tunnel port: a fixed value from the configuration, or
/// the value derived from the measured path MTU of the peer (with the outer
/// header of the tunnel's family). Until then take the smallest measured
/// path, the preliminary interface MTU and any local budget into account.
/// Rules apply to SYNs entering and leaving through the
/// port, so both ends of a connection see the smaller value.
fn mss_rules(cfg: &Config, tunnels: &[TunnelSpec], runtime: &Runtime) -> BTreeSet<MssRule> {
    let measured: BTreeMap<&str, u16> = tunnels
        .iter()
        .filter(|t| !runtime.provisional_pmtu.contains(&t.peer))
        .filter_map(|t| runtime.pmtu.get(&t.peer).map(|p| (t.name.as_str(), *p)))
        .collect();
    // The smallest measured path, for tunnels not measured yet.
    let smallest = measured.values().copied().min();
    let mut out = BTreeSet::new();
    for t in tunnels {
        let encap = t.encap;
        let fallback = smallest.map(|p| encap.mss_for_pmtu(p));
        // A provisional local cap may lower the preliminary MSS, but
        // never replaces a smaller measurement on another tunnel.
        let underlay = runtime
            .underlay_mtu
            .get(&t.peer)
            .into_iter()
            .chain(runtime.pmtu.get(&t.peer))
            .min()
            .map(|m| encap.mss_for_pmtu(*m));
        let preliminary = match (fallback, underlay) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let mss = cfg
            .mss()
            .or_else(|| {
                measured
                    .get(t.name.as_str())
                    .map(|p| encap.mss_for_pmtu(*p))
            })
            .or(preliminary);
        let Some(mss) = mss else { continue };
        for dir in [PortDir::In, PortDir::Out] {
            for ipv6 in [false, true] {
                out.insert(MssRule {
                    port: t.name.clone(),
                    dir,
                    ipv6,
                    mss: if ipv6 { mtu::mss_ipv6(mss) } else { mss },
                });
            }
        }
    }
    out
}

/// The tunnels whose IPv4 packets too large for the path this box splits
/// itself (see [`crate::sys::frag`]), with the largest IP packet that fits:
/// towards the peers whose path loses fragments (`fragments = "auto"`), or
/// every one whose path is too small for a full frame (`"inside"`). A path
/// not measured yet counts as large as the interface towards the peer.
///
/// A tunnel with lanes splits them whatever `fragments` says and the test
/// of the fragments found: the lane server tells the lane of a packet by a
/// mark in its first bytes, which only a packet (and a first fragment) has
/// ([`crate::sys::lanes`]), and one of 1.3.30 or older loses what comes in
/// fragments on lanes 1 to 3. So no lane depends on them, and nothing
/// changes when the path begins or stops losing them.
///
/// A tunnel over IPv6 splits inside also with `auto`: no router on the way
/// fragments an IPv6 packet, only this box would, and only after a Packet
/// Too Big of the path came back (a firewall that drops those, or the
/// fragments, loses the frames). Inside, the inner IPv4 packets are split
/// and the senders of IPv6 ones get the Packet Too Big themselves.
/// The path MTU a tunnel's split counts with: as measured, until then
/// that of the interface towards the peer, else 1500.
fn split_pmtu(runtime: &Runtime, peer: SiteId) -> u16 {
    runtime
        .pmtu
        .get(&peer)
        .or_else(|| runtime.underlay_mtu.get(&peer))
        .copied()
        .unwrap_or(1500)
}

/// The tunnels of `frag` that split between the boxes ([`Desired::whole`]),
/// with the inner address of the peer and the MTU of the route to it
/// ([`WgSpec::route_mtu`]): encrypted, to a peer that takes the tunnel
/// packets in parts.
fn whole_tunnels(
    tunnels: &[TunnelSpec],
    frag: &BTreeMap<String, u16>,
    runtime: &Runtime,
) -> BTreeMap<String, (Ipv4Addr, u16)> {
    tunnels
        .iter()
        .filter(|t| t.encap.wireguard && frag.contains_key(&t.name))
        .filter(|t| runtime.reassemblers.contains(&t.peer))
        .filter_map(|t| match t.remote {
            Some(SocketAddr::V4(r)) => {
                let pmtu = split_pmtu(runtime, t.peer);
                let mtu = crate::relay::leg_mtu(Some(pmtu), t.encap.family.is_v6());
                Some((t.name.clone(), (*r.ip(), mtu)))
            }
            _ => None,
        })
        .collect()
}

/// What the path to the peer of `t` carries of a bundle, where its tunnel
/// packets are cut and bundled ([`WgSpec::bundle`]): encrypted, to a peer
/// that puts bundles together (and fragments, what it falls back to), over a
/// path with room for two pieces per frame.
fn bundle_room(t: &TunnelSpec, runtime: &Runtime) -> Option<u16> {
    let takes = t.encap.wireguard
        && !runtime.bundle_off
        && runtime.unbundlers.contains(&t.peer)
        && runtime.reassemblers.contains(&t.peer);
    let pmtu = takes.then(|| split_pmtu(runtime, t.peer))?;
    crate::sys::bundle::room_of(crate::relay::leg_mtu(Some(pmtu), t.encap.family.is_v6()))
}

/// How large the packets are into which frames to `peer` are cut, where that
/// is less than what the path takes ([`split_pmtu`]): what its `split_size`
/// says, with `auto` the largest that arrive in order. Only those: TCP puts
/// its packets in order itself, and smaller ones carry less per byte.
pub fn split_size(cfg: &Config, runtime: &Runtime, peer: SiteId) -> Option<u16> {
    let most = match cfg.local.split_size(peer) {
        SplitSize::Auto => runtime.in_order.get(&peer).copied(),
        SplitSize::Off => None,
        SplitSize::Bytes(n) => Some(n),
    };
    most.filter(|n| *n < split_pmtu(runtime, peer))
}

/// The tunnels of `whole` that bundle ([`bundle_room`]), with what the
/// WireGuard devices need for it ([`WgSpec::bundle`]).
fn bundle_tunnels(
    cfg: &Config,
    tunnels: &[TunnelSpec],
    whole: &BTreeMap<String, (Ipv4Addr, u16)>,
    runtime: &Runtime,
) -> BTreeMap<String, BundlePeer> {
    tunnels
        .iter()
        .filter_map(|t| {
            let (inner, _) = whole.get(&t.name).copied()?;
            let whole = bundle_room(t, runtime)?;
            // (A smaller size that has no room for two pieces per frame:
            // that of the path.)
            let room = split_size(cfg, runtime, t.peer)
                .and_then(|n| {
                    let inner = crate::relay::leg_mtu(Some(n), t.encap.family.is_v6());
                    crate::sys::bundle::room_of(inner)
                })
                .map_or(whole, |room| room.min(whole));
            let port = t.remote?.port();
            let peer = BundlePeer {
                inner,
                port,
                whole,
                room,
            };
            Some((t.name.clone(), peer))
        })
        .collect()
}

/// The tunnels that split frames larger than their path, with the limit.
/// Those with lanes always (no lane depends on fragments of the path); of
/// the others, with `auto`, those whose path loses fragments, those still
/// limited locally and those that bundle ([`bundle_room`]).
fn frag_limits(cfg: &Config, tunnels: &[TunnelSpec], runtime: &Runtime) -> BTreeMap<String, u16> {
    tunnels
        .iter()
        .filter(|t| {
            let lanes = t.encap.wireguard && runtime.lanes_agreed(t.peer) > 1;
            lanes
                || match cfg.local.fragments {
                    Fragments::Auto => {
                        t.encap.family.is_v6()
                            || runtime.mtu_held.contains(&t.peer)
                            || runtime.fragments_lost.contains(&t.peer)
                            || bundle_room(t, runtime).is_some()
                    }
                    Fragments::Inside => true,
                    Fragments::Outside => false,
                }
        })
        .filter_map(|t| {
            let pmtu = split_pmtu(runtime, t.peer);
            crate::sys::frag::limit_for_pmtu(t.encap, pmtu).map(|limit| (t.name.clone(), limit))
        })
        .collect()
}

/// The rate (bit/s) of the shaper of the tunnel to `peer` (see
/// [`crate::sys::shape`]): the one of `shape`, or with `auto`
/// [`SHAPE_AUTO_PERCENT`] of what was measured towards the peer (none
/// before). None while the tunnel is measured, and where the send limit
/// takes its place ([`limited`]).
pub fn shape_of(cfg: &Config, runtime: &Runtime, peer: SiteId) -> Option<u64> {
    if runtime.unshaped.contains(&peer) || limited(cfg, peer) {
        return None;
    }
    match cfg.local.shape_of(peer) {
        Shape::Off => None,
        Shape::Rate(bps) => Some(bps),
        Shape::Auto => runtime.measured_up.get(&peer).copied().and_then(auto_shape),
    }
}

/// The rate `shape = "auto"` shapes a tunnel to that carries `measured`
/// (bit/s): [`SHAPE_AUTO_PERCENT`] of it, none where that is too little.
pub fn auto_shape(measured: u64) -> Option<u64> {
    Some(measured / 100 * SHAPE_AUTO_PERCENT).filter(|bps| *bps >= SHAPE_MIN)
}

/// VLAN membership and translation rules of the trunk.
///
/// * A native mapping makes the shared VLAN the untagged VLAN of the trunk.
/// * A translation local L -> shared S rewrites L to S on ingress and S to L
///   on egress. The trunk is a member of S (frames arrive already rewritten).
/// * A translated local VLAN L is not available as shared VLAN L on this
///   trunk, unless L is itself the target of another translation.
/// * Frames arriving tagged with a translation target S are dropped, unless S
///   is itself a translated local VLAN; otherwise local VLAN S and the
///   translated VLAN would merge into one.
///
/// The rules are carried out by BPF programs on the trunk port (see
/// [`crate::sys::vlan`]).
fn trunk_mapping(cfg: &Config, shared: &PortVlans) -> (PortVlans, Vec<TcRule>) {
    let me = cfg.self_id();
    let mut native = None;
    let mut translations: Vec<(u16, u16)> = Vec::new();
    for map in cfg.network.maps_of(me) {
        match map.local {
            LocalVid::Native => native = Some(map.shared),
            LocalVid::Vid(local) => translations.push((local, map.shared)),
        }
    }
    let locals: BTreeSet<u16> = translations.iter().map(|(l, _)| *l).collect();
    let targets: BTreeSet<u16> = translations.iter().map(|(_, s)| *s).collect();

    let mut vlans: PortVlans = shared
        .iter()
        .filter(|(vid, _)| !locals.contains(vid) || targets.contains(vid))
        .map(|(vid, flags)| (*vid, *flags))
        .collect();
    if let Some(vid) = native {
        vlans.insert(vid, VlanFlags::NATIVE);
    }
    let mut rules = Vec::new();
    for (local, target) in &translations {
        rules.push(TcRule {
            direction: Direction::Ingress,
            vid: *local,
            action: TcAction::Translate(*target),
        });
        rules.push(TcRule {
            direction: Direction::Egress,
            vid: *target,
            action: TcAction::Translate(*local),
        });
    }
    // Tagged frames with a target VID (translated, or untagged native) do
    // not enter it from the trunk as well: they would merge with it.
    for target in targets
        .iter()
        .copied()
        .chain(native)
        .filter(|t| !locals.contains(t))
        .collect::<BTreeSet<u16>>()
    {
        rules.push(TcRule {
            direction: Direction::Ingress,
            vid: target,
            action: TcAction::Drop,
        });
    }
    rules.sort();
    (vlans, rules)
}

/// A VLAN mapping of a trunk: VLAN `shared` of the network is VLAN `local`
/// on the trunk (`None`: untagged).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Mapped {
    /// The VLAN in the network (and in the bridge).
    pub shared: u16,
    /// The VLAN on the trunk; `None` for untagged frames.
    pub local: Option<u16>,
}

/// The mappings of a trunk (from its tc rules) whose VLAN of the network
/// the trunk drops as it is: where it still arrives so, it came through
/// the tunnel and a switch network the trunk shares with the peer.
pub fn dropped_mappings(tc: &[TcRule]) -> Vec<Mapped> {
    tc.iter()
        .filter(|r| r.direction == Direction::Ingress && r.action == TcAction::Drop)
        .map(|drop| Mapped {
            shared: drop.vid,
            local: tc.iter().find_map(|r| match r.action {
                TcAction::Translate(local)
                    if r.direction == Direction::Egress && r.vid == drop.vid =>
                {
                    Some(local)
                }
                _ => None,
            }),
        })
        .collect()
}

#[cfg(test)]
impl Desired {
    /// The default trunk (tests only).
    fn trunk(&self) -> &TrunkSpec {
        &self.trunks[0]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Loaded, TunnelPin, load};
    use std::net::SocketAddrV4;

    /// [`super::derive`] with a key for every peer ([`keyed`]: the sites of
    /// the tests have no identities).
    fn derive(cfg: &Config, runtime: &Runtime) -> Desired {
        super::derive(cfg, &keyed(cfg, runtime))
    }

    #[test]
    fn no_tunnel_without_a_key() {
        let cfg = config("heim");
        let d = super::derive(&cfg, &Runtime::default());
        assert!(d.tunnels.is_empty());
        assert!(
            d.unbuilt[&"buero".into()].contains("no box has joined as site \"buero\" yet"),
            "{:?}",
            d.unbuilt
        );
        // With a key the tunnel waits for the proof of the identity.
        let mut runtime = Runtime::default();
        runtime.vnis.insert("buero".into(), 7);
        let d = super::derive(&cfg, &runtime);
        let buero = d.tunnels.iter().find(|t| t.peer_name == "buero").unwrap();
        assert!(!buero.enabled, "{:?}", buero.down_reason);
    }

    const NETWORK: &str = include_str!("config/testdata/network-v1.toml");
    /// A server with a client behind NAT.
    const NETWORK_CLIENTS: &str = "[network]\nvlans = \"10-50\"\n\n[site.heim]\naddress = \"10.8.0.1\"\n\n[site.nat1]\naddress = \"10.8.0.30\"\nserver = \"heim\"\n";

    fn config(self_name: &str) -> Config {
        let local = format!("self = \"{self_name}\"\ntrunk = \"ens19\"\n");
        match load(NETWORK, &local).unwrap().loaded {
            Loaded::Configured(cfg) => cfg,
            Loaded::Unconfigured { .. } => panic!("configured"),
        }
    }

    #[test]
    fn every_site_gets_an_isolated_tunnel_to_every_other_site() {
        let d = derive(&config("heim"), &Runtime::default());
        assert_eq!(d.bridges().collect::<Vec<_>>(), ["br0"]);
        assert_eq!(d.local_address, Ipv4Addr::new(10, 8, 0, 1));
        let at = |a, b, c, d| {
            Some(SocketAddr::from(SocketAddrV4::new(
                Ipv4Addr::new(a, b, c, d),
                51822,
            )))
        };
        let summary: Vec<_> = d
            .tunnels
            .iter()
            .map(|t| (t.name.as_str(), t.isolated, t.remote))
            .collect();
        assert_eq!(
            summary,
            vec![
                ("vx-buero", true, at(10, 8, 0, 2)),
                ("vx-haus2", true, at(10, 8, 0, 11)),
                ("vx-haus3", true, at(10, 8, 0, 12)),
            ]
        );
        // Between servers: direct, a source port per flow.
        for t in &d.tunnels {
            assert_eq!(t.params.port, 51822);
            assert_eq!(t.params.source_port, None);
        }
        // Without identities both ends take the VNI from the two names.
        let buero = derive(&config("buero"), &Runtime::default());
        let vni = |d: &Desired, peer: &str| {
            d.tunnels
                .iter()
                .find(|t| t.peer_name == peer)
                .unwrap()
                .params
                .vni
        };
        assert_eq!(vni(&d, "buero"), vni(&buero, "heim"));
        assert_ne!(vni(&d, "buero"), vni(&d, "haus2"));
        assert!(d.unbuilt.is_empty());
        assert_eq!(d.trunk().vlans.len(), 41);
        assert!(d.trunk().vlans.values().all(|f| *f == VlanFlags::TAGGED));
        assert!(!d.trunk().vlans.contains_key(&1));
    }

    #[test]
    fn each_site_listens_on_its_own_tunnel_port_and_sends_to_the_peers() {
        let mut cfg = config("heim");
        for site in &mut cfg.network.sites {
            match site.name.as_str() {
                "heim" => site.ports.control = Some(52821),
                "buero" => site.ports.tunnel = Some(52833),
                _ => {}
            }
        }
        let d = derive(&cfg, &Runtime::default());
        assert_eq!(d.tunnel_port, 52822, "the one after its own control port");
        let t = d.tunnels.iter().find(|t| t.peer_name == "buero").unwrap();
        assert_eq!(t.params.port, 52822);
        assert_eq!(t.remote.map(|r| r.port()), Some(52833));
        let other = d.tunnels.iter().find(|t| t.peer_name == "haus3").unwrap();
        assert_eq!(other.remote.map(|r| r.port()), Some(51822));
        // A peer that says it uses another port now gets its packets there.
        let haus3 = cfg.network.named("haus3").next().unwrap().id;
        let runtime = Runtime {
            peer_ports: [(haus3, (53000, 53001))].into(),
            ..Runtime::default()
        };
        let d = derive(&cfg, &runtime);
        let other = d.tunnels.iter().find(|t| t.peer_name == "haus3").unwrap();
        assert_eq!(other.remote.map(|r| r.port()), Some(53001));
    }

    /// Where a client looks for a silent server: at the ports of its entry
    /// where it told other ones last, and where a site is that needs the
    /// port it was at for its tunnels.
    #[test]
    fn a_silent_server_is_looked_for_where_it_may_be() {
        let mut cfg = config("heim");
        let buero = cfg.network.named("buero").next().unwrap().id;
        let elsewhere = |cfg: &Config, told: Option<(u16, u16)>| {
            let mut runtime = Runtime::default();
            runtime.peer_ports.extend(told.map(|ports| (buero, ports)));
            runtime
                .control_ports_elsewhere(&cfg.network, buero)
                .into_iter()
                .collect::<Vec<u16>>()
        };
        assert_eq!(
            elsewhere(&cfg, None),
            [51815, 51816, 51817, 51818, 51819, 51820]
        );
        assert_eq!(
            elsewhere(&cfg, Some((52821, 52822))),
            [
                51815, 51816, 51817, 51818, 51819, 51820, 51821, 52815, 52816, 52817, 52818, 52819,
                52820
            ]
        );
        // Never where it is asked already.
        let near = elsewhere(&cfg, Some((51818, 51819)));
        assert!(near.contains(&51821) && !near.contains(&51818), "{near:?}");
        cfg.network.site_mut(buero).unwrap().ports.control = Some(53821);
        assert_eq!(elsewhere(&cfg, None).last(), Some(&53820));
    }

    /// The control ports at which a client knew its server: those told it
    /// and those of its entries, the last few, of this server only.
    #[test]
    fn a_client_remembers_where_its_server_was() {
        let cfg = config("heim");
        let id = |name: &str| cfg.network.named(name).next().unwrap().id;
        let (buero, haus3) = (id("buero"), id("haus3"));
        let mut runtime = Runtime::default();
        runtime.note_server_ports(&cfg.network, buero);
        assert_eq!(runtime.server_ports[&buero], [51821]);
        for control in [52821, 53821, 52821] {
            runtime.peer_ports.insert(buero, (control, control + 1));
            runtime.note_server_ports(&cfg.network, buero);
        }
        assert_eq!(runtime.server_ports[&buero], [53821, 51821, 52821]);
        let elsewhere = runtime.control_ports_elsewhere(&cfg.network, buero);
        assert!(elsewhere.contains(&53821) && elsewhere.contains(&51821));
        assert!(!elsewhere.contains(&52821), "asked there already");
        for control in 40000..40100 {
            runtime.peer_ports.insert(buero, (control, control + 1));
            runtime.note_server_ports(&cfg.network, buero);
        }
        let ports = &runtime.server_ports[&buero];
        assert_eq!(ports.len(), SERVER_PORTS);
        assert!(
            ports.contains(&51821) && ports.contains(&40098),
            "{ports:?}"
        );
        runtime.note_server_ports(&cfg.network, haus3);
        assert!(!runtime.server_ports.contains_key(&buero));
    }

    #[test]
    fn packets_are_split_here_towards_peers_that_lose_fragments() {
        let mut cfg = config("heim");
        let id = |name: &str| cfg.network.named(name).next().unwrap().id;
        let (buero, haus3) = (id("buero"), id("haus3"));
        let runtime = Runtime {
            pmtu: [(buero, 1500), (haus3, 1400)].into(),
            fragments_lost: [buero].into(),
            ..Runtime::default()
        };
        let tunnel = |d: &Desired, peer: &str| {
            d.tunnels
                .iter()
                .find(|t| t.peer_name == peer)
                .unwrap()
                .name
                .clone()
        };
        // auto: only towards the peer whose path loses fragments.
        let d = derive(&cfg, &runtime);
        assert_eq!(d.frag, [(tunnel(&d, "buero"), 1446)].into());
        // A local limit remains even after the test of fragments clears.
        let held = Runtime {
            fragments_lost: BTreeSet::new(),
            mtu_held: [haus3].into(),
            ..runtime.clone()
        };
        assert_eq!(
            derive(&cfg, &held).frag,
            [(tunnel(&d, "haus3"), 1346)].into()
        );
        // inside: every peer whose path is too small for a full frame (one
        // not measured yet: as its interface, else 1500).
        cfg.local.fragments = Fragments::Inside;
        let d = derive(&cfg, &runtime);
        assert_eq!(d.frag.get(&tunnel(&d, "haus3")), Some(&1346));
        assert_eq!(d.frag.len(), d.tunnels.len());
        let jumbo = Runtime {
            pmtu: [(buero, 9000)].into(),
            ..runtime.clone()
        };
        assert!(!derive(&cfg, &jumbo).frag.contains_key(&tunnel(&d, "buero")));
        // outside: never.
        cfg.local.fragments = Fragments::Outside;
        assert!(derive(&cfg, &runtime).frag.is_empty());
    }

    /// Towards an encrypted peer that reassembles, a frame larger than the
    /// path goes whole and its tunnel packets are fragmented inside
    /// WireGuard: the tunnel is marked, the route to the peer's inner
    /// address gets the MTU of the path through WireGuard, and fragments
    /// to this box's inner address come in only by its WireGuard device.
    /// Towards one that does not (an older version), the frames' packets
    /// are split as before.
    #[test]
    fn tunnel_packets_split_between_the_boxes_where_the_peer_reassembles() {
        const NET: &str = "[network]\nvlans = \"10-50\"\n\n[site.heim]\naddress = \"10.8.0.1\"\n\n[site.nat1]\naddress = \"10.8.0.30\"\nserver = \"heim\"\n";
        let Loaded::Configured(mut cfg) = load(NET, "self = \"heim\"\ntrunk = \"ens19\"\n")
            .unwrap()
            .loaded
        else {
            panic!("configured")
        };
        cfg.network
            .set_tunnel_encrypted("heim".into(), "nat1".into(), true);
        let nat1 = SiteId::from("nat1");
        let mut runtime = keyed(&cfg, &Runtime::default());
        runtime.wg_private = Some(WgSecret::from_bytes([1; 32]));
        runtime.wg_keys.insert(nat1, [2; 32]);
        runtime.wg_psks.insert(nat1, WgSecret::from_bytes([3; 32]));
        runtime.pmtu.insert(nat1, 1500);
        runtime.fragments_lost.insert(nat1);
        let older = derive(&cfg, &runtime);
        let tunnel = older.tunnels[0].name.clone();
        assert_eq!(older.frag, [(tunnel.clone(), 1386)].into());
        assert!(older.whole.is_empty());
        assert!(older.wireguard[0].route_mtu.is_empty());
        runtime.reassemblers.insert(nat1);
        let d = derive(&cfg, &runtime);
        assert_eq!(d.frag, older.frag, "the same limit");
        assert_eq!(d.whole, [tunnel].into());
        let Some(SocketAddr::V4(remote)) = d.tunnels[0].remote else {
            panic!("an inner address")
        };
        assert_eq!(d.wireguard[0].route_mtu, [(*remote.ip(), 1440)].into());
        let guard = d.learn.frag_guards.first().unwrap();
        assert_eq!(
            (guard.address, &guard.dev),
            (d.wireguard[0].address, &d.wireguard[0].name)
        );
        assert_eq!(older.learn.frag_guards, d.learn.frag_guards, "always there");
        // One that puts bundles together too: the same, and the WireGuard
        // device cuts them (the route keeps its MTU here, the reconcile
        // takes it away once the programs are in place).
        assert!(d.bundled.is_empty() && d.wireguard[0].bundle.is_empty());
        let takes = &d.wireguard[0].unbundle;
        assert_eq!(takes.len(), 1, "says nothing of what it takes");
        assert_eq!(takes[0].inner, *remote.ip());
        runtime.unbundlers.insert(nat1);
        let b = derive(&cfg, &runtime);
        assert_eq!((&b.whole, &b.bundled), (&d.whole, &d.whole));
        assert_eq!(
            b.wireguard[0].bundle,
            [BundlePeer {
                inner: *remote.ip(),
                port: remote.port(),
                whole: 1440,
                room: 1440,
            }]
        );
        assert_eq!(b.wireguard[0].route_mtu, d.wireguard[0].route_mtu);
        // Smaller packets for the pieces: as set, or as large as arrives in
        // order. All else stays, also what goes whole.
        let cuts = |size: SplitSize, in_order: Option<u16>, path: u16| {
            let (mut cfg, mut runtime) = (cfg.clone(), runtime.clone());
            cfg.local.set_split_size(nat1, size);
            runtime.pmtu.insert(nat1, path);
            runtime.in_order = in_order.map(|n| (nat1, n)).into_iter().collect();
            let mut d = derive(&cfg, &runtime);
            let to = d.wireguard[0].bundle[0];
            d.wireguard[0].bundle[0].room = to.whole;
            if path == 1500 {
                assert_eq!(d, b, "{size}");
            }
            assert_eq!(
                split_size(&cfg, &runtime, nat1).is_some(),
                to.room < to.whole,
                "{size}"
            );
            (to.whole, to.room)
        };
        assert_eq!(cuts(SplitSize::Auto, None, 1500), (1440, 1440));
        assert_eq!(cuts(SplitSize::Auto, Some(1452), 1500), (1440, 1392));
        assert_eq!(cuts(SplitSize::Off, Some(1452), 1500), (1440, 1440));
        assert_eq!(cuts(SplitSize::Bytes(1400), Some(1452), 1500), (1440, 1328));
        // (Never more than the path takes.)
        assert_eq!(cuts(SplitSize::Bytes(1500), None, 1420), (1360, 1360));
        assert_eq!(cuts(SplitSize::Auto, Some(1452), 1420), (1360, 1360));
        // Off here: neither way.
        runtime.bundle_off = true;
        let off = derive(&cfg, &runtime);
        assert!(off.bundled.is_empty() && off.wireguard[0].bundle.is_empty());
        assert!(off.wireguard[0].unbundle.is_empty());
        runtime.bundle_off = false;
        // Not without the reassembly: the split between the boxes is what
        // it falls back to.
        runtime.reassemblers.clear();
        assert!(derive(&cfg, &runtime).bundled.is_empty());
        runtime.reassemblers.insert(nat1);
        // A path too small for two pieces: the kernel's fragments.
        runtime.pmtu.insert(nat1, 1150);
        let small = derive(&cfg, &runtime);
        assert!(!small.whole.is_empty() && small.bundled.is_empty());
        runtime.pmtu.insert(nat1, 1500);
        // A path that keeps fragments: bundled all the same; without that
        // nothing split, nothing whole.
        runtime.fragments_lost.clear();
        let kept = derive(&cfg, &runtime);
        assert_eq!((&kept.frag, &kept.bundled), (&b.frag, &b.bundled));
        assert_eq!(kept.wireguard[0].bundle, b.wireguard[0].bundle);
        runtime.pmtu.insert(nat1, 1150);
        assert!(derive(&cfg, &runtime).frag.is_empty());
        runtime.pmtu.insert(nat1, 1500);
        runtime.reassemblers.clear();
        assert!(derive(&cfg, &runtime).frag.is_empty());
        runtime.reassemblers.insert(nat1);
        // (One lane: the setting holds. With several, see
        // [`a_tunnel_with_lanes_depends_on_no_fragments_of_the_path`].)
        cfg.local.fragments = Fragments::Outside;
        let outside = derive(&cfg, &runtime);
        assert!(outside.frag.is_empty() && outside.wireguard[0].bundle.is_empty());
        cfg.local.fragments = Fragments::Auto;
        runtime.unbundlers.clear();
        let kept = derive(&cfg, &runtime);
        assert!(kept.whole.is_empty() && kept.wireguard[0].route_mtu.is_empty());
    }

    /// Two boxes that told each other a note on their lanes have what the
    /// notes say, also more than the offers in the probes have room for; with
    /// only one of the notes (an older peer, one on its way) the offers hold.
    #[test]
    fn the_notes_of_both_ends_take_the_place_of_their_offers() {
        use crate::lanes::{LaneNote, LaneOffer};
        let peer = SiteId::from("nat1");
        let note = |set: u8| LaneNote {
            can: 16,
            legs: 4,
            set,
            cores: 4,
            wants: 4,
            active: 4,
            flags: 0,
        };
        let mut runtime = Runtime::default();
        assert_eq!(runtime.lanes_agreed(peer), 1);
        runtime
            .lane_offers
            .insert(peer, LaneOffer::new(Some(12), 16));
        runtime.peer_lanes.insert(peer, LaneOffer::new(None, 16));
        assert_eq!(runtime.lanes_agreed(peer), 4);
        runtime.lane_notes.insert(peer, note(12));
        assert_eq!(runtime.lanes_agreed(peer), 4, "the peer told none");
        runtime.peer_lane_notes.insert(peer, note(0));
        assert_eq!(runtime.lanes_agreed(peer), 12);
        assert_eq!(runtime.lanes_built(peer), 12);
        runtime.peer_lane_notes.insert(peer, note(1));
        runtime.lanes_kept.insert(peer, 12);
        assert_eq!(runtime.lanes_agreed(peer), 1);
        assert_eq!(runtime.lanes_built(peer), 12, "kept a while");
    }

    /// A tunnel with lanes never sends a frame too large for the path in
    /// fragments outside, whatever the test of the fragments found and
    /// `fragments` says: between the boxes where the peer reassembles, else
    /// by this box. At both ends; a tunnel with one lane, or whose peer
    /// takes no lanes, follows the setting as before, and a path that takes
    /// a full frame needs no split.
    #[test]
    fn a_tunnel_with_lanes_depends_on_no_fragments_of_the_path() {
        use crate::lanes::LaneOffer;
        const NET: &str = "[network]\nvlans = \"10-50\"\n\n[site.heim]\naddress = \"10.8.0.1\"\n\n[site.nat1]\naddress = \"10.8.0.30\"\nserver = \"heim\"\n";
        for (me, peer) in [("heim", "nat1"), ("nat1", "heim")] {
            let local = format!("self = \"{me}\"\ntrunk = \"ens19\"\n");
            let Loaded::Configured(mut cfg) = load(NET, &local).unwrap().loaded else {
                panic!("configured")
            };
            cfg.network
                .set_tunnel_encrypted("heim".into(), "nat1".into(), true);
            let peer = SiteId::from(peer);
            let mut runtime = keyed(&cfg, &Runtime::default());
            runtime.wg_private = Some(WgSecret::from_bytes([1; 32]));
            runtime.wg_keys.insert(peer, [2; 32]);
            runtime.wg_psks.insert(peer, WgSecret::from_bytes([3; 32]));
            runtime.pmtu.insert(peer, 1500);
            runtime.peer_lanes.insert(peer, LaneOffer::new(None, 4));
            // (The test of the fragments found that they arrive.)
            for fragments in Fragments::ALL {
                cfg.local.fragments = fragments;
                let what = format!("{me}, {fragments:?}");
                for one in [None, Some(LaneOffer::ONE)] {
                    match one {
                        Some(offer) => runtime.lane_offers.insert(peer, offer),
                        None => runtime.lane_offers.remove(&peer),
                    };
                    let d = derive(&cfg, &runtime);
                    assert_eq!(
                        d.frag.is_empty(),
                        fragments != Fragments::Inside,
                        "{what}: one lane"
                    );
                }
                runtime.lane_offers.insert(peer, LaneOffer::new(Some(4), 4));
                runtime.reassemblers.clear();
                let older = derive(&cfg, &runtime);
                let tunnel = older.tunnels[0].name.clone();
                assert_eq!(older.wireguard[0].lane_tunnels[0].lanes, 4, "{what}");
                assert_eq!(older.frag, [(tunnel.clone(), 1386)].into(), "{what}");
                assert!(older.whole.is_empty(), "{what}");
                runtime.reassemblers.insert(peer);
                let d = derive(&cfg, &runtime);
                assert_eq!(d.frag, older.frag, "{what}");
                assert_eq!(d.whole, [tunnel].into(), "{what}");
                assert_eq!(d.wireguard[0].route_mtu.len(), 1, "{what}");
                // The path begins to lose fragments: nothing changes.
                runtime.fragments_lost.insert(peer);
                assert_eq!(derive(&cfg, &runtime), d, "{what}");
                runtime.fragments_lost.clear();
                // A peer that puts bundles together: its lanes bundle, with
                // the same split to fall back to, whatever the setting says.
                assert!(d.bundled.is_empty(), "{what}");
                runtime.unbundlers.insert(peer);
                let b = derive(&cfg, &runtime);
                assert_eq!((&b.frag, &b.whole), (&d.frag, &d.whole), "{what}");
                assert_eq!(b.bundled, d.whole, "{what}");
                assert_eq!(b.wireguard[0].bundle.len(), 1, "{what}");
                assert_eq!(b.wireguard[0].route_mtu, d.wireguard[0].route_mtu);
                // A path that takes a full frame.
                runtime.pmtu.insert(peer, 1614);
                assert!(derive(&cfg, &runtime).frag.is_empty(), "{what}");
                assert!(derive(&cfg, &runtime).bundled.is_empty(), "{what}");
                runtime.unbundlers.clear();
                runtime.pmtu.insert(peer, 1500);
            }
        }
    }

    #[test]
    fn the_tunnels_are_shaped_as_the_site_says() {
        let mut cfg = config("heim");
        let id = |name: &str| cfg.network.named(name).next().unwrap().id;
        let (buero, haus3) = (id("buero"), id("haus3"));
        let mut runtime = Runtime {
            measured_up: [(buero, 500_000_000)].into(),
            ..Runtime::default()
        };
        let shapes = |cfg: &Config, runtime: &Runtime| -> BTreeMap<String, Option<u64>> {
            derive(cfg, runtime)
                .tunnels
                .iter()
                .map(|t| (t.peer_name.clone(), t.shape))
                .collect()
        };
        assert!(shapes(&cfg, &runtime).values().all(Option::is_none), "off");
        cfg.local.shape = Shape::Rate(100_000_000);
        assert!(
            shapes(&cfg, &runtime)
                .values()
                .all(|s| *s == Some(100_000_000))
        );
        // auto: 90 % of what was measured; a tunnel not measured has none.
        cfg.local.shape = Shape::Auto;
        let auto = shapes(&cfg, &runtime);
        assert_eq!(auto["buero"], Some(450_000_000));
        assert_eq!(auto["haus3"], None);
        // While a tunnel is measured: none on it.
        runtime.unshaped.insert(buero);
        assert_eq!(shapes(&cfg, &runtime)["buero"], None);
        runtime.unshaped.clear();
        runtime.measured_up.insert(haus3, 1000);
        assert_eq!(shapes(&cfg, &runtime)["haus3"], None, "too little to shape");
    }

    #[test]
    fn tunnel_packets_skip_connection_tracking_as_the_site_says() {
        let tracked = Runtime {
            conntrack: true,
            ..Runtime::default()
        };
        // By default (`clients`) a server without clients tracks them.
        let tracks = |d: &Desired| d.learn.notrack.is_empty() && d.learn.notrack_out.is_empty();
        assert!(tracks(&derive(&config("heim"), &tracked)));
        // `all`: servers among each other, in and out.
        let mut all = config("heim");
        all.local.skip_conntrack = ConntrackSkip::All;
        let d = derive(&all, &tracked);
        assert_eq!(d.learn.notrack, BTreeSet::from([51822]));
        assert_eq!(d.learn.notrack_out, BTreeSet::from([51822]));
        assert!(tracks(&derive(&config("heim"), &Runtime::default())));
        // A client keeps it for its uplink.
        let cfg = match load(NETWORK_CLIENTS, "self = \"nat1\"\ntrunk = \"ens19\"\n")
            .unwrap()
            .loaded
        {
            Loaded::Configured(cfg) => cfg,
            Loaded::Unconfigured { .. } => panic!("configured"),
        };
        let mut cfg = cfg;
        cfg.local.skip_conntrack = ConntrackSkip::All;
        assert!(tracks(&derive(&cfg, &tracked)));
        // A site with clients: their tunnels by default, none with `off`.
        let mut heim = match load(NETWORK_CLIENTS, "self = \"heim\"\ntrunk = \"ens19\"\n")
            .unwrap()
            .loaded
        {
            Loaded::Configured(cfg) => cfg,
            Loaded::Unconfigured { .. } => panic!("configured"),
        };
        assert_eq!(
            derive(&heim, &tracked).learn.notrack,
            BTreeSet::from([51822])
        );
        heim.local.skip_conntrack = ConntrackSkip::Off;
        assert!(derive(&heim, &tracked).learn.notrack.is_empty());
    }

    #[test]
    fn the_tunnels_are_kept_from_what_the_box_forwards_and_sends_itself() {
        // Plain tunnels: their port, whatever connection tracking does.
        let plain = derive(&config("heim"), &Runtime::default()).learn;
        assert_eq!(
            plain.shield,
            Shield {
                plain: [51822].into(),
                peers: ["10.8.0.2:51822", "10.8.0.11:51822", "10.8.0.12:51822"]
                    .iter()
                    .map(|p| p.parse().unwrap())
                    .collect(),
                pmtu: Some(PmtuGuard {
                    ports: [51821, 51822].into(),
                    peers: ["10.8.0.2", "10.8.0.11", "10.8.0.12"]
                        .map(|p| p.parse().unwrap())
                        .into(),
                    floor: None,
                }),
                ..Shield::default()
            }
        );
        assert!(plain.has_v4() && plain.notrack.is_empty());
        // Encrypted ones: nothing forwarded into WireGuard, no plain port.
        let Loaded::Configured(mut cfg) =
            load(NETWORK_CLIENTS, "self = \"heim\"\ntrunk = \"ens19\"\n")
                .unwrap()
                .loaded
        else {
            panic!("configured")
        };
        cfg.network
            .set_tunnel_encrypted("heim".into(), "nat1".into(), true);
        let shield = derive(&cfg, &keyed(&cfg, &Runtime::default())).learn.shield;
        assert!(shield.wireguard && shield.plain.is_empty(), "{shield:?}");
        assert!(shield.peers.is_empty(), "{shield:?}");
    }

    #[test]
    fn the_path_mtu_of_the_ports_stays_above_a_floor() {
        // The control and tunnel ports; no floor before a measurement.
        let ports = |pmtu: &Option<PmtuGuard>| pmtu.as_ref().map(|g| (g.ports.clone(), g.floor));
        let plain = derive(&config("heim"), &Runtime::default()).learn.shield;
        assert_eq!(ports(&plain.pmtu), Some(([51821, 51822].into(), None)));
        assert_eq!(plain.pmtu6, None);
        // 80 bytes below the narrowest path measured to a peer (each one
        // measured).
        let measured = Runtime {
            df_pmtu: [
                ("buero".into(), 1500),
                ("haus2".into(), 1400),
                ("haus3".into(), 1500),
            ]
            .into(),
            ..Runtime::default()
        };
        let shield = derive(&config("heim"), &measured).learn.shield;
        assert_eq!(shield.pmtu.and_then(|g| g.floor), Some(1320));
        // What the kernel keeps for a route does not count.
        let mut held = measured.clone();
        held.pmtu = [("haus2".into(), 1200)].into();
        let shield = derive(&config("heim"), &held).learn.shield;
        assert_eq!(shield.pmtu.and_then(|g| g.floor), Some(1320));
        // A fixed MSS measures nothing: the default, or the path it is for
        // where that is less (1100 + 94 bytes in the clear).
        let mut fixed = config("heim");
        for (mss, floor) in [(1300, 1280), (1100, 1114)] {
            fixed.local.mss = Some(mss);
            let shield = derive(&fixed, &measured).learn.shield;
            assert_eq!(shield.pmtu.and_then(|g| g.floor), Some(floor), "{mss}");
        }
        // Turned off, every message counts.
        let mut off = config("heim");
        off.local.pmtu_guard = PathGuard::Off;
        let shield = derive(&off, &measured).learn.shield;
        assert_eq!((shield.pmtu, shield.pmtu6), (None, None));
        // With encrypted tunnels the WireGuard port too.
        let mut cfg = config("heim");
        cfg.network
            .set_tunnel_encrypted("heim".into(), "buero".into(), true);
        let shield = derive(&cfg, &keyed(&cfg, &measured)).learn.shield;
        assert_eq!(
            ports(&shield.pmtu),
            Some(([51821, 51822, 51823].into(), Some(1320)))
        );
    }

    #[test]
    fn a_peer_without_a_measurement_keeps_the_default_floor() {
        // buero measured at 9000, haus2 not yet: haus2's genuine messages
        // (its path may be 1280) pass, the floor is the default.
        let one = Runtime {
            df_pmtu: [("buero".into(), 9000)].into(),
            ..Runtime::default()
        };
        let shield = derive(&config("heim"), &one).learn.shield;
        assert_eq!(shield.pmtu.map(|g| g.floor(false)), Some(1280));
    }

    #[test]
    fn each_peer_sends_to_the_inner_port_only_in_its_own_tunnel() {
        let mut cfg = config("heim");
        for peer in ["buero", "haus2"] {
            cfg.network
                .set_tunnel_encrypted("heim".into(), peer.into(), true);
        }
        let runtime = keyed(&cfg, &Runtime::default());
        // From the inner address of each peer, with the VNI of the tunnel
        // to it (as the peer derives both), to that of this box.
        let peer = |site: &str| {
            let id = SiteId::from(site);
            (topology::inner_address(&id), runtime.vnis[&id])
        };
        let shield = derive(&cfg, &runtime).learn.shield;
        assert_eq!(
            shield.senders,
            [Senders {
                port: 51824,
                address: topology::inner_address(&SiteId::from("heim")),
                devices: ["wlgx".to_string()].into(),
                peers: [peer("buero"), peer("haus2")].into(),
                notrack: false,
            }]
            .into()
        );
        // Only the encrypted ones; none without.
        cfg.network
            .set_tunnel_encrypted("heim".into(), "haus2".into(), false);
        let senders = derive(&cfg, &runtime).learn.shield.senders;
        let peers: Vec<_> = senders.iter().map(|s| s.peers.clone()).collect();
        assert_eq!(peers, [[peer("buero")].into()]);
        let plain = derive(&config("heim"), &runtime).learn.shield;
        assert!(plain.senders.is_empty());
    }

    #[test]
    fn a_client_behind_nat_is_reached_where_its_packets_come_from() {
        let text =
            format!("{NETWORK_CLIENTS}\n[site.lan]\naddress = \"10.8.0.31\"\nserver = \"heim\"\n");
        let cfg = |me: &str| match load(&text, &format!("self = \"{me}\"\ntrunk = \"ens19\"\n"))
            .unwrap()
            .loaded
        {
            Loaded::Configured(cfg) => cfg,
            Loaded::Unconfigured { .. } => panic!("configured"),
        };
        let tunnel = |d: &Desired, peer: &str| {
            d.tunnels
                .iter()
                .find(|t| t.peer_name == peer)
                .unwrap()
                .clone()
        };
        // "lan" passed the test: its server reached it at 10.8.0.32.
        let lan = IpAddr::V4(Ipv4Addr::new(10, 8, 0, 32));
        let mut runtime = Runtime {
            direct: [("lan".into(), lan)].into(),
            ..Runtime::default()
        };
        let server = derive(&cfg("heim"), &runtime);
        // nat (where every client starts): no remote until the client was
        // seen, a fixed source port, learned by its VNI.
        let nat = tunnel(&server, "nat1");
        assert_eq!(nat.remote, None);
        assert!(!nat.enabled);
        assert!(
            nat.down_reason
                .as_deref()
                .unwrap()
                .contains("waiting for client \"nat1\"")
        );
        assert_eq!(nat.params.source_port, Some(51822));
        assert_eq!(
            server
                .learn
                .rules
                .iter()
                .map(|r| (r.client.as_str(), r.vni))
                .collect::<Vec<_>>(),
            [("vx-nat1", nat.params.vni)]
        );
        // direct: straight to where it was reached, a port per flow,
        // nothing learned.
        let direct = tunnel(&server, "lan");
        assert_eq!(direct.remote, Some(SocketAddr::new(lan, 51822)));
        assert_eq!(direct.params.source_port, None);
        assert!(direct.enabled);
        let endpoint = SocketAddr::from(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 7), 40001));
        runtime.endpoints.insert("nat1".into(), endpoint);
        let server = derive(&cfg("heim"), &runtime);
        assert_eq!(tunnel(&server, "nat1").remote, Some(endpoint));
        assert!(tunnel(&server, "nat1").enabled);
        // The clients follow what the test found towards their server.
        let client = derive(&cfg("nat1"), &Runtime::default());
        let up = tunnel(&client, "heim");
        assert_eq!(up.params.source_port, Some(51822));
        assert_eq!(
            up.remote,
            Some(SocketAddr::from(SocketAddrV4::new(
                Ipv4Addr::new(10, 8, 0, 1),
                51822
            )))
        );
        assert_eq!(up.params.vni, nat.params.vni, "the same VNI at both ends");
        // Reached at a router in front of its server (`local.toml`): the
        // tunnel goes there, to the server's own port.
        let mut behind = cfg("nat1");
        behind
            .local
            .set_tunnel_address("heim".into(), Some(Ipv4Addr::new(198, 51, 100, 3).into()));
        let up_there = tunnel(&derive(&behind, &Runtime::default()), "heim");
        assert_eq!(up_there.remote, Some("198.51.100.3:51822".parse().unwrap()));
        assert!(client.learn.rules.is_empty());
        assert_eq!(
            client.learn.fixed,
            [FixedRule {
                port: 51822,
                vni: up.params.vni
            }]
            .into()
        );
        let reached = Runtime {
            uplink_direct: true,
            ..Runtime::default()
        };
        let lan_side = derive(&cfg("lan"), &reached);
        assert_eq!(tunnel(&lan_side, "heim").params.source_port, None);
        assert!(lan_side.learn.fixed.is_empty());
        // Set to nat at either end, the tunnel runs through NAT whatever
        // the test found.
        let mut pinned = cfg("lan");
        pinned.local.set_tunnel_pin("heim".into(), TunnelPin::Nat);
        let lan_side = derive(&pinned, &reached);
        assert_eq!(tunnel(&lan_side, "heim").params.source_port, Some(51822));
        assert_eq!(lan_side.learn.fixed.len(), 1);
        let mut pinned = cfg("heim");
        pinned.local.set_tunnel_pin("lan".into(), TunnelPin::Nat);
        let server = derive(&pinned, &runtime);
        let lan_tunnel = tunnel(&server, "lan");
        assert_eq!(lan_tunnel.params.source_port, Some(51822));
        assert_eq!(lan_tunnel.remote, None, "where its keepalives come from");
        assert!(
            server
                .learn
                .rules
                .iter()
                .any(|r| r.vni == lan_tunnel.params.vni)
        );
    }

    /// Between two servers without clients (`skip_conntrack` at its
    /// default, which tracks their tunnel packets), the lane server skips
    /// connection tracking for its WireGuard port and its lanes' ports:
    /// for a tracked packet the kernel's NAT would drop the socket the
    /// program of the uplink chose. The lane client keeps tracking them;
    /// both skip it for the tunnel inside WireGuard (the inner port, and
    /// to the peer's). `off` keeps it everywhere (the daemon offers one
    /// lane there).
    #[test]
    fn a_lane_server_skips_connection_tracking_for_its_wireguard_port() {
        use crate::lanes::{LaneOffer, Role};
        const NET: &str = "[network]\nvlans = \"10-50\"\n\n[site.a]\naddress = \"10.8.0.1\"\n\n[site.b]\naddress = \"10.8.0.2\"\n";
        let derived = |me: &str, skip: Option<&str>| {
            let skip = skip.map_or(String::new(), |s| format!("skip_conntrack = \"{s}\"\n"));
            let local = format!("self = \"{me}\"\ntrunk = \"ens19\"\n{skip}");
            let Loaded::Configured(mut cfg) = load(NET, &local).unwrap().loaded else {
                panic!("configured")
            };
            cfg.network
                .set_tunnel_encrypted("a".into(), "b".into(), true);
            let mut runtime = keyed(
                &cfg,
                &Runtime {
                    conntrack: true,
                    ..Runtime::default()
                },
            );
            runtime.wg_private = Some(WgSecret::from_bytes([1; 32]));
            let peer = SiteId::from(if me == "a" { "b" } else { "a" });
            runtime.wg_keys.insert(peer, [2; 32]);
            runtime.wg_psks.insert(peer, WgSecret::from_bytes([3; 32]));
            runtime.lane_offers.insert(peer, LaneOffer::new(Some(2), 4));
            runtime.peer_lanes.insert(peer, LaneOffer::new(None, 4));
            derive(&cfg, &runtime)
        };
        let server = derived("b", None);
        assert_eq!(server.wireguard[0].lane_tunnels[0].role, Role::Server);
        assert_eq!(server.learn.notrack, [51823, 51824, 51825].into());
        assert_eq!(server.learn.notrack_out, [51824].into());
        let client = derived("a", None);
        assert_eq!(client.wireguard[0].lane_tunnels[0].role, Role::Client);
        assert_eq!(client.learn.notrack, [51824].into());
        assert_eq!(client.learn.notrack_out, [51824].into());
        let off = derived("b", Some("off"));
        assert!(off.learn.notrack.is_empty(), "{:?}", off.learn.notrack);
        assert!(off.learn.notrack_out.is_empty());
        // Without lanes the WireGuard packets of two servers are tracked
        // (only the tunnel inside skips it).
        let Loaded::Configured(mut cfg) = load(NET, "self = \"b\"\ntrunk = \"ens19\"\n")
            .unwrap()
            .loaded
        else {
            panic!("configured")
        };
        cfg.network
            .set_tunnel_encrypted("a".into(), "b".into(), true);
        let plain = derive(
            &cfg,
            &Runtime {
                conntrack: true,
                wg_private: Some(WgSecret::from_bytes([1; 32])),
                ..keyed(&cfg, &Runtime::default())
            },
        );
        assert_eq!(plain.learn.notrack, [51824].into());
    }

    /// A tunnel whose ends agree on lanes gets lane devices with a peer of
    /// their own on both ends: at the lane server without an endpoint, at
    /// the lane client where the server's lane device is once a port on the
    /// wire is chosen; the reconcile builds them, the peers remote by
    /// remote, and takes them away when the agreement drops. A lane that
    /// fails takes the lanes after it along, never lane 0.
    #[tokio::test]
    async fn a_tunnel_with_lanes_gets_lane_devices_at_both_ends() {
        use crate::lanes::{LaneOffer, Role};
        const NET: &str = "[network]\nvlans = \"10-50\"\n\n[site.heim]\naddress = \"10.8.0.1\"\n\n[site.nat1]\naddress = \"10.8.0.30\"\nserver = \"heim\"\n\n[site.nat2]\naddress = \"10.8.0.31\"\nserver = \"heim\"\n";
        let cfg = |me: &str| {
            let local = format!("self = \"{me}\"\ntrunk = \"ens19\"\n");
            let Loaded::Configured(mut cfg) = load(NET, &local).unwrap().loaded else {
                panic!("configured")
            };
            for c in ["nat1", "nat2"] {
                cfg.network
                    .set_tunnel_encrypted("heim".into(), c.into(), true);
            }
            cfg
        };
        let runtime = |cfg: &Config, peers: &[&str], lanes: Option<u8>| {
            let mut runtime = keyed(
                cfg,
                &Runtime {
                    conntrack: true,
                    ..Runtime::default()
                },
            );
            runtime.wg_private = Some(WgSecret::from_bytes([1; 32]));
            for (i, peer) in peers.iter().enumerate() {
                let peer = SiteId::from(*peer);
                let i = u8::try_from(i).unwrap();
                runtime.wg_keys.insert(peer, [2 + i; 32]);
                runtime.wg_psks.insert(peer, WgSecret::from_bytes([3; 32]));
                if let Some(n) = lanes {
                    runtime.lane_offers.insert(peer, LaneOffer::new(Some(n), 4));
                    runtime.peer_lanes.insert(peer, LaneOffer::new(None, 4));
                }
            }
            runtime
        };
        // One lane agreed (both follow, or nothing said): the same as
        // without lanes.
        let heim = cfg("heim");
        let plain = derive(&heim, &runtime(&heim, &["nat1", "nat2"], None));
        let mut ones = runtime(&heim, &["nat1", "nat2"], None);
        for p in ["nat1", "nat2"] {
            ones.lane_offers.insert(p.into(), LaneOffer::ONE);
            ones.peer_lanes.insert(p.into(), LaneOffer::new(None, 4));
        }
        assert_eq!(derive(&heim, &ones), plain);
        assert!(plain.wireguard[0].lanes.is_empty());

        // Three lanes at the lane server.
        let server = derive(&heim, &runtime(&heim, &["nat1", "nat2"], Some(3)));
        let wg = &server.wireguard[0];
        let lanes: Vec<(&str, u16, usize)> = wg
            .lanes
            .iter()
            .map(|l| (l.name.as_str(), l.listen_port, l.peers.len()))
            .collect();
        assert_eq!(lanes, [("wlgx1", 51825, 2), ("wlgx2", 51826, 2)]);
        let psk0 = WgSecret::from_bytes([3; 32]);
        for l in &wg.lanes {
            for p in &l.peers {
                assert_eq!((p.set.endpoint, p.set.keepalive), (None, 0));
                assert_eq!(p.set.psk, crate::lanes::lane_psk(&psk0, l.lane));
                assert_eq!(p.set.inner, wg.peer(p.peer).unwrap().set.inner);
            }
        }
        let t = &wg.lane_tunnels[0];
        assert_eq!((t.role, t.lanes, t.server), (Role::Server, 3, None));
        assert_eq!(wg.lane_tunnels.len(), 2);
        // Their ports skip connection tracking with the WireGuard port.
        assert_eq!(
            server.learn.notrack,
            [51822, 51823, 51824, 51825, 51826].into()
        );
        // What they decrypt is taken where it comes in: the guard of the
        // inner port lets them in, each by its name.
        assert!(wg.lanes.iter().all(|l| l.local));
        let guard = server.learn.guards.first().unwrap();
        assert_eq!(guard.lanes, ["wlgx1", "wlgx2"]);
        // A lane cut where it failed is let in no longer.
        let guard_lanes = |d: &Desired| {
            let guard = d.learn.guards.first().unwrap();
            let senders = d.learn.shield.senders.first().unwrap();
            let all = std::iter::once(&guard.dev).chain(&guard.lanes);
            assert!(all.eq(&senders.devices), "{senders:?}");
            guard.lanes.clone()
        };
        assert_eq!(guard_lanes(&server), ["wlgx1", "wlgx2"]);
        assert_eq!(guard_lanes(&server.lanes_below('x', 2)), ["wlgx1"]);
        assert!(guard_lanes(&server.lanes_below('x', 1)).is_empty());
        // Strict reverse path filtering would drop it there: it goes to
        // the network's device, which alone passes the guard.
        let mut strict = runtime(&heim, &["nat1", "nat2"], Some(3));
        strict.lanes_rp_strict = true;
        let strict = derive(&heim, &strict);
        assert!(strict.wireguard[0].lanes.iter().all(|l| !l.local));
        assert!(strict.learn.guards.first().unwrap().lanes.is_empty());

        // At the lane client its lanes wait for their ports on the wire.
        let nat1 = cfg("nat1");
        let mut rt = runtime(&nat1, &["heim"], Some(3));
        let client = derive(&nat1, &rt);
        assert!(client.wireguard[0].lanes.is_empty());
        assert_eq!(client.wireguard[0].lane_tunnels[0].role, Role::Client);
        rt.lane_ports.insert(("heim".into(), 1), 61001);
        rt.lane_ports.insert(("heim".into(), 2), 61002);
        let ends = |client: &Desired| -> Vec<(Option<SocketAddr>, u16)> {
            client.wireguard[0]
                .lanes
                .iter()
                .map(|l| (l.peers[0].set.endpoint, l.peers[0].set.keepalive))
                .collect()
        };
        // No endpoint before the uplinks' programs mark the lane: its
        // first handshake would go unmarked to the lane's own port.
        assert_eq!(ends(&derive(&nat1, &rt)), [(None, 0), (None, 0)]);
        rt.lane_marked.insert(("heim".into(), 1));
        rt.lane_marked.insert(("heim".into(), 2));
        let client = derive(&nat1, &rt);
        let wg1 = &client.wireguard[0];
        assert_eq!(
            ends(&client),
            [
                (Some("10.8.0.1:51825".parse().unwrap()), WG_KEEPALIVE),
                (Some("10.8.0.1:51826".parse().unwrap()), WG_KEEPALIVE)
            ]
        );
        let t = &wg1.lane_tunnels[0];
        assert_eq!(t.server, Some("10.8.0.1:51823".parse().unwrap()));
        assert_eq!(t.wire_ports, [(1, 61001), (2, 61002)].into());
        assert!(t.wire_old.is_empty());
        // Lane 1 took another port on the wire a moment ago: the programs
        // of the uplinks mark it with the new one and still take the
        // server's replies to the old one for it (the server sends there
        // until a packet from the new port reached it). An old port the
        // same as the lane's own is none.
        let mut rerolled = rt.clone();
        rerolled.lane_ports.insert(("heim".into(), 1), 61011);
        rerolled.lane_ports_old.insert(("heim".into(), 1), 61001);
        rerolled.lane_ports_old.insert(("heim".into(), 2), 61002);
        let client = derive(&nat1, &rerolled);
        assert_eq!(
            client.wireguard[0].lane_tunnels[0].wire_old,
            [(1, 61001)].into()
        );
        let net = crate::sys::fake::FakeNet::new();
        net.add_physical("ens19");
        let eth0 = net.add_physical("eth0");
        crate::sys::NetOps::update_link(
            &net,
            eth0,
            &crate::sys::LinkUpdate {
                up: Some(true),
                ..crate::sys::LinkUpdate::default()
            },
        )
        .await
        .unwrap();
        net.add_ipv4("eth0");
        crate::reconcile::reconcile(&net, &client, |_| {})
            .await
            .unwrap();
        let hook = net
            .hook("eth0", crate::sys::tc::Direction::Ingress)
            .and_then(|h| h.lanes)
            .expect("the lanes of the uplink");
        let wires: Vec<(u8, u16, Option<u16>)> = hook.peers[0]
            .lanes
            .iter()
            .map(|w| (w.lane, w.wire, w.old))
            .collect();
        assert_eq!(wires, [(1, 61011, Some(61001)), (2, 61002, None)]);

        // The reconcile at the server: the devices, then the peers on the
        // network's device, then those of the lanes remote by remote (an
        // error of the latter is the lanes' alone).
        let net = crate::sys::fake::FakeNet::new();
        net.add_physical("ens19");
        crate::reconcile::reconcile(&net, &server, |_| {})
            .await
            .unwrap();
        let peers_calls: Vec<String> = net
            .take_calls()
            .into_iter()
            .filter(|c| c.starts_with("set_wg_peers"))
            .collect();
        assert_eq!(
            peers_calls,
            [
                "set_wg_peers wlgx +2 -0",
                "set_wg_peers wlgx1 +1 -0",
                "set_wg_peers wlgx2 +1 -0",
                "set_wg_peers wlgx1 +1 -0",
                "set_wg_peers wlgx2 +1 -0",
            ]
        );
        for (name, port) in [("wlgx1", 51825), ("wlgx2", 51826)] {
            let link = net.link(name).unwrap();
            assert!(link.admin_up && crate::reconcile::is_owned(&link), "{name}");
            let (device, _) = net.state().wireguard[&link.index].clone();
            assert_eq!(device.listen_port, port);
            assert_eq!(device.public_key, Some(wg.public_key));
            assert_eq!(device.peers.len(), 2);
            // The network's address (reverse path filtering lets in what
            // it decrypts), no route.
            assert_eq!(device.addresses, [wg.address].into(), "{name}");
            assert!(device.routes.is_empty(), "{name}");
        }
        let again = crate::reconcile::reconcile(&net, &server, |_| {})
            .await
            .unwrap();
        assert!(again.is_empty(), "{again:?}");
        // Their programs: no lane device redirects what it decrypts (it
        // is taken where it comes in), but under strict reverse path
        // filtering, to the network's device; that steers new flows once
        // lanes are live.
        use crate::sys::tc::Direction;
        let base = net.link("wlgx").unwrap().index;
        for name in ["wlgx1", "wlgx2"] {
            assert!(
                net.hook(name, Direction::Ingress)
                    .is_none_or(|h| h.to_base.is_none()),
                "{name}"
            );
        }
        crate::reconcile::reconcile(&net, &strict, |_| {})
            .await
            .unwrap();
        let lane_addresses = |name: &str| {
            let link = net.link(name).unwrap();
            net.state().wireguard[&link.index].0.addresses.clone()
        };
        for name in ["wlgx1", "wlgx2"] {
            let hook = net.hook(name, Direction::Ingress).unwrap();
            assert_eq!(hook.to_base, Some(base), "{name}");
            assert!(lane_addresses(name).is_empty(), "{name}");
        }
        crate::reconcile::reconcile(&net, &server, |_| {})
            .await
            .unwrap();
        assert_eq!(lane_addresses("wlgx1"), [wg.address].into());
        assert!(
            net.hook("wlgx", Direction::Egress)
                .is_none_or(|h| h.steer.is_none())
        );
        let mut live = runtime(&heim, &["nat1", "nat2"], Some(3));
        live.lanes_live.insert("nat1".into(), [1, 2].into());
        let steering = derive(&heim, &live);
        crate::reconcile::reconcile(&net, &steering, |_| {})
            .await
            .unwrap();
        let steer = net.hook("wlgx", Direction::Egress).unwrap().steer.unwrap();
        assert_eq!(steer.port, wg.inner_port);
        let lane = |name: &str| net.link(name).unwrap().index;
        let nat1 = wg
            .lane_tunnels
            .iter()
            .find(|t| t.peer == "nat1".into())
            .unwrap();
        assert_eq!(steer.peers.len(), 1);
        assert_eq!(steer.peers[0].inner, nat1.inner);
        assert_eq!(
            steer.peers[0].lanes,
            [(1, lane("wlgx1")), (2, lane("wlgx2"))]
        );
        // The lanes stripe the flows (an experiment): the steering stays
        // as it is but for its own stripe (of the flows it pins before the
        // weights, which carry the stripe, are there), the pacer's
        // programs of the tunnels know no lanes (the pacer runs each as
        // one path).
        let pacer_lanes = |net: &crate::sys::fake::FakeNet, d: &Desired| {
            d.wireguard[0]
                .lane_tunnels
                .iter()
                .flat_map(|t| [Direction::Ingress, Direction::Egress].map(|dir| (t, dir)))
                .map(|(t, dir)| net.hook(&t.tunnel, dir).unwrap())
                .map(|h| (h.pacer, h.pacer_lanes.map(|l| l.n)))
                .collect::<Vec<_>>()
        };
        assert_eq!(pacer_lanes(&net, &steering), [(true, Some(3)); 4]);
        let mut striped = live.clone();
        striped.lane_stripe = 2;
        let striped = derive(&heim, &striped);
        assert!(
            striped.wireguard[0]
                .lane_tunnels
                .iter()
                .all(|t| t.stripe == 2)
        );
        crate::reconcile::reconcile(&net, &striped, |_| {})
            .await
            .unwrap();
        assert_eq!(steer.peers[0].stripe, 0);
        let mut want = steer;
        want.peers[0].stripe = 2;
        assert_eq!(
            net.hook("wlgx", Direction::Egress).unwrap().steer,
            Some(want)
        );
        assert_eq!(pacer_lanes(&net, &striped), [(true, None); 4]);
        // Their resequencing (another experiment, on where the daemon
        // turned it on): the striped flows' large packets stamped as they
        // leave; every stamp cleared (and its packet held) on the network's
        // device and on each lane device that hands on what it decrypts
        // itself. Not striped: nothing stamped, still cleared.
        let mut there = crate::reconcile::Actual::observe(&net).await.unwrap();
        let reseq = crate::sys::hook::LaneReseq {
            delay_ns: 10_000_000,
            hold: Some(77),
        };
        there.lane_reseq = Some(reseq);
        let wlgx = net.link("wlgx").unwrap().index;
        let receive = crate::sys::hook::Reseq {
            port: wg.inner_port,
            base: wlgx,
            delay_ns: reseq.delay_ns,
            hold: reseq.hold,
        };
        for (d, stamp) in [(&striped, true), (&steering, false)] {
            let hooks = crate::datapath::hooks(d, &there);
            let out = &hooks[&("wlgx".to_string(), Direction::Egress)];
            assert_eq!(out.steer.as_ref().map(|s| s.stamp), Some(stamp));
            assert_eq!(out.reseq, None);
            let into = |name: &str| {
                hooks
                    .get(&(name.to_string(), Direction::Ingress))
                    .and_then(|h| h.reseq)
            };
            assert_eq!(into("wlgx"), Some(receive));
            for l in &d.wireguard[0].lanes {
                let want = l.local.then_some(receive);
                assert_eq!(into(&l.name), want, "{}", l.name);
            }
            assert!(d.wireguard[0].lanes.iter().any(|l| l.local));
        }
        there.lane_reseq = None;
        let hooks = crate::datapath::hooks(&striped, &there);
        assert!(
            hooks
                .values()
                .all(|h| h.reseq.is_none() && h.steer.as_ref().is_none_or(|s| !s.stamp))
        );
        crate::reconcile::reconcile(&net, &server, |_| {})
            .await
            .unwrap();
        // Two lanes: the third goes, the rest stays as it is but for the
        // pacer's programs of the tunnels, which know the lanes.
        let two = derive(&heim, &runtime(&heim, &["nat1", "nat2"], Some(2)));
        let changes = crate::reconcile::reconcile(&net, &two, |_| {})
            .await
            .unwrap();
        // (And its port leaves the exceptions of connection tracking.)
        assert!(
            changes.iter().all(|c| matches!(
                c,
                crate::reconcile::Change::DeleteLink { name, .. } if name == "wlgx2"
            ) || matches!(c, crate::reconcile::Change::SetLearn { .. })
                || matches!(
                    c,
                    crate::reconcile::Change::SetHook { dev, spec, .. }
                        if dev.starts_with("vx-") && spec.pacer_lanes.is_some_and(|l| l.n == 2)
                )),
            "{changes:?}"
        );
        assert!(net.link("wlgx2").is_none() && net.link("wlgx1").is_some());
        // One lane: none.
        crate::reconcile::reconcile(&net, &plain, |_| {})
            .await
            .unwrap();
        assert!(net.link("wlgx1").is_none());
        assert_eq!(net.state().wireguard.len(), 1);

        // A port another program holds: that lane and those after it fail,
        // the rest is built.
        let net = crate::sys::fake::FakeNet::new();
        net.add_physical("ens19");
        net.take_udp_port(51826);
        let (_, actual) = crate::reconcile::reconcile_seen(&net, &server, |_| {})
            .await
            .unwrap();
        assert_eq!(
            actual.lanes_failed.keys().collect::<Vec<_>>(),
            ["wlgx2"],
            "{:?}",
            actual.lanes_failed
        );
        assert!(net.link("wlgx1").is_some() && net.link("wlgx2").is_none());
        let link = net.link("wlgx").unwrap();
        assert_eq!(net.state().wireguard[&link.index].0.peers.len(), 2);
        // A link of another program with the name of a lane: the same.
        let net = crate::sys::fake::FakeNet::new();
        net.add_physical("ens19");
        net.add_physical("wlgx1");
        let (_, actual) = crate::reconcile::reconcile_seen(&net, &server, |_| {})
            .await
            .unwrap();
        assert_eq!(actual.lanes_failed.keys().collect::<Vec<_>>(), ["wlgx1"]);
        assert!(net.link("wlgx2").is_none());
        let link = net.link("wlgx").unwrap();
        assert_eq!(net.state().wireguard[&link.index].0.peers.len(), 2);
    }

    /// An encrypted client tunnel runs inside WireGuard: a peer without an
    /// endpoint at the server (it learns it from the handshakes), with the
    /// server's and a keepalive at the client, the VXLAN inside on the
    /// inner port between the inner addresses, nothing learned, the
    /// overhead of WireGuard; the reconcile puts the device, its peer and
    /// the /32 route to the peer in place, and brings the tunnel up once
    /// the guard of the inner port is there. Of two peers with one inner
    /// address neither gets a tunnel.
    #[tokio::test]
    async fn an_encrypted_tunnel_runs_inside_wireguard() {
        let cfg = |me: &str| {
            let local = format!("self = \"{me}\"\ntrunk = \"ens19\"\n");
            let Loaded::Configured(mut cfg) = load(NETWORK_CLIENTS, &local).unwrap().loaded else {
                panic!("configured")
            };
            cfg.network
                .set_tunnel_encrypted("heim".into(), "nat1".into(), true);
            cfg
        };
        let runtime = |cfg: &Config, peer: &str| {
            let peer = SiteId::from(peer);
            let mut runtime = keyed(
                cfg,
                &Runtime {
                    pmtu: [(peer, 1500)].into(),
                    conntrack: true,
                    ..Runtime::default()
                },
            );
            runtime.wg_private = Some(WgSecret::from_bytes([1; 32]));
            runtime.wg_keys.insert(peer, [2; 32]);
            runtime.wg_psks.insert(peer, WgSecret::from_bytes([3; 32]));
            runtime
        };
        let inner = |site: &str| topology::inner_address(&SiteId::from(site));
        let server = super::derive(&cfg("heim"), &runtime(&cfg("heim"), "nat1"));
        let [wg] = server.wireguard.as_slice() else {
            panic!("{:?}", server.wireguard)
        };
        assert_eq!(
            (wg.name.as_str(), wg.listen_port, wg.inner_port, wg.mtu),
            ("wlgx", 51823, 51824, 1554)
        );
        assert_eq!(wg.address, inner("heim"));
        let peer = &wg.peer("nat1".into()).unwrap().set;
        assert_eq!((peer.endpoint, peer.keepalive), (None, 0));
        assert_eq!((peer.public_key, peer.inner), ([2; 32], inner("nat1")));
        assert!(!format!("{wg:?}").contains("1, 1, 1"), "no private key");
        let nat = &server.tunnels[0];
        assert!(nat.enabled, "{:?}", nat.down_reason);
        assert_eq!(nat.params.port, 51824);
        assert_eq!(nat.params.source_port, None);
        assert_eq!(nat.params.local, Some(IpAddr::V4(inner("heim"))));
        assert_eq!(
            nat.remote,
            Some(SocketAddr::new(IpAddr::V4(inner("nat1")), 51824))
        );
        assert!(!nat.udp_csum);
        assert_eq!(nat.encap.overhead(), 129);
        assert!(server.learn.rules.is_empty() && server.learn.fixed.is_empty());
        assert_eq!(
            server.learn.guards,
            [Guard {
                port: 51824,
                dev: "wlgx".into(),
                lanes: Vec::new(),
            }]
            .into()
        );
        // The WireGuard port and the inner port skip connection tracking
        // with the tunnel port.
        assert_eq!(server.learn.notrack, [51822, 51823, 51824].into());
        assert!(server.learn.notrack6.is_empty());
        // A path of 1500: what WireGuard encrypts takes 1440 bytes, no
        // padding.
        assert!(server.mss.iter().any(|m| m.mss == 1440 - 54 - 40));
        // The client knows where its server is and keeps its NAT open.
        let client = super::derive(&cfg("nat1"), &runtime(&cfg("nat1"), "heim"));
        let up = &client.wireguard[0].peer("heim".into()).unwrap().set;
        assert_eq!(
            up.endpoint,
            Some(SocketAddr::from(SocketAddrV4::new(
                Ipv4Addr::new(10, 8, 0, 1),
                51823
            )))
        );
        assert_eq!(up.keepalive, WG_KEEPALIVE);
        // Reached at a router in front of its server (`local.toml`):
        // WireGuard goes there, on the server's own port.
        let mut behind = cfg("nat1");
        behind
            .local
            .set_tunnel_address("heim".into(), Some(Ipv4Addr::new(198, 51, 100, 3).into()));
        let there = super::derive(&behind, &runtime(&behind, "heim"));
        let up = &there.wireguard[0].peer("heim".into()).unwrap().set;
        assert_eq!(up.endpoint, Some("198.51.100.3:51823".parse().unwrap()));
        // Without the key of the peer: down, no peer.
        let mut keyless = runtime(&cfg("nat1"), "heim");
        keyless.wg_keys.clear();
        let waiting = super::derive(&cfg("nat1"), &keyless);
        assert!(waiting.wireguard[0].peers.is_empty());
        assert!(
            waiting.tunnels[0]
                .down_reason
                .as_deref()
                .is_some_and(|r| r.contains("WireGuard key")),
            "{:?}",
            waiting.tunnels[0].down_reason
        );
        // In the kernel (a fake): the device with its key, port, peer,
        // address and route, the tunnel inside it up.
        let net = crate::sys::fake::FakeNet::new();
        net.add_physical("ens19");
        crate::reconcile::reconcile(&net, &server, |_| {})
            .await
            .unwrap();
        let link = net.link("wlgx").unwrap();
        assert!(link.admin_up && crate::reconcile::is_owned(&link));
        let device = net.state().wireguard[&link.index].0.clone();
        assert_eq!(device.listen_port, 51823);
        assert_eq!(device.public_key, Some(wg.public_key));
        assert_eq!(device.peers.len(), 1);
        assert_eq!(device.addresses, [inner("heim")].into());
        assert_eq!(device.routes, [(inner("nat1"), None)].into());
        assert!(net.link(&nat.name).unwrap().admin_up);
        // Applied again: nothing to do.
        let again = crate::reconcile::reconcile(&net, &server, |_| {})
            .await
            .unwrap();
        assert!(again.is_empty(), "{again:?}");
        // Two clients whose inner addresses meet (found by a search).
        let both = |name: &str| {
            format!(
                "\n[site.{name}]\naddress = \"10.8.0.{}\"\nserver = \"heim\"\nencrypted = true\n",
                name.len() + 30
            )
        };
        let network = format!("{NETWORK_CLIENTS}{}{}", both("site7099"), both("site11261"));
        let local = "self = \"heim\"\ntrunk = \"ens19\"\n";
        let Loaded::Configured(crowded) = load(&network, local).unwrap().loaded else {
            panic!("configured")
        };
        assert_eq!(inner("site7099"), inner("site11261"));
        let d = super::derive(&crowded, &runtime(&crowded, "nat1"));
        // Neither of the two: which one would win is up to whoever chose
        // the identity.
        for (peer, other) in [("site7099", "site11261"), ("site11261", "site7099")] {
            let why = &d.unbuilt[&SiteId::from(peer)];
            assert!(
                why.starts_with(&format!(
                    "its inner address {} is that of site \"{other}\" too",
                    inner("site7099")
                )),
                "{why}"
            );
        }
        assert_eq!(d.tunnels.len(), 1, "nat1 only");
    }

    #[test]
    fn two_peers_with_one_wireguard_key_get_neither_tunnel() {
        let network = format!(
            "{NETWORK_CLIENTS}\n[site.nat2]\naddress = \"10.8.0.31\"\nserver = \"heim\"\nencrypted = true\n"
        );
        let local = "self = \"heim\"\ntrunk = \"ens19\"\n";
        let Loaded::Configured(mut cfg) = load(&network, local).unwrap().loaded else {
            panic!("configured")
        };
        cfg.network
            .set_tunnel_encrypted("heim".into(), "nat1".into(), true);
        let mut runtime = keyed(&cfg, &Runtime::default());
        let own = WgSecret::from_bytes([1; 32]);
        runtime.wg_private = Some(own.clone());
        for peer in ["nat1", "nat2"] {
            runtime.wg_keys.insert(peer.into(), [2; 32]);
            runtime
                .wg_psks
                .insert(peer.into(), WgSecret::from_bytes([3; 32]));
        }
        let d = super::derive(&cfg, &runtime);
        assert!(d.tunnels.is_empty(), "{:?}", d.tunnels);
        let why = &d.unbuilt[&SiteId::from("nat2")];
        assert!(why.contains("WireGuard key of site \"nat1\""), "{why}");
        // The key of this box: only that peer goes without a tunnel.
        runtime.wg_keys.insert("nat1".into(), [4; 32]);
        runtime.wg_keys.insert("nat2".into(), own.public_key());
        let d = super::derive(&cfg, &runtime);
        let built: Vec<&str> = d.tunnels.iter().map(|t| t.peer_name.as_str()).collect();
        assert_eq!(built, ["nat1"]);
        let why = &d.unbuilt[&SiteId::from("nat2")];
        assert!(why.contains("WireGuard key of this box"), "{why}");
    }

    #[test]
    fn a_tunnel_between_servers_set_to_nat_is_one_flow() {
        let mut cfg = config("heim");
        cfg.local.set_tunnel_pin("buero".into(), TunnelPin::Nat);
        let d = derive(&cfg, &Runtime::default());
        let find = |peer: &str| d.tunnels.iter().find(|t| t.peer_name == peer).unwrap();
        // From the tunnel port, to the address of the peer: nothing to
        // learn, the program of the tunnel keeps the source port.
        let buero = find("buero");
        assert_eq!(buero.params.source_port, Some(51822));
        assert_eq!(
            buero.remote,
            Some(SocketAddr::from(SocketAddrV4::new(
                Ipv4Addr::new(10, 8, 0, 2),
                51822
            )))
        );
        assert!(buero.enabled);
        assert_eq!(
            d.learn.fixed,
            [FixedRule {
                port: 51822,
                vni: buero.params.vni
            }]
            .into()
        );
        assert!(d.learn.rules.is_empty());
        // The others stay direct.
        assert_eq!(find("haus2").params.source_port, None);
        // `auto` again: direct, no entry left.
        cfg.local.set_tunnel_pin("buero".into(), TunnelPin::Auto);
        assert!(cfg.local.tunnel_modes.is_empty());
        let d = derive(&cfg, &Runtime::default());
        assert!(d.tunnels.iter().all(|t| t.params.source_port.is_none()));
        assert!(d.learn.fixed.is_empty());
    }

    #[test]
    fn two_tunnels_with_the_same_vni_are_neither_built() {
        let mut runtime = Runtime::default();
        runtime.vnis.insert("buero".into(), 77);
        runtime.vnis.insert("haus2".into(), 77);
        let d = derive(&config("heim"), &runtime);
        assert_eq!(
            d.tunnels
                .iter()
                .map(|t| t.peer_name.as_str())
                .collect::<Vec<_>>(),
            ["haus3"]
        );
        for (peer, other) in [("buero", "haus2"), ("haus2", "buero")] {
            let why = &d.unbuilt[&peer.into()];
            assert!(
                why.contains(&format!("same VNI 77 as the one to \"{other}\"")),
                "{why}"
            );
        }
    }

    #[test]
    fn a_tunnel_carries_the_vlans_both_sites_take_part_in() {
        let heim = derive(&config("heim"), &Runtime::default());
        let vids = |d: &Desired, port: &str| -> Vec<u16> {
            d.tunnels
                .iter()
                .find(|t| t.name == port)
                .map(|t| t.vlans.keys().copied().collect())
                .unwrap_or_default()
        };
        assert_eq!(vids(&heim, "vx-buero").len(), 41);
        assert_eq!(vids(&heim, "vx-haus2"), vec![20, 30]);
        let haus2 = derive(&config("haus2"), &Runtime::default());
        assert_eq!(
            haus2.trunk().vlans.keys().copied().collect::<Vec<_>>(),
            vec![20, 30]
        );
        assert_eq!(vids(&haus2, "vx-heim"), vec![20, 30]);
    }

    #[test]
    fn offline_sites_have_their_tunnels_down() {
        let network = NETWORK.replace(
            "name = \"buero\"\naddress = \"10.8.0.2\"\n",
            "name = \"buero\"\naddress = \"10.8.0.2\"\nonline = false\n",
        );
        let at = |site: &str| {
            let local = format!("self = \"{site}\"\ntrunk = \"ens19\"\n");
            let Loaded::Configured(cfg) = load(&network, &local).unwrap().loaded else {
                panic!("configured");
            };
            derive(&cfg, &Runtime::default())
                .tunnels
                .iter()
                .map(|t| (t.name.clone(), t.enabled))
                .collect::<Vec<_>>()
        };
        // At heim only the tunnel to buero is down; at buero all are.
        assert_eq!(
            at("heim"),
            vec![
                ("vx-buero".to_string(), false),
                ("vx-haus2".to_string(), true),
                ("vx-haus3".to_string(), true),
            ]
        );
        assert!(at("buero").iter().all(|(_, enabled)| !enabled));
    }

    #[test]
    fn native_vlan_is_untagged_on_the_trunk_and_tagged_in_tunnels() {
        // All VLANs: VLAN 1 (native) is untagged on the trunk; haus3 maps its
        // untagged traffic to VLAN 20, so the native VLAN does not reach it.
        let network = NETWORK.replace("vlans = \"10-50\"", "vlans = \"all\"");
        let local = "self = \"heim\"\ntrunk = \"ens19\"\n";
        let Loaded::Configured(cfg) = load(&network, local).unwrap().loaded else {
            panic!("configured");
        };
        let d = derive(&cfg, &Runtime::default());
        assert_eq!(d.trunk().vlans.get(&1), Some(&VlanFlags::NATIVE));
        assert_eq!(d.trunk().vlans.get(&4094), Some(&VlanFlags::TAGGED));
        assert_eq!(d.trunk().vlans.len(), 4094);
        let tunnel = |name: &str| {
            d.tunnels
                .iter()
                .find(|t| t.name == name)
                .map(|t| t.vlans.clone())
                .unwrap_or_default()
        };
        assert_eq!(tunnel("vx-buero").get(&1), Some(&VlanFlags::TAGGED));
        assert_eq!(tunnel("vx-buero").len(), 4094);
        assert_eq!(tunnel("vx-haus3").get(&1), None, "haus3 maps native to 20");
        assert_eq!(tunnel("vx-haus3").len(), 4093);

        let local = "self = \"haus3\"\ntrunk = \"ens19\"\n";
        let Loaded::Configured(cfg) = load(&network, local).unwrap().loaded else {
            panic!("configured");
        };
        let d = derive(&cfg, &Runtime::default());
        assert_eq!(d.trunk().vlans.get(&1), None);
        assert_eq!(d.trunk().vlans.get(&20), Some(&VlanFlags::NATIVE));
    }

    #[test]
    fn native_mapping_and_translation_shape_the_trunk() {
        let d = derive(&config("haus3"), &Runtime::default());
        assert_eq!(d.trunk().vlans.get(&20), Some(&VlanFlags::NATIVE));
        assert_eq!(d.trunk().vlans.get(&30), Some(&VlanFlags::TAGGED));
        assert!(!d.trunk().vlans.contains_key(&130));
        assert_eq!(d.tunnels.len(), 3);
        assert!(d.tunnels.iter().all(|t| t.isolated));
    }

    #[test]
    fn translation_rules_for_haus3() {
        let d = derive(&config("haus3"), &Runtime::default());
        let rules: Vec<String> = d.trunk().tc.iter().map(TcRule::cookie).collect();
        // Native is 20 there: tagged 20 from the trunk is dropped too.
        assert_eq!(
            rules,
            vec!["wl:i20x", "wl:i30x", "wl:i130>30", "wl:e30>130"]
        );
        assert!(
            derive(&config("heim"), &Runtime::default())
                .trunk()
                .tc
                .is_empty()
        );
    }

    #[test]
    fn a_mapped_vlan_whose_dhcp_replies_went_missing_asks_for_broadcast() {
        let d = derive(&config("haus3"), &Runtime::default());
        assert_eq!(
            dropped_mappings(&d.trunk().tc),
            [
                Mapped {
                    shared: 20,
                    local: None
                },
                Mapped {
                    shared: 30,
                    local: Some(130)
                }
            ]
        );
        assert!(d.dhcp.is_empty());
        let runtime = Runtime {
            dhcp_broadcast: BTreeSet::from([("ens19".to_string(), 30), ("ens20".to_string(), 20)]),
            ..Runtime::default()
        };
        let d = derive(&config("haus3"), &runtime);
        assert_eq!(
            d.dhcp,
            BTreeSet::from([DhcpRule {
                port: "ens19".into(),
                vid: 30
            }])
        );
    }

    #[test]
    fn chained_translations_keep_targets_on_the_trunk() {
        // 130 -> 30 and 30 -> 40 at the same site: local 30 is translated, but
        // shared 30 is still needed as target of local 130.
        let network = NETWORK.replace("local = \"native\"\nshared = 20", "local = 30\nshared = 40");
        let local = "self = \"haus3\"\ntrunk = \"ens19\"\n";
        let Loaded::Configured(cfg) = load(&network, local).unwrap().loaded else {
            panic!("configured");
        };
        let d = derive(&cfg, &Runtime::default());
        assert_eq!(d.trunk().vlans.get(&30), Some(&VlanFlags::TAGGED));
        assert_eq!(d.trunk().vlans.get(&40), Some(&VlanFlags::TAGGED));
        let rules: Vec<String> = d.trunk().tc.iter().map(TcRule::cookie).collect();
        assert_eq!(
            rules,
            vec![
                "wl:i30>40",
                "wl:i40x",
                "wl:i130>30",
                "wl:e30>130",
                "wl:e40>30"
            ]
        );
    }

    #[test]
    fn translated_local_inside_shared_range_is_removed_from_trunk() {
        let network = NETWORK.replace("local = 130", "local = 15");
        let local = "self = \"haus3\"\ntrunk = \"ens19\"\n";
        let Loaded::Configured(cfg) = load(&network, local).unwrap().loaded else {
            panic!("configured");
        };
        let d = derive(&cfg, &Runtime::default());
        assert!(!d.trunk().vlans.contains_key(&15));
        assert_eq!(d.trunk().vlans.get(&30), Some(&VlanFlags::TAGGED));
    }

    #[test]
    fn tunnels_over_ipv6_send_from_the_site_address() {
        let network = NETWORK
            .replace("\"10.8.0.1\"", "\"2001:db8::1\"")
            .replace("\"10.8.0.2\"", "\"2001:db8::2\"")
            .replace("\"10.8.0.11\"", "\"2001:db8::11\"")
            .replace("\"10.8.0.12\"", "\"2001:db8::12\"");
        let local = "self = \"heim\"\ntrunk = \"ens19\"\n";
        let Loaded::Configured(mut cfg) = load(&network, local).unwrap().loaded else {
            panic!("configured");
        };
        cfg.local.skip_conntrack = ConntrackSkip::All;
        let mut runtime = Runtime {
            conntrack: true,
            ..Runtime::default()
        };
        runtime.pmtu.insert("buero".into(), 1400);
        let d = derive(&cfg, &runtime);
        let me: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
        let buero = d.tunnels.iter().find(|t| t.peer_name == "buero").unwrap();
        assert_eq!(buero.params.local, Some(me.into()));
        assert_eq!(buero.remote, Some("[2001:db8::2]:51822".parse().unwrap()));
        // The outer header takes 20 bytes more than over IPv4.
        assert!(
            d.mss
                .iter()
                .any(|r| r.comment() == "wl mss oif vx-buero ip 1286"),
            "{:?}",
            d.mss
        );
        // A path smaller than a full frame: split inside (no router
        // fragments IPv6), also with `fragments = "auto"`.
        assert_eq!(d.frag.get("vx-buero"), Some(&1326));
        assert_eq!(
            d.frag.get("vx-haus2"),
            Some(&1426),
            "not measured: as large as an interface of 1500"
        );
        // Connection tracking and the plain tunnels' port: the table ip6.
        assert!(!d.learn.has_v4());
        assert_eq!(d.learn.notrack6, [51822].into());
        assert_eq!(d.learn.shield.plain6, [51822].into());
        assert_eq!(d.learn.notrack_out6, [51822].into());
        // An IPv4 peer in it (an invalid file): no tunnel.
        let mut mixed = cfg.clone();
        mixed.network.sites[1].address = Ipv4Addr::new(10, 8, 0, 2).into();
        let d = derive(&mixed, &runtime);
        assert!(d.tunnels.iter().all(|t| t.peer_name != "buero"));
        assert!(d.unbuilt.values().any(|why| why.contains("one family")));
    }

    #[test]
    fn a_client_whose_ipv6_address_is_gone_sends_from_the_one_it_has() {
        let own: std::net::Ipv6Addr = "2001:db8:66::11".parse().unwrap();
        let now: std::net::Ipv6Addr = "2001:db8:77::11".parse().unwrap();
        let server = crate::config::Site::new("hq", "2001:db8::1".parse::<IpAddr>().unwrap());
        let client = crate::config::Site {
            uplink: Some(server.id),
            ..crate::config::Site::new("lab", own)
        };
        // The box has its address: nothing else.
        assert_eq!(fallback_source(&client, true, Some(now)), None);
        // Gone: the one it has towards its server.
        assert_eq!(fallback_source(&client, false, Some(now)), Some(now));
        // None found, or the same: none.
        assert_eq!(fallback_source(&client, false, None), None);
        assert_eq!(fallback_source(&client, false, Some(own)), None);
        // A server keeps its address (the others send there).
        assert_eq!(fallback_source(&server, false, Some(now)), None);
        // Over IPv4 the address of a client may be its NAT's anyway.
        let v4 = crate::config::Site {
            uplink: Some(server.id),
            ..crate::config::Site::new("old", Ipv4Addr::new(10, 0, 0, 5))
        };
        assert_eq!(fallback_source(&v4, false, Some(now)), None);

        // Its tunnel sends from there.
        let mut network = crate::config::Network::new(crate::config::VlanSet::from_range(10, 20));
        network.sites.push(server.clone());
        network.sites.push(client.clone());
        let cfg = Config {
            network,
            local: crate::config::Local {
                self_id: Some(client.id),
                trunk: vec!["ens19".into()],
                ..crate::config::Local::default()
            },
        };
        let up = |runtime: &Runtime| {
            derive(&cfg, runtime)
                .tunnels
                .iter()
                .find(|t| t.peer == server.id)
                .map(|t| t.params.local)
        };
        assert_eq!(up(&Runtime::default()), Some(Some(own.into())));
        let moved = Runtime {
            source6: Some(now),
            ..Runtime::default()
        };
        assert_eq!(up(&moved), Some(Some(now.into())));
    }

    #[test]
    fn mss_from_measurements_with_minimum_fallback() {
        let mut runtime = Runtime::default();
        assert!(derive(&config("heim"), &runtime).mss.is_empty());
        runtime.pmtu.insert("buero".into(), 1400);
        let d = derive(&config("heim"), &runtime);
        let rules: Vec<String> = d.mss.iter().map(MssRule::comment).collect();
        assert_eq!(
            rules,
            vec![
                "wl mss iif vx-buero ip 1306",
                "wl mss iif vx-buero ip6 1286",
                "wl mss oif vx-buero ip 1306",
                "wl mss oif vx-buero ip6 1286",
                "wl mss iif vx-haus2 ip 1306",
                "wl mss iif vx-haus2 ip6 1286",
                "wl mss oif vx-haus2 ip 1306",
                "wl mss oif vx-haus2 ip6 1286",
                "wl mss iif vx-haus3 ip 1306",
                "wl mss iif vx-haus3 ip6 1286",
                "wl mss oif vx-haus3 ip 1306",
                "wl mss oif vx-haus3 ip6 1286",
            ]
        );
        runtime.pmtu.insert("haus2".into(), 1500);
        let d = derive(&config("heim"), &runtime);
        assert!(
            d.mss
                .iter()
                .any(|r| r.comment() == "wl mss oif vx-haus2 ip 1406")
        );
        assert!(
            d.mss
                .iter()
                .any(|r| r.comment() == "wl mss oif vx-buero ip 1306")
        );
    }

    #[test]
    fn a_local_budget_is_not_a_measurement_for_the_preliminary_mss() {
        let cfg = config("heim");
        let mut runtime = Runtime::default();
        let peer = SiteId::provisional("haus2");
        runtime.provisional_pmtu.insert(peer);
        runtime.pmtu.insert(peer, 1480);
        runtime.pmtu.insert("buero".into(), 1400);
        runtime.underlay_mtu.insert("haus3".into(), 1500);
        let clamp = |runtime: &Runtime, port: &str| {
            derive(&cfg, runtime)
                .mss
                .iter()
                .find(|r| r.port == port && !r.ipv6)
                .map(|r| r.mss)
        };
        assert_eq!(clamp(&runtime, "vx-haus2"), Some(1306));
        runtime.pmtu.insert(peer, 1320);
        assert_eq!(clamp(&runtime, "vx-haus2"), Some(1226));
        // A low provisional limit belongs to that tunnel alone.
        assert_eq!(clamp(&runtime, "vx-haus3"), Some(1306));
        runtime.provisional_pmtu.remove(&peer);
        assert_eq!(clamp(&runtime, "vx-haus3"), Some(1226));
        assert_eq!(clamp(&runtime, "vx-buero"), Some(1306));
    }

    #[test]
    fn the_interface_towards_a_peer_gives_an_mss_before_it_is_measured() {
        let mut runtime = Runtime::default();
        // The tunnel to buero leaves over a VPN with MTU 1420.
        runtime.underlay_mtu.insert("buero".into(), 1420);
        let d = derive(&config("heim"), &runtime);
        let buero: Vec<String> = d
            .mss
            .iter()
            .filter(|r| r.port == "vx-buero")
            .map(MssRule::comment)
            .collect();
        assert!(
            buero.contains(&"wl mss oif vx-buero ip 1326".to_string()),
            "{buero:?}"
        );
        // Measured, the measurement counts; others take the smaller value.
        runtime.pmtu.insert("buero".into(), 1400);
        runtime.underlay_mtu.insert("haus2".into(), 1500);
        let d = derive(&config("heim"), &runtime);
        let has = |c: &str| d.mss.iter().any(|r| r.comment() == c);
        assert!(has("wl mss oif vx-buero ip 1306"));
        assert!(
            has("wl mss oif vx-haus2 ip 1306"),
            "min(measured 1318, 1418)"
        );
    }

    #[test]
    fn fixed_mss_overrides_measurements() {
        let network = NETWORK.replace("# mss = 1300", "mss = 1300");
        let local = "self = \"heim\"\ntrunk = \"ens19\"\n";
        let Loaded::Configured(cfg) = load(&network, local).unwrap().loaded else {
            panic!("configured");
        };
        let mut runtime = Runtime::default();
        runtime.pmtu.insert("buero".into(), 1400);
        let d = derive(&cfg, &runtime);
        assert_eq!(d.mss.len(), 12);
        assert!(
            d.mss
                .iter()
                .all(|r| r.mss == if r.ipv6 { 1280 } else { 1300 })
        );
    }

    #[test]
    fn blocked_tunnels_are_disabled() {
        let runtime = Runtime {
            blocked: BTreeSet::from(["vx-haus2".to_string()]),
            ..Runtime::default()
        };
        let d = derive(&config("heim"), &runtime);
        let enabled: Vec<_> = d
            .tunnels
            .iter()
            .map(|t| (t.name.as_str(), t.enabled))
            .collect();
        assert_eq!(
            enabled,
            vec![("vx-buero", true), ("vx-haus2", false), ("vx-haus3", true)]
        );
    }

    #[test]
    fn bridges_of_further_trunks() {
        let bridge_for = |trunk, default_trunk| bridge_for(trunk, default_trunk, "br0");
        assert_eq!(bridge_for("ens19", "ens19"), "br0");
        assert_eq!(bridge_for("ens20", "ens19"), "wl-ens20");
        assert_eq!(bridge_for("enp0s31f6", "ens19"), "wl-enp0s31f6");
        let long = bridge_for("enp0s31f6.1000", "ens19");
        assert!(long.starts_with("wl-") && long.len() <= 15, "{long}");
        assert_eq!(long, bridge_for("enp0s31f6.1000", "ens19"), "stable");
        assert_ne!(long, bridge_for("enp0s31f6.1001", "ens19"));
    }

    #[test]
    fn a_tunnel_with_its_own_trunk_gets_its_own_bridge() {
        let local = "self = \"heim\"\ntrunk = \"ens19\"\n\n[tunnels.haus2]\ntrunk = \"ens20\"\n[tunnels.haus3]\ntrunk = \"ens19\"\n";
        let cfg = match load(NETWORK, local).unwrap().loaded {
            Loaded::Configured(cfg) => cfg,
            Loaded::Unconfigured { .. } => panic!("configured"),
        };
        let d = derive(&cfg, &Runtime::default());
        assert_eq!(
            d.trunks
                .iter()
                .map(|t| (t.name.as_str(), t.bridge.as_str()))
                .collect::<Vec<_>>(),
            [("ens19", "br0"), ("ens20", "wl-ens20")]
        );
        assert_eq!(d.trunks[0].vlans, d.trunks[1].vlans);
        for t in &d.tunnels {
            let expected = if t.peer_name == "haus2" {
                "wl-ens20"
            } else {
                "br0"
            };
            assert_eq!(t.bridge, expected, "{}", t.peer);
        }
    }

    #[test]
    fn the_ports_of_clients_are_not_isolated() {
        let network = NETWORK.replace(
            "name = \"haus2\"\n",
            "name = \"haus2\"\nuplink = \"heim\"\n",
        );
        let cfg = match load(&network, "self = \"heim\"\ntrunk = \"ens19\"\n")
            .unwrap()
            .loaded
        {
            Loaded::Configured(cfg) => cfg,
            Loaded::Unconfigured { .. } => panic!("configured"),
        };
        let d = derive(&cfg, &Runtime::default());
        let haus2 = d.tunnels.iter().find(|t| t.peer_name == "haus2").unwrap();
        assert!(!haus2.isolated, "a client of heim");
        assert!(
            d.tunnels
                .iter()
                .filter(|t| t.peer_name != "haus2")
                .all(|t| t.isolated)
        );
        // haus2 has only its tunnel to heim.
        let cfg2 = match load(&network, "self = \"haus2\"\ntrunk = \"ens19\"\n")
            .unwrap()
            .loaded
        {
            Loaded::Configured(cfg) => cfg,
            Loaded::Unconfigured { .. } => panic!("configured"),
        };
        let d2 = derive(&cfg2, &Runtime::default());
        assert_eq!(
            d2.tunnels
                .iter()
                .map(|t| t.peer_name.as_str())
                .collect::<Vec<_>>(),
            ["heim"]
        );
    }

    #[test]
    fn own_vlans_go_to_the_trunk_and_down_but_never_up() {
        // heim: server; buero: client of heim (VLANs 20, own 60);
        // haus2: client of buero.
        let network = NETWORK
            .replace(
                "name = \"buero\"\naddress = \"10.8.0.2\"\n",
                "name = \"buero\"\naddress = \"10.8.0.2\"\nvlans = \"20\"\nown_vlans = \"60\"\nuplink = \"heim\"\n",
            )
            .replace(
                "name = \"haus2\"\naddress = \"10.8.0.11\"\n",
                "name = \"haus2\"\naddress = \"10.8.0.11\"\nuplink = \"buero\"\n",
            )
            .replace("vlans = \"20,30\"", "vlans = \"20,60\"");
        let derive_for = |me: &str| {
            let local = format!("self = \"{me}\"\ntrunk = \"ens19\"\n");
            match load(&network, &local).unwrap().loaded {
                Loaded::Configured(cfg) => derive(&cfg, &Runtime::default()),
                Loaded::Unconfigured { .. } => panic!("configured"),
            }
        };
        let vids = |d: &Desired, peer: &str| -> Vec<u16> {
            d.tunnels
                .iter()
                .find(|t| t.peer_name == peer)
                .unwrap()
                .vlans
                .keys()
                .copied()
                .collect()
        };
        let buero = derive_for("buero");
        assert_eq!(
            buero.trunk().vlans.keys().copied().collect::<Vec<_>>(),
            [20, 60],
            "own VLANs on the trunk"
        );
        assert_eq!(vids(&buero, "heim"), [20], "never up to the server");
        assert_eq!(vids(&buero, "haus2"), [20, 60], "down to its client");
        let heim = derive_for("heim");
        assert_eq!(vids(&heim, "buero"), [20], "the server agrees");
        let haus2 = derive_for("haus2");
        assert_eq!(vids(&haus2, "buero"), [20, 60], "the client agrees");
    }
}
