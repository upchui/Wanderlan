//! Access to the kernel, abstracted behind traits.
//!
//! [`NetOps`] covers links, the bridge, bridge port settings and bridge VLANs.
//! [`netlink::Netlink`] implements it with rtnetlink, [`fake::FakeNet`] with an
//! in-memory model of the kernel so that the reconciliation logic can be
//! tested without root privileges.

pub mod bpf;
pub mod breakout;
pub mod breakout_hook;
pub mod bundle;
pub mod caps;
pub mod clsact;
pub mod compress;
pub mod ctable;
pub mod detour;
pub mod dhcp;
pub mod ecn;
pub mod fake;
pub mod flowhash;
pub mod frag;
pub mod fwcheck;
pub mod fwcheck_hook;
pub mod headers;
pub mod hold_dev;
pub mod hook;
pub mod hookgen;
mod inner;
pub mod lanes;
pub mod learn;
pub mod limit;
pub mod linux;
pub mod mptcp_sysctl;
pub mod mss;
pub mod nat;
pub mod neigh;
pub mod netlink;
mod netlink_box;
mod netlink_breakout;
mod netlink_group;
pub mod netlink_mptcp;
mod netlink_observe;
mod netlink_relay;
mod netlink_shape;
mod netlink_tc;
mod netlink_wg;
pub mod nfqueue;
pub mod nft;
pub mod nft_ip;
pub mod nft_watch;
pub mod observe;
pub mod pace;
pub mod pacer;
pub mod pacer_fq;
pub mod pause;
pub mod prio;
pub mod record;
pub mod rehash;
pub mod relay_hook;
pub mod relay_net;
pub mod resume;
pub mod shape;
pub mod sock_guard;
pub mod spantree;
pub mod speed;
pub mod split;
pub mod storm;
pub mod switch_check;
pub mod tc;
pub mod tcx;
pub mod vlan;
pub mod win;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// Error from a system call, with a description of what was attempted.
#[derive(Debug, thiserror::Error)]
#[error("{op}: {source}")]
pub struct SysError {
    /// What was attempted, e.g. "create VXLAN interface vx-heim".
    pub op: String,
    /// The underlying error.
    #[source]
    pub source: Box<dyn std::error::Error + Send + Sync>,
}

impl SysError {
    /// True if the kernel refused to create something because it is there
    /// already (`EEXIST`).
    pub fn already_there(&self) -> bool {
        matches!(
            self.source.downcast_ref::<rtnetlink::Error>(),
            Some(rtnetlink::Error::NetlinkError(msg)) if msg.code.map(|c| -c.get()) == Some(17)
        )
    }

    /// Wraps an error with a description of the operation.
    pub fn new(
        op: impl Into<String>,
        source: impl Into<Box<dyn std::error::Error + Send + Sync>>,
    ) -> Self {
        Self {
            op: op.into(),
            source: source.into(),
        }
    }
}

/// Result type of system operations.
pub type SysResult<T> = Result<T, SysError>;

/// The sysctls below `net.bridge` with which the bridge hands the IP frames
/// it gets untagged to netfilter, those that are 1 (`br_netfilter` is loaded,
/// e.g. by Docker; empty without it).
pub fn bridge_netfilter() -> Vec<&'static str> {
    ["bridge-nf-call-iptables", "bridge-nf-call-ip6tables"]
        .into_iter()
        .filter(|name| {
            std::fs::read_to_string(format!("/proc/sys/net/bridge/{name}"))
                .is_ok_and(|v| v.trim() == "1")
        })
        .collect()
}

/// Bridge options managed by wanderlan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BridgeOptions {
    /// `vlan_filtering`.
    pub vlan_filtering: bool,
    /// Kernel STP on or off.
    pub stp: bool,
    /// `vlan_default_pvid`; 0 means ports get no VLAN automatically.
    pub default_pvid: u16,
    /// Whether bridged traffic passes iptables/ip6tables/arptables
    /// (only relevant if `br_netfilter` is loaded).
    pub nf_call: bool,
    /// Traffic counters per VLAN and port (`vlan_stats_enabled` and
    /// `vlan_stats_per_port`). The kernel sets the per-port part only while
    /// no port has VLANs, so in practice only when the bridge is created.
    pub vlan_stats: bool,
}

/// Parameters of a VXLAN tunnel interface (one per peer site). A tunnel
/// over IPv4 sends from any address of this box (the kernel picks it per
/// packet); where it sends to is its default FDB entry, see
/// [`NetOps::set_tunnel_remote`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VxlanParams {
    /// VXLAN network identifier (24 bits), derived from the identities of
    /// both sites: the kernel drops frames of a box with another one.
    pub vni: u32,
    /// The UDP port the tunnel receives on (and sends to by default).
    pub port: u16,
    /// A fixed source port, so that a NAT keeps one mapping for the tunnel;
    /// `None`: one per flow (spreads the load over the receive queues).
    pub source_port: Option<u16>,
    /// The tunnel sends from this address: over IPv6 the site's own (not a
    /// temporary address the kernel might pick, which a stateful firewall
    /// of the peer would not know), inside WireGuard its inner address
    /// (IPv4); `None`: over IPv4 from any address. The kernel fixes the
    /// family of a VXLAN interface when it makes it: a change makes the
    /// tunnel anew.
    pub local: Option<IpAddr>,
}

impl VxlanParams {
    /// The family of its packets.
    pub fn family(&self) -> crate::mtu::Family {
        if self.local.is_some_and(|a| a.is_ipv6()) {
            crate::mtu::Family::V6
        } else {
            crate::mtu::Family::V4
        }
    }
}

/// Where the VXLAN interfaces send to, by index: each address with its
/// port, `None` where it is the interface's own (the kernel leaves it out
/// then).
pub type TunnelRemotes = BTreeMap<u32, Vec<(IpAddr, Option<u16>)>>;

/// A public key of WireGuard (X25519).
pub type WgKey = [u8; crate::identity::KEY_LEN];

/// Where a WireGuard peer was set to send to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndpointSet {
    pub at: SocketAddr,
    /// When.
    pub since: std::time::Instant,
    /// Where it was set to before, where that was elsewhere.
    pub before: Option<SocketAddr>,
}

impl EndpointSet {
    /// A peer that was set to `last` is set to `at`, at `since`.
    #[must_use]
    pub fn next(last: Option<&Self>, at: SocketAddr, since: std::time::Instant) -> Self {
        Self {
            at,
            since,
            before: last.map(|l| l.at).filter(|l| *l != at),
        }
    }
}

/// A peer of a WireGuard device as the kernel has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WgPeerState {
    /// Its public key.
    pub public_key: WgKey,
    /// Its preshared key (all zeros: none); never in the debug output.
    pub psk: crate::identity::WgSecret,
    /// Where it sends to: set, or learned from the authenticated packets
    /// of the peer.
    pub endpoint: Option<SocketAddr>,
    /// Where this process set it to send to last, and when (`None`: not
    /// yet, or the endpoint was left as it was). It sends elsewhere where
    /// its packets come from there since.
    pub endpoint_set: Option<EndpointSet>,
    /// The interval of its persistent keepalive in seconds (0: none).
    pub keepalive: u16,
    /// The inner addresses it takes and sends to (address, prefix length).
    pub allowed: Vec<(IpAddr, u8)>,
    /// The time of its last handshake (`None`: none yet).
    pub handshake: Option<std::time::SystemTime>,
    /// Bytes received from it.
    pub rx_bytes: u64,
    /// Bytes sent to it.
    pub tx_bytes: u64,
}

/// A WireGuard device as the kernel has it (with what wanderlan puts on
/// it besides: the inner address and the routes to the peers).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WgDevice {
    /// The public key of its private key (`None`: it has none). The
    /// private key itself is not read.
    pub public_key: Option<WgKey>,
    /// Its UDP port (0: none yet).
    pub listen_port: u16,
    /// Its peers.
    pub peers: Vec<WgPeerState>,
    /// The IPv4 addresses on it (the inner address of the site).
    pub addresses: BTreeSet<Ipv4Addr>,
    /// The /32 routes through it in the main table that wanderlan put
    /// there (to the inner addresses of the peers), with their MTU (`None`:
    /// the device's).
    pub routes: BTreeMap<Ipv4Addr, Option<u16>>,
}

impl WgDevice {
    /// Its peer with `key`.
    pub fn peer(&self, key: &WgKey) -> Option<&WgPeerState> {
        self.peers.iter().find(|p| p.public_key == *key)
    }
}

/// A peer of a WireGuard device as wanderlan sets it: its inner address
/// (/32; and a range besides, [`WgPeerSet::range`]), its preshared key, where it is (`None`: the endpoint stays as
/// the kernel has it, learned from the peer) and the persistent keepalive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WgPeerSet {
    /// Its public key.
    pub public_key: WgKey,
    /// The preshared key of the pair.
    pub psk: crate::identity::WgSecret,
    /// Where it sends to; `None`: left as it is.
    pub endpoint: Option<SocketAddr>,
    /// The interval of the persistent keepalive in seconds (0: none).
    pub keepalive: u16,
    /// The inner address of the peer: the only one it takes (/32), but for
    /// `range`.
    pub inner: Ipv4Addr,
    /// The index of the range of the packets of the lane relay's legs
    /// without the MPTCP option that it has besides ([`headers::range_of`]):
    /// only while the programs that restore them are wanted on every
    /// WireGuard device of the network ([`crate::datapath::with_ranges`]).
    pub range: Option<u8>,
}

impl WgPeerSet {
    /// The addresses it takes and sends to (address, prefix length).
    pub fn allowed(&self) -> Vec<(Ipv4Addr, u8)> {
        std::iter::once((self.inner, 32))
            .chain(
                self.range
                    .map(|i| (headers::range_of(i), headers::RANGE_PREFIX)),
            )
            .collect()
    }
}

/// The type of the hardware address of an Ethernet interface (`ARPHRD_ETHER`,
/// `link/ether` in `ip link`).
pub const ARPHRD_ETHER: u16 = 1;
/// That of the loopback interface (`ARPHRD_LOOPBACK`).
pub const ARPHRD_LOOPBACK: u16 = 772;

/// Kind of a link as far as wanderlan cares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkKind {
    /// A bridge with its options.
    Bridge(BridgeOptions),
    /// A VXLAN tunnel with its parameters.
    Vxlan(VxlanParams),
    /// Anything else; the string is the kernel's kind ("" for physical).
    Other(String),
}

/// Observed state of one network interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkState {
    /// Interface index.
    pub index: u32,
    /// Interface name.
    pub name: String,
    /// Kind and kind-specific parameters.
    pub kind: LinkKind,
    /// The type of its hardware address (`ARPHRD_…`): [`ARPHRD_ETHER`] for
    /// Ethernet, others for interfaces of IP packets without an Ethernet
    /// header (WireGuard, PPP, tunnels of IP), [`ARPHRD_LOOPBACK`].
    pub link_type: u16,
    /// Interface alias; wanderlan marks its interfaces with [`crate::desired::OWNER_ALIAS`].
    pub alias: Option<String>,
    /// Index of the bridge (or other master) this link is attached to.
    pub master: Option<u32>,
    /// Administratively up.
    pub admin_up: bool,
    /// Operationally up (carrier).
    pub oper_up: bool,
    /// MTU.
    pub mtu: u32,
    /// Bridge port isolation, if the link is a bridge port.
    pub isolated: Option<bool>,
    /// Counters (bytes, packets, errors, drops).
    pub traffic: crate::api::Traffic,
}

/// Flags of a bridge VLAN entry on a port.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct VlanFlags {
    /// Untagged frames received on the port belong to this VLAN.
    pub pvid: bool,
    /// Frames of this VLAN leave the port untagged.
    pub untagged: bool,
}

impl VlanFlags {
    /// A tagged member.
    pub const TAGGED: Self = Self {
        pvid: false,
        untagged: false,
    };
    /// The native (untagged) VLAN of a port.
    pub const NATIVE: Self = Self {
        pvid: true,
        untagged: true,
    };
}

impl fmt::Display for VlanFlags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.pvid, self.untagged) {
            (false, false) => f.write_str("tagged"),
            (true, true) => f.write_str("pvid untagged"),
            (true, false) => f.write_str("pvid"),
            (false, true) => f.write_str("untagged"),
        }
    }
}

/// VLAN entries of one bridge port, by VLAN ID.
pub type PortVlans = BTreeMap<u16, VlanFlags>;

/// Changes to the basic attributes of a link. `None` leaves a value as is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LinkUpdate {
    /// Bring the link up or down.
    pub up: Option<bool>,
    /// Attach to a master (Some(Some)) or detach (Some(None)).
    pub master: Option<Option<u32>>,
    /// New MTU.
    pub mtu: Option<u32>,
    /// New alias.
    pub alias: Option<String>,
}

/// Network configuration operations (links, bridge, ports, VLANs).
///
/// All methods identify links by index; [`LinkState`] snapshots from
/// [`NetOps::links`] provide the mapping from names.
pub trait NetOps: Send + Sync {
    /// Lists all links.
    fn links(&self) -> impl Future<Output = SysResult<Vec<LinkState>>> + Send;

    /// The interfaces with an IPv4 address, and those with a global or
    /// unique local IPv6 address (not only a link-local one), by index.
    fn address_links(
        &self,
    ) -> impl Future<Output = SysResult<(BTreeSet<u32>, BTreeSet<u32>)>> + Send;

    /// Lists the VLAN entries of all bridge ports (and bridges), by index.
    fn port_vlans(&self) -> impl Future<Output = SysResult<BTreeMap<u32, PortVlans>>> + Send;

    /// Creates a bridge.
    fn create_bridge(
        &self,
        name: &str,
        options: &BridgeOptions,
    ) -> impl Future<Output = SysResult<()>> + Send;

    /// Changes the options of an existing bridge (all but the per-port part
    /// of [`BridgeOptions::vlan_stats`], which only a new bridge gets).
    fn set_bridge_options(
        &self,
        index: u32,
        name: &str,
        options: &BridgeOptions,
    ) -> impl Future<Output = SysResult<()>> + Send;

    /// Creates a VXLAN interface (without learning or DF on the outer
    /// header), with a UDP checksum outside where `udp_csum` (see
    /// [`crate::desired::TunnelSpec::udp_csum`]). The kernel does not change
    /// that flag of an interface in place. Over IPv6 (`params.local` IPv6) it
    /// takes tunnel packets without a UDP checksum too, and sends without
    /// one where not `udp_csum`.
    fn create_vxlan(
        &self,
        name: &str,
        params: &VxlanParams,
        udp_csum: bool,
        mtu: u32,
    ) -> impl Future<Output = SysResult<()>> + Send;

    /// Where the VXLAN interface `index` sends to: the first address of
    /// its default FDB entry with its port (`None` where it is the
    /// interface's own: the kernel leaves it out then), `None` without one.
    /// One small request per interface: the forwarding table of the bridge
    /// (every MAC address learned) is not read.
    fn tunnel_remote(
        &self,
        index: u32,
    ) -> impl Future<Output = SysResult<Option<(IpAddr, Option<u16>)>>> + Send;

    /// Sets or removes where a VXLAN interface sends to, in place: the
    /// interface and its bridge port stay. `own_port` is the interface's
    /// port (that of the entries listed without one).
    fn set_tunnel_remote(
        &self,
        index: u32,
        name: &str,
        own_port: u16,
        remote: Option<SocketAddr>,
    ) -> impl Future<Output = SysResult<()>> + Send;

    /// Creates a veth pair: `name` with the MAC address `mac`, and its peer.
    fn create_veth(
        &self,
        name: &str,
        peer: &str,
        mac: [u8; 6],
    ) -> impl Future<Output = SysResult<()>> + Send;

    /// Deletes a link.
    fn delete_link(&self, index: u32) -> impl Future<Output = SysResult<()>> + Send;

    /// Labels the link `name` just created as wanderlan's (`alias`: the
    /// kernel takes none with a new link), and deletes it again where that
    /// fails: no link with a name of wanderlan stays without its label.
    fn label_new(&self, name: &str, alias: &str) -> impl Future<Output = SysResult<()>> + Send {
        async move {
            let index = self
                .links()
                .await?
                .into_iter()
                .find(|l| l.name == name)
                .map(|l| l.index)
                .ok_or_else(|| {
                    SysError::new(format!("label {name}"), "not there after creation")
                })?;
            let update = LinkUpdate {
                alias: Some(alias.to_string()),
                ..LinkUpdate::default()
            };
            if let Err(e) = self.update_link(index, &update).await {
                let _ = self.delete_link(index).await;
                return Err(e);
            }
            Ok(())
        }
    }

    /// Changes basic link attributes.
    fn update_link(
        &self,
        index: u32,
        update: &LinkUpdate,
    ) -> impl Future<Output = SysResult<()>> + Send;

    /// Sets bridge port isolation.
    fn set_port_isolated(
        &self,
        index: u32,
        isolated: bool,
    ) -> impl Future<Output = SysResult<()>> + Send;

    /// Adds or updates VLAN entries. `bridge_self` targets the bridge device
    /// itself instead of a port.
    fn add_vlans(
        &self,
        index: u32,
        bridge_self: bool,
        vlans: &[(u16, VlanFlags)],
    ) -> impl Future<Output = SysResult<()>> + Send;

    /// Removes all dynamically learned MAC addresses of a bridge.
    fn flush_fdb(&self, bridge: u32, name: &str) -> impl Future<Output = SysResult<()>> + Send;

    /// Removes VLAN entries.
    fn del_vlans(
        &self,
        index: u32,
        bridge_self: bool,
        vids: &[u16],
    ) -> impl Future<Output = SysResult<()>> + Send;

    /// Creates a WireGuard device (down, without key, port or peers) with
    /// MTU `mtu`.
    fn create_wireguard(&self, name: &str, mtu: u32) -> impl Future<Output = SysResult<()>> + Send;

    /// What the WireGuard device `index` holds: its key, port and peers
    /// (all of them, as many messages as the kernel needs), its IPv4
    /// addresses and the /32 routes of wanderlan through it. `None` where
    /// it is no WireGuard device (or gone).
    fn wireguard(&self, index: u32) -> impl Future<Output = SysResult<Option<WgDevice>>> + Send;

    /// Sets the private key and the UDP port of the WireGuard device
    /// `index` (`name` for messages); its peers stay.
    fn set_wireguard(
        &self,
        index: u32,
        name: &str,
        private_key: &crate::identity::WgSecret,
        port: u16,
    ) -> impl Future<Output = SysResult<()>> + Send;

    /// Adds or updates the peers `upsert` of the WireGuard device `index`
    /// (each takes exactly its inner address; one without an endpoint
    /// keeps the one the kernel has), and removes those with the keys
    /// `remove`. The other peers stay, and so do the sessions of those
    /// updated.
    fn set_wg_peers(
        &self,
        index: u32,
        name: &str,
        upsert: &[WgPeerSet],
        remove: &[WgKey],
    ) -> impl Future<Output = SysResult<()>> + Send;

    /// Puts the inner address `address` (/32, without a prefix route) on
    /// the WireGuard device `index`.
    fn add_inner_address(
        &self,
        index: u32,
        name: &str,
        address: Ipv4Addr,
    ) -> impl Future<Output = SysResult<()>> + Send;

    /// Removes the address `address` (/32) from the device `index`.
    fn del_inner_address(
        &self,
        index: u32,
        name: &str,
        address: Ipv4Addr,
    ) -> impl Future<Output = SysResult<()>> + Send;

    /// Adds (`add`, with the MTU `mtu`, `None`: the device's; one there is
    /// replaced) or removes the route to `address` (/32) through the device
    /// `index`, in the main table.
    fn set_inner_route(
        &self,
        index: u32,
        name: &str,
        address: Ipv4Addr,
        add: bool,
        mtu: Option<u16>,
    ) -> impl Future<Output = SysResult<()>> + Send;

    /// Why this kernel runs no WireGuard device, once that turned out (the
    /// kernel does not know the kind).
    fn wireguard_unavailable(&self) -> Option<String> {
        None
    }
}

/// Everything the daemon needs from the system.
pub trait System:
    NetOps
    + tc::TcOps
    + nft::NftOps
    + observe::ObserveOps
    + nft_ip::LearnOps
    + breakout::BreakoutOps
    + shape::ShapeOps
{
}

impl<T> System for T where
    T: NetOps
        + tc::TcOps
        + nft::NftOps
        + observe::ObserveOps
        + nft_ip::LearnOps
        + breakout::BreakoutOps
        + shape::ShapeOps
{
}

/// Groups VLAN entries into ranges of consecutive IDs with equal flags.
/// Entries with the PVID flag are never part of a range (the kernel rejects
/// PVID ranges).
pub fn vlan_ranges(vlans: &[(u16, VlanFlags)]) -> Vec<(u16, u16, VlanFlags)> {
    let mut sorted = vlans.to_vec();
    sorted.sort_unstable();
    let mut out: Vec<(u16, u16, VlanFlags)> = Vec::new();
    for (vid, flags) in sorted {
        match out.last_mut() {
            Some((_, last, f))
                if *f == flags && !flags.pvid && last.checked_add(1) == Some(vid) =>
            {
                *last = vid;
            }
            _ => out.push((vid, vid, flags)),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges_respect_flags_and_pvid() {
        let t = VlanFlags::TAGGED;
        let n = VlanFlags::NATIVE;
        let vlans = vec![
            (12, t),
            (10, t),
            (11, t),
            (20, n),
            (21, t),
            (22, t),
            (30, t),
        ];
        assert_eq!(
            vlan_ranges(&vlans),
            vec![(10, 12, t), (20, 20, n), (21, 22, t), (30, 30, t)]
        );
    }
}
