//! [`NetOps`] implemented with rtnetlink, and the ARP entries of an
//! interface ([`Netlink::get_neigh`], [`Netlink::probe_neigh`]).

use std::collections::{BTreeMap, BTreeSet};

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use futures_util::StreamExt as _;
use rtnetlink::packet_core::{
    NLM_F_ACK, NLM_F_APPEND, NLM_F_CREATE, NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_REQUEST,
    NetlinkMessage, NetlinkPayload,
};
use rtnetlink::packet_route::address::{AddressAttribute, AddressMessage};
use rtnetlink::packet_route::link::{
    BridgeStpState, BridgeVlanInfoFlags, InfoBridge, InfoBridgePort, InfoData, InfoPortData,
    InfoVxlan, LinkAttribute, LinkExtentMask, LinkFlags, LinkInfo, LinkMessage, State, VxlanDf,
};
use rtnetlink::packet_route::neighbour::{
    NeighbourAddress, NeighbourAttribute, NeighbourFlags, NeighbourMessage, NeighbourState,
};
use rtnetlink::packet_route::{AddressFamily, RouteNetlinkMessage};
use rtnetlink::{
    Handle, LinkBridge, LinkBridgePort, LinkBridgeVlan, LinkUnspec, LinkVeth, LinkVxlan,
};

use super::{
    BridgeOptions, LinkKind, LinkState, LinkUpdate, NetOps, PortVlans, SysError, SysResult,
    VlanFlags, VxlanParams, vlan_ranges,
};

/// The MAC address of the default FDB entry of a VXLAN interface: frames to
/// any address without an entry of their own go there.
const ALL_ZEROS_MAC: [u8; 6] = [0; 6];
/// `ENOENT`: what the kernel answers for an entry that is not there.
const ENOENT: i32 = 2;
/// `ENODEV`: the interface is gone.
const ENODEV: i32 = 19;
/// How often a dump runs that the kernel says was interrupted.
pub(super) const DUMP_TRIES: usize = 3;

/// Network operations over an rtnetlink connection.
///
/// A netlink socket can run only one dump at a time (a second one fails with
/// EBUSY), so all dumps on this connection are serialised.
#[derive(Debug, Clone)]
pub struct Netlink {
    handle: Handle,
    dump: std::sync::Arc<tokio::sync::Mutex<()>>,
    /// Set once the kernel turned out to have no per-VLAN counters.
    no_vlan_stats: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// The task running the connection, until someone takes it to watch it.
    connection: std::sync::Arc<std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>>,
    /// The BPF programs of wanderlan (one per interface and direction), and
    /// why they cannot be loaded.
    pub(super) programs: std::sync::Arc<std::sync::Mutex<super::netlink_tc::Programs>>,
    /// Why there is no cake for the shapers, once that turned out.
    pub(super) cake_missing: std::sync::Arc<std::sync::Mutex<Option<String>>>,
    /// Why there is no fq for the pacers, once that turned out.
    pub(super) fq_missing: std::sync::Arc<std::sync::Mutex<Option<String>>>,
    /// The generic netlink connection to the WireGuard devices, opened
    /// when it is first needed (see [`super::netlink_wg`]).
    pub(super) genl: std::sync::Arc<tokio::sync::Mutex<Option<genetlink::GenetlinkHandle>>>,
    /// Why this kernel runs no WireGuard device, once that turned out.
    pub(super) wg_missing: std::sync::Arc<std::sync::Mutex<Option<String>>>,
    /// Where the WireGuard peers were set to send to.
    pub(super) wg_endpoints: std::sync::Arc<std::sync::Mutex<super::netlink_wg::SetEndpoints>>,
}

impl Netlink {
    /// Opens a netlink connection. Must be called inside a tokio runtime;
    /// the connection task is spawned onto it.
    pub fn connect() -> SysResult<Self> {
        let (connection, handle, _) =
            rtnetlink::new_connection().map_err(|e| SysError::new("open rtnetlink socket", e))?;
        let task = tokio::spawn(connection);
        Ok(Self {
            handle,
            dump: std::sync::Arc::new(tokio::sync::Mutex::new(())),
            no_vlan_stats: std::sync::Arc::default(),
            connection: std::sync::Arc::new(std::sync::Mutex::new(Some(task))),
            programs: std::sync::Arc::default(),
            cake_missing: std::sync::Arc::default(),
            fq_missing: std::sync::Arc::default(),
            genl: std::sync::Arc::default(),
            wg_missing: std::sync::Arc::default(),
            wg_endpoints: std::sync::Arc::default(),
        })
    }

    /// The task of the netlink connection (once). When it ends, every
    /// request fails from then on: whoever runs for long should watch it.
    pub fn take_connection(&self) -> Option<tokio::task::JoinHandle<()>> {
        self.connection
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    /// Makes an ifb device `name` (down), with the index `index` where it
    /// is not 0 (and free). The kernel loads the module ifb where it is
    /// not there (which, loaded so, makes `ifb0` and `ifb1` as well unless
    /// its option `numifbs` says otherwise).
    pub async fn create_ifb(&self, name: &str, index: u32) -> SysResult<()> {
        let mut builder = rtnetlink::LinkIfb::new(name);
        if index != 0 {
            builder = builder.index(index);
        }
        self.handle
            .link()
            .add(builder.build())
            .execute()
            .await
            .map_err(|e| SysError::new(format!("create ifb {name}"), e))
    }

    /// Remembers that the kernel has no per-VLAN counters per port.
    fn no_vlan_stats(&self, bridge: &str, why: &str) {
        if !self
            .no_vlan_stats
            .swap(true, std::sync::atomic::Ordering::Relaxed)
        {
            tracing::warn!(
                "bridge {bridge}: the kernel has no per-VLAN counters per port ({why}); traffic per VLAN is not shown"
            );
        }
    }

    /// Serialises dumps on this connection.
    pub(crate) async fn dump_guard(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.dump.lock().await
    }

    /// Runs the dump `msg` and returns what the kernel sent. Where it says
    /// that its list changed meanwhile (`NLM_F_DUMP_INTR`: on 5.15 and 6.1
    /// an interface removed between two parts of a dump makes another one
    /// skip), the dump runs again, at most [`DUMP_TRIES`] times; the last
    /// one counts as it is.
    pub(crate) async fn run_dump(
        &self,
        op: &str,
        msg: RouteNetlinkMessage,
    ) -> SysResult<Vec<RouteNetlinkMessage>> {
        let _dump = self.dump_guard().await;
        let mut tries = 0;
        loop {
            tries += 1;
            let mut req = NetlinkMessage::from(msg.clone());
            req.header.flags = NLM_F_REQUEST | NLM_F_DUMP;
            let mut handle = self.handle.clone();
            let mut responses = handle.request(req).map_err(|e| SysError::new(op, e))?;
            let mut out = Vec::new();
            let mut interrupted = false;
            while let Some(resp) = responses.next().await {
                interrupted |= resp.header.flags & NLM_F_DUMP_INTR != 0;
                match resp.payload {
                    NetlinkPayload::Error(err) if err.code.is_some() => {
                        return Err(SysError::new(op, rtnetlink::Error::NetlinkError(err)));
                    }
                    NetlinkPayload::InnerMessage(m) => out.push(m),
                    _ => {}
                }
            }
            if !interrupted || tries >= DUMP_TRIES {
                return Ok(out);
            }
            tracing::debug!("{op}: the list changed during the dump; once more");
        }
    }

    /// The addresses of the default FDB entries of all VXLAN interfaces,
    /// by index (a dump of every forwarding table: only for a change).
    async fn tunnel_remotes(&self) -> SysResult<super::TunnelRemotes> {
        let mut msg = NeighbourMessage::default();
        msg.header.family = AddressFamily::Bridge;
        let mut out: BTreeMap<u32, Vec<(IpAddr, Option<u16>)>> = BTreeMap::new();
        for m in self
            .run_dump(
                "list the remotes of the VXLAN interfaces",
                RouteNetlinkMessage::GetNeighbour(msg),
            )
            .await?
        {
            if let RouteNetlinkMessage::NewNeighbour(m) = m
                && let Some((index, address, port)) = parse_remote(&m)
            {
                out.entry(index).or_default().push((address, port));
            }
        }
        Ok(out)
    }

    /// Labels the new link `name` `alias` by its name (one request), and
    /// deletes it again where that fails.
    async fn label(&self, name: &str, alias: &str) -> SysResult<()> {
        let set = LinkUnspec::new_with_name(name)
            .alias(alias.to_string())
            .build();
        let Err(e) = self.handle.link().set(set).execute().await else {
            return Ok(());
        };
        let gone = self
            .handle
            .link()
            .del_with_message(LinkUnspec::new_with_name(name).build())
            .execute()
            .await;
        if let Err(again) = gone {
            tracing::warn!("{name} could not be labelled ({e}), nor deleted again: {again}");
        }
        Err(SysError::new(format!("label {name} \"{alias}\""), e))
    }

    /// The underlying rtnetlink handle (used by other backends).
    pub fn handle(&self) -> &Handle {
        &self.handle
    }

    /// Sends a neighbour (FDB or ARP) change and waits for the kernel's
    /// answer.
    async fn neighbour(
        &self,
        msg: RouteNetlinkMessage,
        flags: u16,
    ) -> Result<(), rtnetlink::Error> {
        let mut req = NetlinkMessage::from(msg);
        req.header.flags = NLM_F_REQUEST | NLM_F_ACK | flags;
        let mut handle = self.handle.clone();
        let mut responses = handle.request(req)?;
        while let Some(resp) = responses.next().await {
            if let NetlinkPayload::Error(err) = resp.payload
                && err.code.is_some()
            {
                return Err(rtnetlink::Error::NetlinkError(err));
            }
        }
        Ok(())
    }

    /// The ARP entry of `address` on interface `index`, `None` without one.
    pub async fn get_neigh(&self, index: u32, address: Ipv4Addr) -> SysResult<Option<Neighbour>> {
        let mut req = NetlinkMessage::from(RouteNetlinkMessage::GetNeighbour(arp_message(
            index, address,
        )));
        req.header.flags = NLM_F_REQUEST;
        let fail = |e| {
            SysError::new(
                format!("read the ARP entry of {address} on interface #{index}"),
                e,
            )
        };
        let mut handle = self.handle.clone();
        let mut responses = handle.request(req).map_err(fail)?;
        let mut found = None;
        while let Some(resp) = responses.next().await {
            match resp.payload {
                NetlinkPayload::Error(err) if err.code.is_some_and(|c| c.get() == -ENOENT) => {
                    return Ok(None);
                }
                NetlinkPayload::Error(err) if err.code.is_some() => {
                    return Err(fail(rtnetlink::Error::NetlinkError(err)));
                }
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewNeighbour(m)) => {
                    found = Some(parse_neigh(&m));
                }
                _ => {}
            }
        }
        Ok(found)
    }

    /// Has the kernel ask `address` by ARP out of interface `index` (from
    /// the address of the interface), as it does for traffic; what came of
    /// it: [`Self::get_neigh`] a moment later. The same on every kernel
    /// from 5.15 (`neigh_add`):
    /// * an entry with a MAC address (REACHABLE, STALE, DELAY, PROBE)
    ///   becomes PROBE: the kernel asks that address at once, unicast, as it
    ///   does itself before it gives up an entry, and keeps sending to it
    ///   meanwhile; an answer makes it REACHABLE, none FAILED (after
    ///   `ucast_solicit` tries, a second apart);
    /// * any other (none, INCOMPLETE, FAILED) is used (`NTF_USE`, as if a
    ///   packet waited for it): INCOMPLETE, and the kernel asks by broadcast
    ///   at once, so that whichever device has the address now answers.
    ///   Setting PROBE needs a MAC address, and a used STALE entry would
    ///   wait 5 s (DELAY) before it asks.
    ///
    /// An entry set by hand stays as it is. Needs `CAP_NET_ADMIN`.
    pub async fn probe_neigh(&self, index: u32, address: Ipv4Addr) -> SysResult<()> {
        let now = self.get_neigh(index, address).await?;
        let Some(msg) = probe_message(index, address, now.as_ref()) else {
            return Ok(());
        };
        self.neighbour(RouteNetlinkMessage::NewNeighbour(msg), NLM_F_CREATE)
            .await
            .map_err(|e| SysError::new(format!("ask {address} by ARP on interface #{index}"), e))
    }
}

/// The unit of the times of a neighbour entry (`clock_t`, `USER_HZ`: 100
/// on Linux).
const USER_HZ: u64 = 100;

/// One entry of the ARP table (IPv4 neighbours) of an interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Neighbour {
    /// Its state (`NUD_…`).
    pub state: NeighbourState,
    /// Its MAC address: only while the state is valid.
    pub lladdr: Option<[u8; 6]>,
    /// How long ago an answer (or a TCP connection of the box) confirmed
    /// it.
    pub confirmed: Duration,
    /// How long ago its state or MAC address changed.
    pub updated: Duration,
}

impl Neighbour {
    /// Set by hand (or without ARP): the kernel never asks for it.
    pub fn fixed(&self) -> bool {
        matches!(
            self.state,
            NeighbourState::Permanent | NeighbourState::Noarp
        )
    }

    /// The MAC address that answered within `since` (the time since it was
    /// asked, measured after the entry was read): a valid entry confirmed
    /// since then, or one set by hand. `None` while it is still asked
    /// (INCOMPLETE, PROBE without an answer), once it FAILED, and where it
    /// was only confirmed before.
    pub fn answer(&self, since: Duration) -> Option<[u8; 6]> {
        // The kernel counts the time in ticks.
        let tick = Duration::from_millis(1000 / USER_HZ);
        match self.state {
            NeighbourState::Reachable
            | NeighbourState::Stale
            | NeighbourState::Delay
            | NeighbourState::Probe
                if self.confirmed <= since.saturating_add(tick) =>
            {
                self.lladdr
            }
            _ if self.fixed() => self.lladdr,
            _ => None,
        }
    }
}

/// An ARP message for `address` on interface `index` (as a get: nothing
/// else in it).
fn arp_message(index: u32, address: Ipv4Addr) -> NeighbourMessage {
    let mut msg = NeighbourMessage::default();
    msg.header.family = AddressFamily::Inet;
    msg.header.ifindex = index;
    msg.attributes
        .push(NeighbourAttribute::Destination(NeighbourAddress::Inet(
            address,
        )));
    msg
}

/// The change of [`Netlink::probe_neigh`] for `address` on interface
/// `index`, given its entry `now`; `None` for one set by hand.
fn probe_message(
    index: u32,
    address: Ipv4Addr,
    now: Option<&Neighbour>,
) -> Option<NeighbourMessage> {
    let mut msg = arp_message(index, address);
    match now {
        Some(n) if n.fixed() => return None,
        Some(Neighbour {
            lladdr: Some(mac), ..
        }) => {
            msg.header.state = NeighbourState::Probe;
            msg.attributes
                .push(NeighbourAttribute::LinkLayerAddress(mac.to_vec()));
        }
        _ => msg.header.flags = NeighbourFlags::Use,
    }
    Some(msg)
}

/// An ARP entry from the kernel's message.
fn parse_neigh(msg: &NeighbourMessage) -> Neighbour {
    let ticks = |t: u32| Duration::from_millis(u64::from(t) * 1000 / USER_HZ);
    let mut out = Neighbour {
        state: msg.header.state,
        lladdr: None,
        confirmed: Duration::MAX,
        updated: Duration::MAX,
    };
    for attr in &msg.attributes {
        match attr {
            NeighbourAttribute::LinkLayerAddress(mac) => {
                out.lladdr = <[u8; 6]>::try_from(mac.as_slice()).ok();
            }
            NeighbourAttribute::CacheInfo(info) => {
                out.confirmed = ticks(info.confirmed);
                out.updated = ticks(info.updated);
            }
            _ => {}
        }
    }
    out
}

fn parse_link(msg: &LinkMessage) -> LinkState {
    let mut name = String::new();
    let mut alias = None;
    let mut master = None;
    let mut mtu = 0;
    let mut oper_up = false;
    let mut kind_name = String::new();
    let mut kind = None;
    let mut isolated = None;
    let mut traffic = crate::api::Traffic::default();
    for attr in &msg.attributes {
        match attr {
            LinkAttribute::IfName(n) => name.clone_from(n),
            LinkAttribute::IfAlias(a) => alias = Some(a.clone()),
            LinkAttribute::Controller(m) => master = Some(*m),
            LinkAttribute::Mtu(m) => mtu = *m,
            LinkAttribute::OperState(s) => oper_up = matches!(s, State::Up | State::Unknown),
            LinkAttribute::Stats64(st) => {
                traffic = crate::api::Traffic {
                    rx_bytes: st.rx_bytes,
                    tx_bytes: st.tx_bytes,
                    rx_packets: st.rx_packets,
                    tx_packets: st.tx_packets,
                    rx_errors: st.rx_errors,
                    tx_errors: st.tx_errors,
                    rx_dropped: st.rx_dropped,
                    tx_dropped: st.tx_dropped,
                };
            }
            LinkAttribute::LinkInfo(infos) => {
                for info in infos {
                    match info {
                        LinkInfo::Kind(k) => kind_name = k.to_string(),
                        LinkInfo::Data(InfoData::Bridge(opts)) => {
                            kind = Some(LinkKind::Bridge(parse_bridge(opts)));
                        }
                        LinkInfo::Data(InfoData::Vxlan(opts)) => {
                            kind = Some(LinkKind::Vxlan(parse_vxlan(opts)));
                        }
                        LinkInfo::PortData(InfoPortData::BridgePort(opts)) => {
                            isolated = Some(opts.contains(&InfoBridgePort::Isolated(true)));
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    // A bridge port without the isolated attribute is not isolated.
    if master.is_some() && isolated.is_none() {
        isolated = Some(false);
    }
    LinkState {
        index: msg.header.index,
        name,
        kind: kind.unwrap_or(LinkKind::Other(kind_name)),
        link_type: u16::from(msg.header.link_layer_type),
        alias: alias.filter(|a| !a.is_empty()),
        master,
        admin_up: msg.header.flags.contains(LinkFlags::Up),
        oper_up,
        mtu,
        isolated,
        traffic,
    }
}

fn parse_bridge(opts: &[InfoBridge]) -> BridgeOptions {
    let mut out = BridgeOptions {
        vlan_filtering: false,
        stp: false,
        default_pvid: 1,
        nf_call: false,
        vlan_stats: false,
    };
    let (mut stats, mut per_port) = (false, false);
    for opt in opts {
        match opt {
            InfoBridge::VlanFiltering(v) => out.vlan_filtering = *v,
            InfoBridge::StpState(s) => out.stp = !matches!(s, BridgeStpState::Disabled),
            InfoBridge::VlanDefaultPvid(p) => out.default_pvid = *p,
            InfoBridge::NfCallIpTables(v) => out.nf_call |= *v,
            InfoBridge::NfCallIp6Tables(v) => out.nf_call |= *v,
            InfoBridge::NfCallArpTables(v) => out.nf_call |= *v,
            InfoBridge::VlanStatsEnabled(v) => stats = *v,
            InfoBridge::VlanStatsPerPort(v) => per_port = *v,
            _ => {}
        }
    }
    out.vlan_stats = stats && per_port;
    out
}

fn parse_vxlan(opts: &[InfoVxlan]) -> VxlanParams {
    let mut out = VxlanParams {
        vni: 0,
        port: 0,
        source_port: None,
        local: None,
    };
    for opt in opts {
        match opt {
            InfoVxlan::Id(v) => out.vni = *v,
            InfoVxlan::Port(p) => out.port = *p,
            InfoVxlan::Local(a) => out.local = Some(IpAddr::V4(*a)),
            InfoVxlan::Local6(a) => out.local = Some(IpAddr::V6(*a)),
            // A range of one port: a fixed source port.
            InfoVxlan::PortRange((low, high))
                if *low != 0 && u32::from(*high) == u32::from(*low) + 1 =>
            {
                out.source_port = Some(*low);
            }
            _ => {}
        }
    }
    out
}

/// True for a global unicast (2000::/3) or unique local (fc00::/7) IPv6
/// address: one the tunnels of an IPv6 network can come in at.
pub fn is_global_or_ula(address: Ipv6Addr) -> bool {
    let first = address.segments()[0];
    first & 0xe000 == 0x2000 || first & 0xfe00 == 0xfc00
}

/// The default FDB entry of a VXLAN interface in a bridge FDB message:
/// interface index, remote address and port (`None`: the interface's own).
fn parse_remote(msg: &NeighbourMessage) -> Option<(u32, IpAddr, Option<u16>)> {
    if msg.header.family != AddressFamily::Bridge {
        return None;
    }
    let mut zero_mac = false;
    let mut address = None;
    let mut port = None;
    for attr in &msg.attributes {
        match attr {
            NeighbourAttribute::LinkLayerAddress(mac) => zero_mac = mac.as_slice() == ALL_ZEROS_MAC,
            // In a bridge FDB message the address comes as plain bytes.
            NeighbourAttribute::Destination(NeighbourAddress::Inet(a)) => {
                address = Some(IpAddr::V4(*a));
            }
            NeighbourAttribute::Destination(NeighbourAddress::Inet6(a)) => {
                address = Some(IpAddr::V6(*a));
            }
            NeighbourAttribute::Destination(NeighbourAddress::Other(bytes)) => {
                address = match bytes.len() {
                    4 => <[u8; 4]>::try_from(bytes.as_slice())
                        .ok()
                        .map(|b| IpAddr::V4(Ipv4Addr::from(b))),
                    16 => <[u8; 16]>::try_from(bytes.as_slice())
                        .ok()
                        .map(|b| IpAddr::V6(Ipv6Addr::from(b))),
                    _ => None,
                };
            }
            NeighbourAttribute::Port(p) => port = Some(*p),
            _ => {}
        }
    }
    // Entries of the bridge for the port have no destination.
    zero_mac
        .then_some(())
        .and(address)
        .map(|a| (msg.header.ifindex, a, port))
}

/// A message for the default FDB entry of VXLAN interface `index` (of the
/// interface itself, not of the bridge): to `remote`, or all of it.
fn fdb_message(index: u32, remote: Option<SocketAddr>) -> NeighbourMessage {
    let mut msg = NeighbourMessage::default();
    msg.header.family = AddressFamily::Bridge;
    msg.header.ifindex = index;
    msg.header.flags = NeighbourFlags::Own;
    msg.header.state = NeighbourState::Permanent;
    msg.attributes
        .push(NeighbourAttribute::LinkLayerAddress(ALL_ZEROS_MAC.to_vec()));
    if let Some(remote) = remote {
        let address = match remote.ip() {
            IpAddr::V4(a) => NeighbourAddress::Inet(a),
            IpAddr::V6(a) => NeighbourAddress::Inet6(a),
        };
        msg.attributes
            .push(NeighbourAttribute::Destination(address));
        msg.attributes.push(NeighbourAttribute::Port(remote.port()));
    }
    msg
}

/// An entry that is not there counts as removed.
fn ignore_enoent(e: rtnetlink::Error) -> Result<(), rtnetlink::Error> {
    match e {
        rtnetlink::Error::NetlinkError(ref err) if err.code.is_some_and(|c| c.get() == -ENOENT) => {
            Ok(())
        }
        e => Err(e),
    }
}

/// The bridge attributes for `options`. The per-port counters go only into
/// a new bridge: on one whose ports have VLANs the kernel refuses them
/// (EBUSY), even unchanged.
fn bridge_info(options: &BridgeOptions, create: bool) -> Vec<InfoBridge> {
    let mut info = vec![
        InfoBridge::VlanFiltering(options.vlan_filtering),
        InfoBridge::StpState(if options.stp {
            BridgeStpState::KernelStp
        } else {
            BridgeStpState::Disabled
        }),
        InfoBridge::VlanDefaultPvid(options.default_pvid),
        InfoBridge::NfCallIpTables(options.nf_call),
        InfoBridge::NfCallIp6Tables(options.nf_call),
        InfoBridge::NfCallArpTables(options.nf_call),
        InfoBridge::VlanStatsEnabled(options.vlan_stats),
    ];
    if create {
        info.push(InfoBridge::VlanStatsPerPort(options.vlan_stats));
    }
    info
}

fn vlan_message(index: u32, bridge_self: bool, vlans: &[(u16, VlanFlags)]) -> LinkMessage {
    let mut builder = LinkBridgeVlan::new(index);
    if bridge_self {
        builder = builder.bridge_self();
    }
    for (first, last, flags) in vlan_ranges(vlans) {
        let mut f = BridgeVlanInfoFlags::empty();
        if flags.pvid {
            f |= BridgeVlanInfoFlags::Pvid;
        }
        if flags.untagged {
            f |= BridgeVlanInfoFlags::Untagged;
        }
        builder = if first == last {
            builder.vlan(first, f)
        } else {
            builder.vlan_range_start(first, f).vlan_range_end(last, f)
        };
    }
    builder.build()
}

impl NetOps for Netlink {
    async fn links(&self) -> SysResult<Vec<LinkState>> {
        let msg = RouteNetlinkMessage::GetLink(LinkMessage::default());
        Ok(self
            .run_dump("list network interfaces", msg)
            .await?
            .iter()
            .filter_map(|m| match m {
                RouteNetlinkMessage::NewLink(m) => Some(parse_link(m)),
                _ => None,
            })
            .collect())
    }

    async fn address_links(&self) -> SysResult<(BTreeSet<u32>, BTreeSet<u32>)> {
        // One dump of both families.
        let msg = RouteNetlinkMessage::GetAddress(AddressMessage::default());
        let (mut v4, mut v6) = (BTreeSet::new(), BTreeSet::new());
        for m in self.run_dump("list addresses", msg).await? {
            let RouteNetlinkMessage::NewAddress(m) = m else {
                continue;
            };
            match m.header.family {
                AddressFamily::Inet => {
                    v4.insert(m.header.index);
                }
                AddressFamily::Inet6 => {
                    let usable = m.attributes.iter().any(|a| {
                        matches!(
                            a,
                            AddressAttribute::Address(IpAddr::V6(v6)) if is_global_or_ula(*v6)
                        )
                    });
                    if usable {
                        v6.insert(m.header.index);
                    }
                }
                _ => {}
            }
        }
        Ok((v4, v6))
    }

    async fn port_vlans(&self) -> SysResult<BTreeMap<u32, PortVlans>> {
        let mut msg = LinkMessage::default();
        msg.header.interface_family = AddressFamily::Bridge;
        msg.attributes.push(LinkAttribute::ExtMask(vec![
            LinkExtentMask::BrvlanCompressed,
        ]));
        let mut out: BTreeMap<u32, PortVlans> = BTreeMap::new();
        for m in self
            .run_dump("list bridge VLANs", RouteNetlinkMessage::GetLink(msg))
            .await?
        {
            let RouteNetlinkMessage::NewLink(msg) = m else {
                continue;
            };
            let mut range_start: Option<u16> = None;
            for attr in &msg.attributes {
                let LinkAttribute::AfSpecBridge(specs) = attr else {
                    continue;
                };
                for spec in specs {
                    let rtnetlink::packet_route::link::AfSpecBridge::VlanInfo(info) = spec else {
                        continue;
                    };
                    let flags = VlanFlags {
                        pvid: info.flags.contains(BridgeVlanInfoFlags::Pvid),
                        untagged: info.flags.contains(BridgeVlanInfoFlags::Untagged),
                    };
                    let entries = out.entry(msg.header.index).or_default();
                    if info.flags.contains(BridgeVlanInfoFlags::RangeBegin) {
                        range_start = Some(info.vid);
                    } else if info.flags.contains(BridgeVlanInfoFlags::RangeEnd) {
                        let first = range_start.take().unwrap_or(info.vid);
                        for vid in first..=info.vid {
                            entries.insert(vid, flags);
                        }
                    } else {
                        entries.insert(info.vid, flags);
                    }
                }
            }
        }
        out.retain(|_, v| !v.is_empty());
        Ok(out)
    }

    async fn create_bridge(&self, name: &str, options: &BridgeOptions) -> SysResult<()> {
        let add = |options: BridgeOptions| {
            let mut builder = LinkBridge::new(name);
            for info in bridge_info(&options, true) {
                builder = builder.append_info_data(info);
            }
            self.handle.link().add(builder.build()).execute()
        };
        let stats = options.vlan_stats && self.vlan_stats_supported();
        let first = add(BridgeOptions {
            vlan_stats: stats,
            ..*options
        })
        .await;
        match first {
            Ok(()) if stats => {
                // An old kernel may ignore the attributes it does not know.
                // (The bridge is there: a failed look is no failed create.)
                let created = self
                    .links()
                    .await
                    .ok()
                    .and_then(|links| links.into_iter().find(|l| l.name == name));
                if let Some(LinkState {
                    kind: LinkKind::Bridge(got),
                    ..
                }) = created
                    && !got.vlan_stats
                {
                    self.no_vlan_stats(name, "the new bridge came back without them");
                }
                Ok(())
            }
            Ok(()) => Ok(()),
            Err(e) if stats => {
                // Without the counters, if that is what the kernel refused.
                add(BridgeOptions {
                    vlan_stats: false,
                    ..*options
                })
                .await
                .map_err(|again| SysError::new(format!("create bridge {name}"), again))?;
                self.no_vlan_stats(name, &e.to_string());
                Ok(())
            }
            Err(e) => Err(SysError::new(format!("create bridge {name}"), e)),
        }
    }

    fn vlan_stats_supported(&self) -> bool {
        !self
            .no_vlan_stats
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    async fn set_bridge_options(
        &self,
        index: u32,
        name: &str,
        options: &BridgeOptions,
    ) -> SysResult<()> {
        let mut builder = LinkBridge::new(name).index(index);
        for info in bridge_info(options, false) {
            builder = builder.append_info_data(info);
        }
        self.handle
            .link()
            .change(builder.build())
            .execute()
            .await
            .map_err(|e| SysError::new(format!("set options of bridge {name}"), e))
    }

    async fn create_vxlan(
        &self,
        name: &str,
        params: &VxlanParams,
        udp_csum: bool,
        mtu: u32,
    ) -> SysResult<()> {
        // No learning (the remote is set, the bridge learns the MACs) and no
        // DF outside: a 1500-byte frame without DF still passes a smaller
        // path, fragmented. A UDP checksum as asked (over an Ethernet
        // underlay: the NIC computes it, and the receiver's checks the
        // packet with it, which spares the inner checksum a pass over the
        // data; not through WireGuard, which would compute it in software).
        // Over IPv6 from the site's address: a packet without a UDP checksum
        // is taken (from a peer that sends none), and sent where `udp_csum`
        // is not set (IPv6 needs both said, see RFC 6935). Inside WireGuard
        // from the inner address (IPv4).
        let mut builder = LinkVxlan::new(name, params.vni)
            .port(params.port)
            .learning(false)
            .df(VxlanDf::Unset);
        builder = match params.local {
            Some(IpAddr::V6(local)) => builder
                .local6(local)
                .udp_zero_csum6_tx(!udp_csum)
                .udp_zero_csum6_rx(true),
            Some(IpAddr::V4(local)) => builder.local(local).udp_csum(udp_csum),
            None => builder.udp_csum(udp_csum),
        };
        if let Some(sport) = params.source_port {
            builder = builder.port_range(sport, sport.saturating_add(1));
        }
        self.handle
            .link()
            .add(builder.mtu(mtu).build())
            .execute()
            .await
            .map_err(|e| SysError::new(format!("create VXLAN interface {name}"), e))
    }

    async fn tunnel_remote(&self, index: u32) -> SysResult<Option<(IpAddr, Option<u16>)>> {
        // A get of the default entry of the interface itself (NTF_SELF):
        // answered by the VXLAN driver, with its first address.
        let mut msg = NeighbourMessage::default();
        msg.header.family = AddressFamily::Bridge;
        msg.header.ifindex = index;
        msg.header.flags = NeighbourFlags::Own;
        msg.attributes
            .push(NeighbourAttribute::LinkLayerAddress(ALL_ZEROS_MAC.to_vec()));
        let mut req = NetlinkMessage::from(RouteNetlinkMessage::GetNeighbour(msg));
        req.header.flags = NLM_F_REQUEST;
        let fail = |e| SysError::new(format!("read the remote of VXLAN interface {index}"), e);
        let mut handle = self.handle.clone();
        let mut responses = handle.request(req).map_err(fail)?;
        let mut found = None;
        while let Some(resp) = responses.next().await {
            match resp.payload {
                // No entry, or the interface just went.
                NetlinkPayload::Error(err)
                    if err
                        .code
                        .is_some_and(|c| c.get() == -ENOENT || c.get() == -ENODEV) =>
                {
                    return Ok(None);
                }
                NetlinkPayload::Error(err) if err.code.is_some() => {
                    return Err(fail(rtnetlink::Error::NetlinkError(err)));
                }
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewNeighbour(m)) => {
                    found = parse_remote(&m).map(|(_, address, port)| (address, port));
                }
                _ => {}
            }
        }
        Ok(found)
    }

    async fn set_tunnel_remote(
        &self,
        index: u32,
        name: &str,
        own_port: u16,
        remote: Option<SocketAddr>,
    ) -> SysResult<()> {
        let fail = |e: rtnetlink::Error| match remote {
            Some(r) => SysError::new(
                format!("set the remote of VXLAN interface {name} to {r}"),
                e,
            ),
            None => SysError::new(format!("remove the remote of VXLAN interface {name}"), e),
        };
        let Some(remote) = remote else {
            // Without an address: the whole entry goes.
            return self
                .neighbour(
                    RouteNetlinkMessage::DelNeighbour(fdb_message(index, None)),
                    0,
                )
                .await
                .or_else(ignore_enoent)
                .map_err(fail);
        };
        // The kernel never replaces the default entry of a VXLAN interface:
        // the new address is appended, then the old ones go (no gap, at most
        // a frame sent twice).
        let old: Vec<(IpAddr, Option<u16>)> = self
            .tunnel_remotes()
            .await?
            .remove(&index)
            .unwrap_or_default();
        self.neighbour(
            RouteNetlinkMessage::NewNeighbour(fdb_message(index, Some(remote))),
            NLM_F_CREATE | NLM_F_APPEND,
        )
        .await
        .map_err(fail)?;
        for (address, port) in old {
            let gone = SocketAddr::new(address, port.unwrap_or(own_port));
            if gone == remote {
                continue;
            }
            self.neighbour(
                RouteNetlinkMessage::DelNeighbour(fdb_message(index, Some(gone))),
                0,
            )
            .await
            .or_else(ignore_enoent)
            .map_err(fail)?;
        }
        Ok(())
    }

    async fn create_veth(&self, name: &str, peer: &str, mac: [u8; 6]) -> SysResult<()> {
        // Down at first: the reconciliation sets it up once it is in place.
        self.handle
            .link()
            .add(LinkVeth::new(name, peer).address(mac.to_vec()).build())
            .execute()
            .await
            .map_err(|e| SysError::new(format!("create veth pair {name} / {peer}"), e))
    }

    async fn delete_link(&self, index: u32) -> SysResult<()> {
        self.handle
            .link()
            .del(index)
            .execute()
            .await
            .map_err(|e| SysError::new(format!("delete interface #{index}"), e))
    }

    async fn label_new(&self, name: &str, alias: &str) -> SysResult<()> {
        self.label(name, alias).await
    }

    async fn update_link(&self, index: u32, update: &LinkUpdate) -> SysResult<()> {
        let mut builder = LinkUnspec::new_with_index(index);
        match update.up {
            Some(true) => builder = builder.up(),
            Some(false) => builder = builder.down(),
            None => {}
        }
        match update.master {
            Some(Some(master)) => builder = builder.controller(master),
            Some(None) => builder = builder.nocontroller(),
            None => {}
        }
        if let Some(mtu) = update.mtu {
            builder = builder.mtu(mtu);
        }
        if let Some(alias) = &update.alias {
            builder = builder.alias(alias.clone());
        }
        self.handle
            .link()
            .set(builder.build())
            .execute()
            .await
            .map_err(|e| SysError::new(format!("change interface #{index} ({update:?})"), e))
    }

    async fn set_port_isolated(&self, index: u32, isolated: bool) -> SysResult<()> {
        let msg = LinkBridgePort::new(index).isolated(isolated).build();
        self.handle
            .link()
            .set_port(msg)
            .execute()
            .await
            .map_err(|e| SysError::new(format!("set isolation of port #{index}"), e))
    }

    async fn add_vlans(
        &self,
        index: u32,
        bridge_self: bool,
        vlans: &[(u16, VlanFlags)],
    ) -> SysResult<()> {
        if vlans.is_empty() {
            return Ok(());
        }
        self.handle
            .link()
            .set(vlan_message(index, bridge_self, vlans))
            .execute()
            .await
            .map_err(|e| SysError::new(format!("add VLANs to interface #{index}"), e))
    }

    async fn flush_fdb(&self, bridge: u32, name: &str) -> SysResult<()> {
        let msg = LinkBridge::new(name).index(bridge).fdb_flush().build();
        self.handle
            .link()
            .change(msg)
            .execute()
            .await
            .map_err(|e| SysError::new(format!("flush learned MAC addresses of {name}"), e))
    }

    async fn del_vlans(&self, index: u32, bridge_self: bool, vids: &[u16]) -> SysResult<()> {
        if vids.is_empty() {
            return Ok(());
        }
        let entries: Vec<(u16, VlanFlags)> = vids.iter().map(|v| (*v, VlanFlags::TAGGED)).collect();
        self.handle
            .link()
            .del_with_message(vlan_message(index, bridge_self, &entries))
            .execute()
            .await
            .map_err(|e| SysError::new(format!("remove VLANs from interface #{index}"), e))
    }

    async fn create_wireguard(&self, name: &str, mtu: u32) -> SysResult<()> {
        self.wg_create(name, mtu).await
    }

    async fn wireguard(&self, index: u32) -> SysResult<Option<super::WgDevice>> {
        self.wg_device(index).await
    }

    async fn set_wireguard(
        &self,
        index: u32,
        name: &str,
        private_key: &crate::identity::WgSecret,
        port: u16,
    ) -> SysResult<()> {
        self.wg_set_device(index, name, private_key, port).await
    }

    async fn set_wg_peers(
        &self,
        index: u32,
        name: &str,
        upsert: &[super::WgPeerSet],
        remove: &[super::WgKey],
    ) -> SysResult<()> {
        self.wg_set_peers(index, name, upsert, remove).await
    }

    async fn add_inner_address(&self, index: u32, name: &str, address: Ipv4Addr) -> SysResult<()> {
        self.wg_add_address(index, name, address).await
    }

    async fn del_inner_address(&self, index: u32, name: &str, address: Ipv4Addr) -> SysResult<()> {
        self.wg_del_address(index, name, address).await
    }

    async fn set_inner_route(
        &self,
        index: u32,
        name: &str,
        address: Ipv4Addr,
        add: bool,
        mtu: Option<u16>,
    ) -> SysResult<()> {
        self.wg_route(index, name, address, add, mtu).await
    }

    fn wireguard_unavailable(&self) -> Option<String> {
        self.wg_missing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    use rtnetlink::packet_route::AddressFamily;
    use rtnetlink::packet_route::link::{InfoBridge, InfoKind, InfoVxlan};
    use std::time::Duration;

    use rtnetlink::packet_route::neighbour::{
        NeighbourAddress, NeighbourAttribute, NeighbourCacheInfo, NeighbourFlags, NeighbourMessage,
        NeighbourState,
    };

    use super::{
        BridgeOptions, Neighbour, VxlanParams, bridge_info, fdb_message, is_global_or_ula,
        parse_bridge, parse_neigh, parse_remote, parse_vxlan, probe_message,
    };
    use crate::desired::BRIDGE_OPTIONS;

    #[test]
    fn kind_names_match_kernel() {
        assert_eq!(InfoKind::Vxlan.to_string(), "vxlan");
        assert_eq!(InfoKind::Bridge.to_string(), "bridge");
    }

    #[test]
    fn a_vxlan_dump_gives_the_parameters() {
        let fixed = [
            InfoVxlan::Id(0x00ab_cdef),
            InfoVxlan::Port(51822),
            InfoVxlan::PortRange((51822, 51823)),
            InfoVxlan::Learning(false),
        ];
        assert_eq!(
            parse_vxlan(&fixed),
            VxlanParams {
                vni: 0x00ab_cdef,
                port: 51822,
                source_port: Some(51822),
                local: None,
            }
        );
        // Over IPv6: its own address; inside WireGuard its inner one.
        let six = [
            InfoVxlan::Id(7),
            InfoVxlan::Port(51822),
            InfoVxlan::Local6("2001:db8::1".parse().unwrap()),
        ];
        assert_eq!(
            parse_vxlan(&six).local,
            Some("2001:db8::1".parse().unwrap())
        );
        let inner = [
            InfoVxlan::Id(7),
            InfoVxlan::Local("240.1.2.3".parse().unwrap()),
        ];
        assert_eq!(
            parse_vxlan(&inner).local,
            Some("240.1.2.3".parse().unwrap())
        );
        // The kernel dumps (0, 0) without a range: a port per flow.
        let per_flow = [
            InfoVxlan::Id(7),
            InfoVxlan::Port(51822),
            InfoVxlan::PortRange((0, 0)),
        ];
        assert_eq!(parse_vxlan(&per_flow).source_port, None);
    }

    #[test]
    fn only_the_default_entry_of_a_vxlan_is_its_remote() {
        let mut own = NeighbourMessage::default();
        own.header.family = AddressFamily::Bridge;
        own.header.ifindex = 9;
        own.attributes = vec![
            NeighbourAttribute::LinkLayerAddress(vec![0; 6]),
            // As the kernel sends it in a bridge message: plain bytes.
            NeighbourAttribute::Destination(NeighbourAddress::Other(vec![10, 0, 0, 2])),
            NeighbourAttribute::Port(4000),
        ];
        assert_eq!(
            parse_remote(&own),
            Some((9, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), Some(4000)))
        );
        // An IPv6 one: 16 bytes.
        let mut six = own.clone();
        six.attributes[1] = NeighbourAttribute::Destination(NeighbourAddress::Other(
            "2001:db8::2".parse::<Ipv6Addr>().unwrap().octets().to_vec(),
        ));
        assert_eq!(
            parse_remote(&six),
            Some((9, "2001:db8::2".parse().unwrap(), Some(4000)))
        );
        // And the entry for it.
        let remote: SocketAddr = "[2001:db8::2]:4000".parse().unwrap();
        assert!(fdb_message(9, Some(remote)).attributes.contains(
            &NeighbourAttribute::Destination(NeighbourAddress::Inet6(
                "2001:db8::2".parse().unwrap()
            ))
        ));
        assert!(is_global_or_ula("2001:db8::2".parse().unwrap()));
        assert!(is_global_or_ula("fd00::1".parse().unwrap()));
        assert!(!is_global_or_ula("fe80::1".parse().unwrap()));
        assert!(!is_global_or_ula("::1".parse().unwrap()));
        // A MAC the bridge learned behind the tunnel: no destination.
        let mut learned = own.clone();
        learned.attributes = vec![NeighbourAttribute::LinkLayerAddress(vec![2, 0, 0, 0, 0, 1])];
        assert_eq!(parse_remote(&learned), None);
    }

    #[test]
    fn an_arp_entry_answered_if_confirmed_since_it_was_asked() {
        let mac = [2, 0, 0, 0, 0, 0x21];
        // As the kernel sends it: confirmed 0.5 s, updated 1.5 s ago (in
        // ticks of 10 ms).
        let mut msg = NeighbourMessage::default();
        msg.header.family = AddressFamily::Inet;
        msg.header.state = NeighbourState::Reachable;
        let info: Vec<u8> = [50u32, 0, 150, 1]
            .iter()
            .flat_map(|v| v.to_ne_bytes())
            .collect();
        msg.attributes = vec![
            NeighbourAttribute::Destination(NeighbourAddress::Inet(Ipv4Addr::new(10, 44, 0, 3))),
            NeighbourAttribute::LinkLayerAddress(mac.to_vec()),
            NeighbourAttribute::CacheInfo(NeighbourCacheInfo::parse(&info).unwrap()),
        ];
        let entry = parse_neigh(&msg);
        assert_eq!(
            (entry.lladdr, entry.confirmed, entry.updated),
            (
                Some(mac),
                Duration::from_millis(500),
                Duration::from_millis(1500)
            )
        );
        let asked = Duration::from_secs(2);
        assert_eq!(entry.answer(asked), Some(mac));
        // Confirmed before it was asked: no answer, in any valid state.
        for state in [
            NeighbourState::Reachable,
            NeighbourState::Stale,
            NeighbourState::Delay,
            NeighbourState::Probe,
        ] {
            let old = Neighbour {
                state,
                confirmed: Duration::from_secs(30),
                ..entry
            };
            assert_eq!(old.answer(asked), None, "{state}");
        }
        // Still asked by broadcast, or given up: no MAC address, no answer.
        for state in [NeighbourState::Incomplete, NeighbourState::Failed] {
            let none = Neighbour {
                state,
                lladdr: None,
                ..entry
            };
            assert_eq!(none.answer(asked), None, "{state}");
        }
        // Set by hand: there, never asked.
        let fixed = Neighbour {
            state: NeighbourState::Permanent,
            confirmed: Duration::from_secs(3600),
            ..entry
        };
        assert_eq!(fixed.answer(asked), Some(mac));
    }

    #[test]
    fn an_entry_with_a_mac_address_is_probed_any_other_used() {
        let address = Ipv4Addr::new(10, 44, 0, 3);
        let mac = [2, 0, 0, 0, 0, 0x21];
        let entry = Neighbour {
            state: NeighbourState::Stale,
            lladdr: Some(mac),
            confirmed: Duration::from_secs(90),
            updated: Duration::from_secs(60),
        };
        // Known: PROBE at its MAC address (unicast).
        let probe = probe_message(7, address, Some(&entry)).unwrap();
        assert_eq!(
            (probe.header.ifindex, probe.header.state, probe.header.flags),
            (7, NeighbourState::Probe, NeighbourFlags::empty())
        );
        assert!(
            probe
                .attributes
                .contains(&NeighbourAttribute::LinkLayerAddress(mac.to_vec()))
        );
        // Unknown or failed: used, asked by broadcast.
        let failed = Neighbour {
            state: NeighbourState::Failed,
            lladdr: None,
            ..entry
        };
        for now in [None, Some(&failed)] {
            let used = probe_message(7, address, now).unwrap();
            assert_eq!(
                (used.header.state, used.header.flags),
                (NeighbourState::None, NeighbourFlags::Use)
            );
            assert_eq!(
                used.attributes,
                [NeighbourAttribute::Destination(NeighbourAddress::Inet(
                    address
                ))]
            );
        }
        // Set by hand: left alone.
        let fixed = Neighbour {
            state: NeighbourState::Permanent,
            ..entry
        };
        assert!(probe_message(7, address, Some(&fixed)).is_none());
    }

    #[test]
    fn per_vlan_counters_need_both_options() {
        let created = bridge_info(&BRIDGE_OPTIONS, true);
        assert!(created.contains(&InfoBridge::VlanStatsEnabled(true)));
        assert!(created.contains(&InfoBridge::VlanStatsPerPort(true)));
        assert_eq!(parse_bridge(&created), BRIDGE_OPTIONS);
        // A change never sends the per-port part: the kernel refuses it
        // while ports have VLANs.
        let changed = bridge_info(&BRIDGE_OPTIONS, false);
        assert!(
            !changed
                .iter()
                .any(|i| matches!(i, InfoBridge::VlanStatsPerPort(_)))
        );
        let only_enabled = [InfoBridge::VlanStatsEnabled(true)];
        assert!(!parse_bridge(&only_enabled).vlan_stats);
        let without = BridgeOptions {
            vlan_stats: false,
            ..BRIDGE_OPTIONS
        };
        assert_eq!(parse_bridge(&bridge_info(&without, true)), without);
    }

    /// The tunnels over IPv6 in the kernel: made with their own address,
    /// read back with it (their family), their remote of IPv6 set, read
    /// and moved in place.
    mod in_kernel {
        use super::*;
        use crate::sys::{LinkKind, NetOps as _};

        #[test]
        #[ignore = "needs CAP_NET_ADMIN"]
        fn a_tunnel_over_ipv6_keeps_its_address_and_remote() {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let net = super::super::Netlink::connect().unwrap();
                let local: Ipv6Addr = "fd98::1".parse().unwrap();
                let params = VxlanParams {
                    vni: 4711,
                    port: 47911,
                    source_port: None,
                    local: Some(local.into()),
                };
                net.create_vxlan("wl6vt", &params, false, 1450)
                    .await
                    .unwrap();
                let link = net
                    .links()
                    .await
                    .unwrap()
                    .into_iter()
                    .find(|l| l.name == "wl6vt")
                    .unwrap();
                let read = match link.kind {
                    LinkKind::Vxlan(p) => p,
                    other => panic!("not a VXLAN interface: {other:?}"),
                };
                // (The interface goes with the container of the test.)
                {
                    assert_eq!(read, params, "read back with its address");
                    let first: SocketAddr = "[fd98::2]:47911".parse().unwrap();
                    net.set_tunnel_remote(link.index, "wl6vt", 47911, Some(first))
                        .await
                        .unwrap();
                    assert_eq!(
                        net.tunnel_remote(link.index).await.unwrap(),
                        Some((first.ip(), None))
                    );
                    let moved: SocketAddr = "[fd98::3]:40000".parse().unwrap();
                    net.set_tunnel_remote(link.index, "wl6vt", 47911, Some(moved))
                        .await
                        .unwrap();
                    assert_eq!(
                        net.tunnel_remote(link.index).await.unwrap(),
                        Some((moved.ip(), Some(40000)))
                    );
                    assert_eq!(
                        net.tunnel_remotes()
                            .await
                            .unwrap()
                            .get(&link.index)
                            .cloned(),
                        Some(vec![(moved.ip(), Some(40000))])
                    );
                }
                net.delete_link(link.index).await.unwrap();
            });
        }
    }
}
