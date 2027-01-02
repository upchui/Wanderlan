//! [`ObserveOps`] with rtnetlink (RTM_GETNEIGH dumps and RTNLGRP_NEIGH,
//! RTM_GETSTATS dumps for the per-VLAN counters, RTM_GETROUTE lookups,
//! RTNLGRP_LINK and the groups of the addresses for the link watch).

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use futures_util::StreamExt as _;
use rtnetlink::packet_core::{
    DefaultNla, NLM_F_ACK, NLM_F_DUMP, NLM_F_REQUEST, NetlinkMessage, NetlinkPayload,
};
use rtnetlink::packet_route::address::{AddressAttribute, AddressFlags, AddressMessage};
use rtnetlink::packet_route::link::{LinkAttribute, LinkFlags, LinkMessage};
use rtnetlink::packet_route::neighbour::{
    NeighbourAddress, NeighbourAttribute, NeighbourFlags, NeighbourMessage, NeighbourState,
};
use rtnetlink::packet_route::route::{RouteAddress, RouteAttribute, RouteMessage, RouteMetric};
use rtnetlink::packet_route::stats::{
    BridgeXstat, LinkXstatGroup, StatsAttribute, StatsFilterMask, StatsMessage,
};
use rtnetlink::packet_route::{AddressFamily, RouteNetlinkMessage};
use rtnetlink::sys::AsyncSocket as _;
use rtnetlink::{MulticastGroup, new_multicast_connection};
use tokio::sync::mpsc;

use super::linux::LinuxSystem;
use super::netlink::Netlink;
use super::observe::{
    FdbEntry, FdbEvent, LinkChange, LinkEvent, ObserveOps, RoutePath, VlanCounters,
};
use super::{SysError, SysResult};

/// Kernel ticks per second of `NDA_CACHEINFO` (USER_HZ).
const USER_HZ: u64 = 100;
/// Receive buffer of the FDB watch socket.
const FDB_RX_BUFFER: usize = 4 * 1024 * 1024;
/// FDB events waiting for the loop guard at most.
const FDB_EVENTS: usize = 8192;
/// Link events waiting for the link watch at most (more are dropped: a
/// burst makes the networks reconcile all the same).
const LINK_EVENTS: usize = 1024;
/// Receive buffer of the link watch socket (containers starting, a new
/// IPv6 prefix: bursts of messages).
const LINK_RX_BUFFER: usize = 1024 * 1024;

/// A link event of a new or changed interface.
fn link_new(msg: &LinkMessage) -> LinkEvent {
    let mut name = None;
    let mut master = None;
    let mut alias = None;
    for attr in &msg.attributes {
        match attr {
            LinkAttribute::IfName(n) => name = Some(n.clone()),
            LinkAttribute::Controller(m) => master = Some(*m),
            LinkAttribute::IfAlias(a) => alias = Some(a.as_str()),
            _ => {}
        }
    }
    let flags = msg.header.flags;
    LinkEvent {
        index: msg.header.index,
        name,
        change: LinkChange::New {
            up: flags.contains(LinkFlags::Up) && flags.contains(LinkFlags::Running),
            admin_up: flags.contains(LinkFlags::Up),
            master,
            owned: crate::desired::is_owner_alias(alias),
        },
    }
}

/// A link event of an address that came or went; `None` without one.
fn link_addr(msg: &AddressMessage, added: bool) -> Option<LinkEvent> {
    let mut local = None;
    let mut address = None;
    let mut name = None;
    let mut tentative = false;
    for attr in &msg.attributes {
        match attr {
            AddressAttribute::Local(ip) => local = Some(*ip),
            AddressAttribute::Address(ip) => address = Some(*ip),
            AddressAttribute::Label(l) => name = Some(l.clone()),
            AddressAttribute::Flags(f) => tentative = f.contains(AddressFlags::Tentative),
            _ => {}
        }
    }
    Some(LinkEvent {
        index: msg.header.index,
        // (An IPv4 label is the name of the interface, or that and an alias
        // after a colon.)
        name: name.map(|n| n.split(':').next().unwrap_or_default().to_string()),
        change: LinkChange::Addr {
            address: local.or(address)?,
            added,
            tentative,
        },
    })
}

/// The link event of a message of the link watch, if it is one.
fn link_event(payload: NetlinkPayload<RouteNetlinkMessage>) -> Option<LinkEvent> {
    let msg = match payload {
        NetlinkPayload::InnerMessage(msg) => msg,
        // The buffer of the socket overflowed (ENOBUFS): messages were lost.
        NetlinkPayload::Overrun(_) => {
            return Some(LinkEvent {
                index: 0,
                name: None,
                change: LinkChange::Lost,
            });
        }
        _ => return None,
    };
    match msg {
        RouteNetlinkMessage::NewLink(m) => Some(link_new(&m)),
        RouteNetlinkMessage::DelLink(m) => Some(LinkEvent {
            change: LinkChange::Del,
            ..link_new(&m)
        }),
        RouteNetlinkMessage::NewAddress(m) => link_addr(&m, true),
        RouteNetlinkMessage::DelAddress(m) => link_addr(&m, false),
        _ => None,
    }
}

/// Parses a bridge FDB message; `None` for other neighbour messages.
fn parse(msg: &NeighbourMessage) -> Option<FdbEntry> {
    if msg.header.family != AddressFamily::Bridge {
        return None;
    }
    let mut mac = None;
    let mut vlan = None;
    let mut bridge = None;
    let mut updated = None;
    for attr in &msg.attributes {
        match attr {
            NeighbourAttribute::LinkLayerAddress(addr) => {
                mac = <[u8; 6]>::try_from(addr.as_slice()).ok();
            }
            NeighbourAttribute::Destination(NeighbourAddress::Other(addr)) if mac.is_none() => {
                mac = <[u8; 6]>::try_from(addr.as_slice()).ok();
            }
            NeighbourAttribute::Vlan(v) => vlan = Some(*v),
            NeighbourAttribute::Controller(m) => bridge = Some(*m),
            NeighbourAttribute::CacheInfo(ci) => {
                updated = Some(Duration::from_millis(
                    u64::from(ci.updated) * 1000 / USER_HZ,
                ));
            }
            _ => {}
        }
    }
    // Entries of the port device itself (NTF_SELF) are not bridge entries.
    if bridge.is_none() && !msg.header.flags.contains(NeighbourFlags::Controller) {
        return None;
    }
    Some(FdbEntry {
        mac: mac?,
        vlan,
        port: msg.header.ifindex,
        bridge,
        permanent: matches!(
            msg.header.state,
            NeighbourState::Permanent | NeighbourState::Noarp
        ),
        updated,
    })
}

/// The per-VLAN counters of one bridge port in a stats message.
fn parse_vlan_stats(msg: &StatsMessage) -> Vec<VlanCounters> {
    let port = msg.header.ifindex;
    msg.attributes
        .iter()
        .filter_map(|a| match a {
            StatsAttribute::LinkXstatsPort(groups) => Some(groups),
            _ => None,
        })
        .flatten()
        .filter_map(|g| match g {
            LinkXstatGroup::Bridge(x) => Some(x),
            _ => None,
        })
        .flatten()
        .filter_map(|x| match x {
            BridgeXstat::Vlan(v) => Some(VlanCounters {
                port,
                vid: v.vid,
                rx_bytes: v.rx_bytes,
                rx_packets: v.rx_packets,
                tx_bytes: v.tx_bytes,
                tx_packets: v.tx_packets,
            }),
            _ => None,
        })
        .collect()
}

/// The output interface of a route lookup answer.
fn oif_of(msg: &RouteMessage) -> Option<u32> {
    msg.attributes.iter().find_map(|a| match a {
        RouteAttribute::Oif(index) => Some(*index),
        _ => None,
    })
}

fn route_request(dst: IpAddr, src: Option<IpAddr>) -> RouteMessage {
    let address = |a: IpAddr| match a {
        IpAddr::V4(a) => RouteAddress::Inet(a),
        IpAddr::V6(a) => RouteAddress::Inet6(a),
    };
    let full = if dst.is_ipv6() { 128 } else { 32 };
    let mut msg = RouteMessage::default();
    msg.header.address_family = if dst.is_ipv6() {
        AddressFamily::Inet6
    } else {
        AddressFamily::Inet
    };
    msg.header.destination_prefix_length = full;
    msg.attributes
        .push(RouteAttribute::Destination(address(dst)));
    if let Some(src) = src.filter(|s| s.is_ipv6() == dst.is_ipv6()) {
        msg.header.source_prefix_length = full;
        msg.attributes.push(RouteAttribute::Source(address(src)));
    }
    msg
}

// linux/rtnetlink.h. The two ports are in network byte order. On a
// lane these are the ports at route selection, before tc rewrites them.
fn udp_request(dst: SocketAddr, src: Option<IpAddr>, sport: Option<u16>) -> RouteMessage {
    const RTA_IP_PROTO: u16 = 27;
    const RTA_SPORT: u16 = 28;
    const RTA_DPORT: u16 = 29;
    let mut msg = route_request(dst.ip(), src);
    let mut add = |kind, value| {
        msg.attributes
            .push(RouteAttribute::Other(DefaultNla::new(kind, value)));
    };
    add(RTA_IP_PROTO, vec![17]); // UDP
    if let Some(port) = sport {
        add(RTA_SPORT, port.to_be_bytes().to_vec());
    }
    add(RTA_DPORT, dst.port().to_be_bytes().to_vec());
    msg
}

/// A successful lookup without RTAX_MTU uses the MTU of its output link.
/// A missing route, missing link or invalid metric gives no such evidence.
fn udp_path(msg: &RouteMessage) -> Option<(RoutePath, Option<u16>)> {
    let mut path = RoutePath {
        index: oif_of(msg).filter(|i| *i != 0)?,
        table: u32::from(msg.header.table),
        source: None,
        gateway: None,
    };
    let mut mtu = None;
    for attr in &msg.attributes {
        match attr {
            RouteAttribute::Table(t) => path.table = *t,
            RouteAttribute::PrefSource(RouteAddress::Inet(a)) => path.source = Some((*a).into()),
            RouteAttribute::PrefSource(RouteAddress::Inet6(a)) => path.source = Some((*a).into()),
            RouteAttribute::Gateway(RouteAddress::Inet(a)) => path.gateway = Some((*a).into()),
            RouteAttribute::Gateway(RouteAddress::Inet6(a)) => path.gateway = Some((*a).into()),
            RouteAttribute::Metrics(metrics) => {
                for metric in metrics {
                    if let RouteMetric::Mtu(m) = metric {
                        mtu = Some(u16::try_from(*m).ok().filter(|v| *v != 0)?);
                    }
                }
            }
            _ => {}
        }
    }
    Some((path, mtu))
}

impl Netlink {
    async fn lookup_route(
        &self,
        dst: IpAddr,
        msg: RouteMessage,
    ) -> SysResult<Option<RouteMessage>> {
        // A lookup, not a dump: one answer.
        let mut req = NetlinkMessage::from(RouteNetlinkMessage::GetRoute(msg));
        req.header.flags = NLM_F_REQUEST;
        let mut handle = self.handle().clone();
        let mut responses = handle
            .request(req)
            .map_err(|e| SysError::new(format!("look up the route to {dst}"), e))?;
        while let Some(resp) = responses.next().await {
            match resp.payload {
                // No route (unreachable, a source that is not ours, ...).
                NetlinkPayload::Error(err) if err.code.is_some() => return Ok(None),
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRoute(m)) => {
                    return Ok(Some(m));
                }
                _ => {}
            }
        }
        Ok(None)
    }

    /// The bridge forgets `entry`, one it learned: only at the port it has
    /// there, so not where the address moved meanwhile. (Its watch tells of
    /// it, [`FdbEvent::Removed`].)
    pub async fn forget_fdb(&self, entry: &FdbEntry) -> SysResult<()> {
        let mut msg = NeighbourMessage::default();
        msg.header.family = AddressFamily::Bridge;
        msg.header.ifindex = entry.port;
        msg.header.flags = NeighbourFlags::Controller;
        msg.attributes
            .push(NeighbourAttribute::LinkLayerAddress(entry.mac.to_vec()));
        msg.attributes
            .extend(entry.vlan.map(NeighbourAttribute::Vlan));
        let mut req = NetlinkMessage::from(RouteNetlinkMessage::DelNeighbour(msg));
        req.header.flags = NLM_F_REQUEST | NLM_F_ACK;
        let fail = |e| SysError::new("forget a learned MAC address", e);
        let mut handle = self.handle().clone();
        let mut responses = handle.request(req).map_err(fail)?;
        while let Some(resp) = responses.next().await {
            if let NetlinkPayload::Error(err) = resp.payload
                && err.code.is_some()
            {
                return Err(fail(rtnetlink::Error::NetlinkError(err)));
            }
        }
        Ok(())
    }

    /// Fresh RTM_GETROUTE for an outer UDP packet, including the kernel's
    /// cached PMTU where it differs from the MTU of the output interface.
    pub async fn udp_route(
        &self,
        dst: SocketAddr,
        src: Option<IpAddr>,
        sport: Option<u16>,
    ) -> SysResult<Option<(RoutePath, Option<u16>)>> {
        let msg = udp_request(dst, src, sport);
        let Some(reply) = self.lookup_route(dst.ip(), msg).await? else {
            return Ok(None);
        };
        Ok(udp_path(&reply).map(|(mut path, mtu)| {
            path.source = src.or(path.source);
            (path, mtu)
        }))
    }
}

impl ObserveOps for Netlink {
    async fn output_interface(&self, dst: IpAddr, src: Option<IpAddr>) -> SysResult<Option<u32>> {
        let msg = route_request(dst, src);
        Ok(self.lookup_route(dst, msg).await?.as_ref().and_then(oif_of))
    }

    async fn vlan_stats(&self) -> SysResult<Vec<VlanCounters>> {
        let _dump = self.dump_guard().await;
        let mut msg = StatsMessage::default();
        msg.header.filter_mask = StatsFilterMask::LinkXstatsPort;
        let mut req = NetlinkMessage::from(RouteNetlinkMessage::GetStats(msg));
        req.header.flags = NLM_F_REQUEST | NLM_F_DUMP;
        let mut handle = self.handle().clone();
        let mut responses = handle
            .request(req)
            .map_err(|e| SysError::new("read the VLAN counters", e))?;
        let mut out = Vec::new();
        while let Some(resp) = responses.next().await {
            match resp.payload {
                NetlinkPayload::Error(err) if err.code.is_some() => {
                    return Err(SysError::new(
                        "read the VLAN counters",
                        rtnetlink::Error::NetlinkError(err),
                    ));
                }
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewStats(m)) => {
                    out.extend(parse_vlan_stats(&m));
                }
                _ => {}
            }
        }
        Ok(out)
    }

    async fn fdb(&self) -> SysResult<Vec<FdbEntry>> {
        let _dump = self.dump_guard().await;
        let mut msg = NeighbourMessage::default();
        msg.header.family = AddressFamily::Bridge;
        let mut req = NetlinkMessage::from(RouteNetlinkMessage::GetNeighbour(msg));
        req.header.flags = NLM_F_REQUEST | NLM_F_DUMP;
        let mut handle = self.handle().clone();
        let mut responses = handle
            .request(req)
            .map_err(|e| SysError::new("list bridge FDB", e))?;
        let mut out = Vec::new();
        while let Some(resp) = responses.next().await {
            match resp.payload {
                NetlinkPayload::Error(err) if err.code.is_some() => {
                    return Err(SysError::new(
                        "list bridge FDB",
                        rtnetlink::Error::NetlinkError(err),
                    ));
                }
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewNeighbour(m)) => {
                    out.extend(parse(&m));
                }
                _ => {}
            }
        }
        Ok(out)
    }

    fn watch_fdb(&self) -> SysResult<mpsc::Receiver<FdbEvent>> {
        let (mut connection, handle, mut messages) =
            new_multicast_connection(&[MulticastGroup::Neigh])
                .map_err(|e| SysError::new("watch bridge FDB", e))?;
        // A broadcast storm produces FDB updates faster than they can be read.
        // A large buffer keeps most of them; without ENOBUFS the kernel drops
        // the rest silently instead of reporting an error.
        let socket = connection.socket_mut().socket_mut();
        if let Err(e) = socket.set_rx_buf_sz(FDB_RX_BUFFER) {
            tracing::warn!("cannot enlarge the FDB watch buffer: {e}");
        }
        if let Err(e) = socket.set_no_enobufs(true) {
            tracing::warn!("cannot set NETLINK_NO_ENOBUFS on the FDB watch socket: {e}");
        }
        // Bounded: in a storm events are dropped here instead of piling up
        // in memory (a real loop still makes far more than enough).
        let (tx, rx) = mpsc::channel(FDB_EVENTS);
        // The connection runs in the same task as the forwarding, so both end
        // together once the receiver is dropped.
        tokio::spawn(async move {
            let _handle = handle;
            let forward = async {
                let mut dropped: u64 = 0;
                while let Some((msg, _)) = messages.next().await {
                    let event = match msg.payload {
                        NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewNeighbour(m)) => {
                            parse(&m).map(FdbEvent::Learned)
                        }
                        NetlinkPayload::InnerMessage(RouteNetlinkMessage::DelNeighbour(m)) => {
                            parse(&m).map(|e| FdbEvent::Removed {
                                mac: e.mac,
                                vlan: e.vlan,
                                bridge: e.bridge,
                            })
                        }
                        _ => None,
                    };
                    let Some(event) = event else { continue };
                    match tx.try_send(event) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            dropped += 1;
                            if dropped.is_power_of_two() {
                                tracing::debug!("FDB watch: {dropped} events dropped (storm)");
                            }
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => break,
                    }
                }
            };
            tokio::select! {
                () = connection => {}
                () = forward => {}
            }
        });
        Ok(rx)
    }

    fn watch_links(&self) -> SysResult<mpsc::Receiver<LinkEvent>> {
        let (mut connection, handle, mut messages) = new_multicast_connection(&[
            MulticastGroup::Link,
            MulticastGroup::Ipv4Ifaddr,
            MulticastGroup::Ipv6Ifaddr,
        ])
        .map_err(|e| SysError::new("watch the interfaces", e))?;
        // A larger buffer loses fewer messages in a burst; where it still
        // overflows, the kernel says so (ENOBUFS) and the watch reports it
        // ([`LinkChange::Lost`]).
        if let Err(e) = connection
            .socket_mut()
            .socket_mut()
            .set_rx_buf_sz(LINK_RX_BUFFER)
        {
            tracing::debug!("cannot enlarge the link watch buffer: {e}");
        }
        let (tx, rx) = mpsc::channel(LINK_EVENTS);
        // As the FDB watch: both end together once the receiver is dropped.
        tokio::spawn(async move {
            let _handle = handle;
            let forward = async {
                while let Some((msg, _)) = messages.next().await {
                    let Some(event) = link_event(msg.payload) else {
                        continue;
                    };
                    if let Err(mpsc::error::TrySendError::Closed(_)) = tx.try_send(event) {
                        break;
                    }
                }
            };
            tokio::select! {
                () = connection => {}
                () = forward => {}
            }
        });
        Ok(rx)
    }
}

impl ObserveOps for LinuxSystem {
    async fn fdb(&self) -> SysResult<Vec<FdbEntry>> {
        self.net.fdb().await
    }

    async fn vlan_stats(&self) -> SysResult<Vec<VlanCounters>> {
        self.net.vlan_stats().await
    }

    async fn output_interface(
        &self,
        dst: std::net::IpAddr,
        src: Option<std::net::IpAddr>,
    ) -> SysResult<Option<u32>> {
        self.net.output_interface(dst, src).await
    }

    fn watch_fdb(&self) -> SysResult<mpsc::Receiver<FdbEvent>> {
        self.net.watch_fdb()
    }

    fn watch_links(&self) -> SysResult<mpsc::Receiver<LinkEvent>> {
        self.net.watch_links()
    }
}

#[cfg(test)]
mod tests {
    use rtnetlink::packet_route::stats::{
        BridgeVlanXstats, BridgeXstat, LinkXstatGroup, StatsAttribute, StatsMessage,
    };

    use rtnetlink::packet_core::DefaultNla;
    use rtnetlink::packet_route::route::{RouteAddress, RouteAttribute, RouteMessage, RouteMetric};

    use super::{VlanCounters, oif_of, parse_vlan_stats, udp_path, udp_request};

    #[test]
    fn udp_lookup_uses_the_outer_ports_in_network_order() {
        let dst = "192.0.2.1:4660".parse().unwrap();
        let msg = udp_request(dst, None, Some(0x5678));
        let attr = |kind, bytes| RouteAttribute::Other(DefaultNla::new(kind, bytes));
        assert_eq!(
            &msg.attributes[1..],
            &[
                attr(27, vec![17]),
                attr(28, vec![0x56, 0x78]),
                attr(29, vec![0x12, 0x34]),
            ]
        );
        let dst = "[2001:db8::1]:4660".parse().unwrap();
        let msg = udp_request(dst, Some("2001:db8::2".parse().unwrap()), None);
        assert_eq!(msg.header.source_prefix_length, 128);
        assert_eq!(msg.header.destination_prefix_length, 128);
        assert_eq!(
            &msg.attributes[2..],
            &[attr(27, vec![17]), attr(29, vec![0x12, 0x34])]
        );
    }

    #[test]
    fn a_route_without_a_cached_mtu_differs_from_a_failed_lookup() {
        let mut msg = RouteMessage::default();
        assert_eq!(udp_path(&msg), None);
        let gw = "192.0.2.254".parse().unwrap();
        msg.attributes = vec![
            RouteAttribute::Oif(7),
            RouteAttribute::Table(2345),
            RouteAttribute::Gateway(RouteAddress::Inet(gw)),
        ];
        let (path, metric) = udp_path(&msg).unwrap();
        assert_eq!(
            (path.index, path.table, path.gateway),
            (7, 2345, Some(gw.into()))
        );
        assert_eq!(metric, None);
        for (mtu, expected) in [(1492, Some(1492)), (0, None), (65536, None)] {
            msg.attributes.push(RouteAttribute::Metrics(vec![
                RouteMetric::Lock(0),
                RouteMetric::Mtu(mtu),
            ]));
            assert_eq!(udp_path(&msg), expected.map(|n| (path, Some(n))));
            msg.attributes.pop();
        }
    }

    #[test]
    fn the_output_interface_of_a_lookup() {
        let mut msg = RouteMessage::default();
        assert_eq!(oif_of(&msg), None);
        msg.attributes = vec![RouteAttribute::Table(254), RouteAttribute::Oif(4)];
        assert_eq!(oif_of(&msg), Some(4));
    }

    #[test]
    fn vlan_counters_of_a_port() {
        let mut msg = StatsMessage::default();
        msg.header.ifindex = 7;
        let vlan = |vid: u16, rx: u64| {
            let mut v = BridgeVlanXstats::default();
            v.vid = vid;
            v.rx_bytes = rx;
            v.rx_packets = rx / 100;
            v.tx_bytes = 2 * rx;
            v.tx_packets = rx / 50;
            BridgeXstat::Vlan(v)
        };
        msg.attributes = vec![StatsAttribute::LinkXstatsPort(vec![
            LinkXstatGroup::Bridge(vec![vlan(10, 1000), vlan(20, 5000)]),
        ])];
        let got = parse_vlan_stats(&msg);
        assert_eq!(got.len(), 2);
        assert_eq!(
            got[1],
            VlanCounters {
                port: 7,
                vid: 20,
                rx_bytes: 5000,
                rx_packets: 50,
                tx_bytes: 10000,
                tx_packets: 100,
            }
        );
        // Other interfaces (no bridge port) carry no counters.
        assert!(parse_vlan_stats(&StatsMessage::default()).is_empty());
    }
}
