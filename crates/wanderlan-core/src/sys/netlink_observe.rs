//! [`ObserveOps`] with rtnetlink (RTM_GETNEIGH dumps and RTNLGRP_NEIGH,
//! RTM_GETSTATS dumps for the per-VLAN counters, RTM_GETROUTE lookups,
//! RTNLGRP_LINK and the groups of the addresses for the link watch).

use futures_util::StreamExt as _;
use rtnetlink::packet_core::{NLM_F_DUMP, NLM_F_REQUEST, NetlinkMessage, NetlinkPayload};
use rtnetlink::packet_route::address::{AddressAttribute, AddressFlags, AddressMessage};
use rtnetlink::packet_route::link::{LinkAttribute, LinkFlags, LinkMessage};
use rtnetlink::packet_route::neighbour::{
    NeighbourAddress, NeighbourAttribute, NeighbourFlags, NeighbourMessage, NeighbourState,
};
use rtnetlink::packet_route::route::{RouteAddress, RouteAttribute, RouteMessage};
use rtnetlink::packet_route::stats::{
    BridgeXstat, LinkXstatGroup, StatsAttribute, StatsFilterMask, StatsMessage,
};
use rtnetlink::packet_route::{AddressFamily, RouteNetlinkMessage};
use rtnetlink::sys::AsyncSocket as _;
use rtnetlink::{MulticastGroup, new_multicast_connection};
use tokio::sync::mpsc;

use super::linux::LinuxSystem;
use super::netlink::Netlink;
use super::observe::{FdbEntry, FdbEvent, LinkChange, LinkEvent, ObserveOps, VlanCounters};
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
    let mut updated_secs = None;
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
                updated_secs = Some(u64::from(ci.updated) / USER_HZ);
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
        updated_secs,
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

impl ObserveOps for Netlink {
    async fn output_interface(
        &self,
        dst: std::net::IpAddr,
        src: Option<std::net::IpAddr>,
    ) -> SysResult<Option<u32>> {
        use std::net::IpAddr;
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
                    return Ok(oif_of(&m));
                }
                _ => {}
            }
        }
        Ok(None)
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

    use rtnetlink::packet_route::route::{RouteAttribute, RouteMessage};

    use super::{VlanCounters, oif_of, parse_vlan_stats};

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
