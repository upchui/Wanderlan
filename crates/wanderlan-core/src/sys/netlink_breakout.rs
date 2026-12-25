//! [`BreakoutOps`] for Linux: rtnetlink for the uplinks, rules, routes,
//! addresses and forwarding entries, `nft` for the tables, procfs for the
//! sysctls, the map of the programs for the IPv6 routers they learned.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use futures_util::{StreamExt as _, TryStreamExt as _};
use rtnetlink::packet_core::{
    NLM_F_ACK, NLM_F_CREATE, NLM_F_REPLACE, NLM_F_REQUEST, NetlinkMessage, NetlinkPayload,
};
use rtnetlink::packet_route::address::{AddressAttribute, AddressFlags, AddressScope};
use rtnetlink::packet_route::link::{LinkAttribute, LinkFlags, State};
use rtnetlink::packet_route::neighbour::{
    NeighbourAddress, NeighbourAttribute, NeighbourFlags, NeighbourMessage, NeighbourState,
};
use rtnetlink::packet_route::route::{
    RouteAddress, RouteAttribute, RouteHeader, RouteMessage, RouteProtocol, RouteScope, RouteVia,
};
use rtnetlink::packet_route::rule::{RuleAction, RuleAttribute, RuleMessage};
use rtnetlink::packet_route::{AddressFamily, RouteNetlinkMessage};
use rtnetlink::{IpVersion, RouteMessageBuilder};

use super::breakout::{
    BreakoutOps, BreakoutSpec, BreakoutState, RouteSpec, Router6, RuleSpec, StaticFdb, TABLE,
    Uplink, Uplinks, delete_script, nft_script, parse_flowtable, parse_old_bridge, parse_tables,
    still_open, wanted,
};
use super::linux::LinuxSystem;
use super::netlink::Netlink;
use super::nft_ip::{apply_script, list_tables, nft_json};
use super::{SysError, SysResult};
use crate::breakout::{ROUTER_ADDRESS, RT_PROTOCOL, is_breakout_name};
use crate::fwcheck::strict::GUARD_BIT;

/// Any public address: where the default routes lead (never contacted).
const PROBE4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
/// The same for IPv6.
const PROBE6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
/// `ENOENT`.
const ENOENT: i32 = 2;
/// `EEXIST`.
const EEXIST: i32 = 17;

fn code(e: &rtnetlink::Error) -> Option<i32> {
    match e {
        rtnetlink::Error::NetlinkError(err) => err.code.map(|c| -c.get()),
        _ => None,
    }
}

/// The table of a route or rule message (the attribute for large IDs).
fn route_table(msg: &RouteMessage) -> u32 {
    msg.attributes
        .iter()
        .find_map(|a| match a {
            RouteAttribute::Table(t) => Some(*t),
            _ => None,
        })
        .unwrap_or(u32::from(msg.header.table))
}

fn rule_table(msg: &RuleMessage) -> u32 {
    msg.attributes
        .iter()
        .find_map(|a| match a {
            RuleAttribute::Table(t) => Some(*t),
            _ => None,
        })
        .unwrap_or(u32::from(msg.header.table))
}

fn route_gateway(msg: &RouteMessage) -> Option<IpAddr> {
    msg.attributes.iter().find_map(|a| match a {
        RouteAttribute::Gateway(RouteAddress::Inet(g)) => Some(IpAddr::V4(*g)),
        RouteAttribute::Gateway(RouteAddress::Inet6(g)) => Some(IpAddr::V6(*g)),
        RouteAttribute::Via(RouteVia::Inet6(g)) => Some(IpAddr::V6(*g)),
        _ => None,
    })
}

fn route_oif(msg: &RouteMessage) -> Option<u32> {
    msg.attributes.iter().find_map(|a| match a {
        RouteAttribute::Oif(i) => Some(*i),
        _ => None,
    })
}

fn route_priority(msg: &RouteMessage) -> u32 {
    msg.attributes
        .iter()
        .find_map(|a| match a {
            RouteAttribute::Priority(p) => Some(*p),
            _ => None,
        })
        .unwrap_or(0)
}

fn is_default(msg: &RouteMessage) -> bool {
    msg.header.destination_prefix_length == 0
        && msg.header.kind == rtnetlink::packet_route::route::RouteType::Unicast
}

impl Netlink {
    /// Interface names by index, and the flags up (operationally),
    /// point-to-point and set up (`IFF_UP`, with a carrier or without).
    pub(super) async fn link_flags(&self) -> SysResult<BTreeMap<u32, (String, bool, bool, bool)>> {
        let _dump = self.dump_guard().await;
        let mut stream = self.handle().link().get().execute();
        let mut out = BTreeMap::new();
        while let Some(msg) = stream
            .try_next()
            .await
            .map_err(|e| SysError::new("list network interfaces", e))?
        {
            let mut name = String::new();
            let mut up = false;
            for attr in &msg.attributes {
                match attr {
                    LinkAttribute::IfName(n) => name.clone_from(n),
                    LinkAttribute::OperState(s) => up = matches!(s, State::Up | State::Unknown),
                    _ => {}
                }
            }
            let p2p = msg.header.flags.contains(LinkFlags::Pointopoint)
                || msg.header.flags.contains(LinkFlags::Noarp);
            let admin_up = msg.header.flags.contains(LinkFlags::Up);
            out.insert(msg.header.index, (name, up, p2p, admin_up));
        }
        Ok(out)
    }

    pub(super) async fn dump_routes(&self, v6: bool) -> SysResult<Vec<RouteMessage>> {
        let _dump = self.dump_guard().await;
        let msg = if v6 {
            RouteMessageBuilder::<Ipv6Addr>::new().build()
        } else {
            RouteMessageBuilder::<Ipv4Addr>::new().build()
        };
        let mut stream = self.handle().route().get(msg).execute();
        let mut out = Vec::new();
        while let Some(msg) = stream
            .try_next()
            .await
            .map_err(|e| SysError::new("list routes", e))?
        {
            out.push(msg);
        }
        Ok(out)
    }

    pub(super) async fn dump_rules(&self, v6: bool) -> SysResult<Vec<RuleMessage>> {
        let _dump = self.dump_guard().await;
        let version = if v6 { IpVersion::V6 } else { IpVersion::V4 };
        let mut stream = self.handle().rule().get(version).execute();
        let mut out = Vec::new();
        while let Some(msg) = stream
            .try_next()
            .await
            .map_err(|e| SysError::new("list routing rules", e))?
        {
            out.push(msg);
        }
        Ok(out)
    }

    /// The interface a packet to `dst` leaves by (the policy rules count).
    async fn route_to(&self, dst: IpAddr) -> Option<u32> {
        let msg = match dst {
            IpAddr::V4(a) => RouteMessageBuilder::<Ipv4Addr>::new()
                .destination_prefix(a, 32)
                .build(),
            IpAddr::V6(a) => RouteMessageBuilder::<Ipv6Addr>::new()
                .destination_prefix(a, 128)
                .build(),
        };
        let mut stream = self.handle().route().get(msg).execute();
        match stream.next().await {
            Some(Ok(m)) if m.header.kind == rtnetlink::packet_route::route::RouteType::Unicast => {
                route_oif(&m)
            }
            _ => None,
        }
    }

    /// The uplinks: every interface with its addresses and default route.
    pub async fn uplinks(&self) -> SysResult<Uplinks> {
        let links = self.link_flags().await?;
        let mut by_index: BTreeMap<u32, Uplink> = links
            .iter()
            .map(|(i, (_, up, p2p, admin_up))| {
                (
                    *i,
                    Uplink {
                        up: *up,
                        admin_up: *admin_up,
                        pointopoint: *p2p,
                        ..Uplink::default()
                    },
                )
            })
            .collect();
        {
            let _dump = self.dump_guard().await;
            let mut stream = self.handle().address().get().execute();
            while let Some(msg) = stream
                .try_next()
                .await
                .map_err(|e| SysError::new("list addresses", e))?
            {
                let Some(uplink) = by_index.get_mut(&msg.header.index) else {
                    continue;
                };
                let flags = msg.attributes.iter().find_map(|a| match a {
                    AddressAttribute::Flags(f) => Some(*f),
                    _ => None,
                });
                let unusable = flags.is_some_and(|f| {
                    f.contains(AddressFlags::Tentative) || f.contains(AddressFlags::Dadfailed)
                });
                let address = msg.attributes.iter().find_map(|a| match a {
                    AddressAttribute::Local(ip) => Some(*ip),
                    _ => None,
                });
                let address = address.or_else(|| {
                    msg.attributes.iter().find_map(|a| match a {
                        AddressAttribute::Address(ip) => Some(*ip),
                        _ => None,
                    })
                });
                match address {
                    Some(IpAddr::V4(a)) if msg.header.scope == AddressScope::Universe => {
                        uplink.v4.push(a);
                    }
                    // A global unicast address (2000::/3): a ULA alone
                    // does not reach the internet.
                    Some(IpAddr::V6(a))
                        if msg.header.scope == AddressScope::Universe
                            && !unusable
                            && a.segments()[0] & 0xe000 == 0x2000 =>
                    {
                        uplink.v6.push(a);
                    }
                    _ => {}
                }
            }
        }
        // The interface of the best default route of the main table (IPv4,
        // IPv6).
        let mut main: [Option<(u32, u32)>; 2] = [None; 2];
        for v6 in [false, true] {
            let mut best: BTreeMap<u32, (u32, Option<IpAddr>)> = BTreeMap::new();
            for msg in self.dump_routes(v6).await? {
                if route_table(&msg) != u32::from(RouteHeader::RT_TABLE_MAIN) || !is_default(&msg) {
                    continue;
                }
                let Some(oif) = route_oif(&msg) else { continue };
                let metric = route_priority(&msg);
                if best.get(&oif).is_none_or(|(m, _)| metric < *m) {
                    best.insert(oif, (metric, route_gateway(&msg)));
                }
                let best_of_all = &mut main[usize::from(v6)];
                if best_of_all.is_none_or(|(m, _)| metric < m) {
                    *best_of_all = Some((metric, oif));
                }
            }
            for (oif, (_, gateway)) in best {
                let Some(uplink) = by_index.get_mut(&oif) else {
                    continue;
                };
                if v6 {
                    uplink.default6 = Some(gateway.and_then(|g| match g {
                        IpAddr::V6(g) => Some(g),
                        IpAddr::V4(_) => None,
                    }));
                } else {
                    uplink.default4 = Some(gateway.and_then(|g| match g {
                        IpAddr::V4(g) => Some(g),
                        IpAddr::V6(_) => None,
                    }));
                }
            }
        }
        // The MAC addresses of the gateways (the fast path of a breakout
        // sends to them, see `BreakoutSpec::next_hops`): both neighbour
        // tables (ARP and IPv6), entries that are usable.
        {
            let _dump = self.dump_guard().await;
            let mut stream = self.handle().neighbours().get().execute();
            while let Some(msg) = stream
                .try_next()
                .await
                .map_err(|e| SysError::new("list neighbours", e))?
            {
                let Some(uplink) = by_index.get_mut(&msg.header.ifindex) else {
                    continue;
                };
                if !matches!(
                    msg.header.state,
                    NeighbourState::Reachable
                        | NeighbourState::Stale
                        | NeighbourState::Delay
                        | NeighbourState::Probe
                        | NeighbourState::Permanent
                ) {
                    continue;
                }
                let mut address = None;
                let mut mac = None;
                for attr in &msg.attributes {
                    match attr {
                        NeighbourAttribute::Destination(NeighbourAddress::Inet(a)) => {
                            address = Some(IpAddr::V4(*a));
                        }
                        NeighbourAttribute::Destination(NeighbourAddress::Inet6(a)) => {
                            address = Some(IpAddr::V6(*a));
                        }
                        NeighbourAttribute::LinkLayerAddress(m) => {
                            mac = <[u8; 6]>::try_from(m.as_slice()).ok();
                        }
                        _ => {}
                    }
                }
                match address {
                    Some(IpAddr::V4(a)) if uplink.default4 == Some(Some(a)) => {
                        uplink.gateway_mac4 = mac;
                    }
                    Some(IpAddr::V6(a)) if uplink.default6 == Some(Some(a)) => {
                        uplink.gateway_mac6 = mac;
                    }
                    _ => {}
                }
            }
        }
        let name_of = |i: Option<u32>| i.and_then(|i| links.get(&i)).map(|(n, ..)| n.clone());
        // A box interface with the default route of the box is no uplink:
        // behind it is one.
        let auto = |found: Option<u32>, main: Option<(u32, u32)>| match name_of(found) {
            Some(name) if crate::boxif::is_box_name(&name) => name_of(main.map(|(_, oif)| oif)),
            other => other,
        };
        let auto4 = auto(self.route_to(IpAddr::V4(PROBE4)).await, main[0]);
        let auto6 = auto(self.route_to(IpAddr::V6(PROBE6)).await, main[1]);
        Ok(Uplinks {
            by_name: by_index
                .into_iter()
                .filter_map(|(i, u)| links.get(&i).map(|(n, ..)| (n.clone(), u)))
                .collect(),
            auto4,
            auto6,
        })
    }

    /// The rules and routes of the breakout (by their protocol), with the
    /// messages to delete them.
    async fn ours(
        &self,
        names: &BTreeMap<u32, (String, bool, bool, bool)>,
    ) -> SysResult<(Vec<(RuleSpec, RuleMessage)>, Vec<(RouteSpec, RouteMessage)>)> {
        let mut rules = Vec::new();
        let mut routes = Vec::new();
        for v6 in [false, true] {
            for msg in self.dump_rules(v6).await? {
                let ours = msg.attributes.iter().any(|a| {
                    matches!(a, RuleAttribute::Protocol(RouteProtocol::Other(p)) if *p == RT_PROTOCOL)
                });
                if !ours {
                    continue;
                }
                // (The kernel leaves out a mark of 0: what has its bit of
                // the mask alone is the rule of strict mode.)
                let unguarded = msg.attributes.contains(&RuleAttribute::FwMask(GUARD_BIT));
                let fwmark = msg
                    .attributes
                    .iter()
                    .find_map(|a| match a {
                        RuleAttribute::FwMark(m) => Some(*m),
                        _ => None,
                    })
                    .or(unguarded.then_some(0));
                let iif = msg.attributes.iter().find_map(|a| match a {
                    RuleAttribute::Iifname(n) => Some(n.clone()),
                    _ => None,
                });
                let oif = msg.attributes.iter().find_map(|a| match a {
                    RuleAttribute::Oifname(n) => Some(n.clone()),
                    _ => None,
                });
                let table = rule_table(&msg);
                let priority = msg
                    .attributes
                    .iter()
                    .find_map(|a| match a {
                        RuleAttribute::Priority(p) => Some(*p),
                        _ => None,
                    })
                    .unwrap_or(0);
                rules.push((
                    RuleSpec {
                        priority,
                        v6,
                        fwmark,
                        iif,
                        oif,
                        table,
                    },
                    msg,
                ));
            }
            for msg in self.dump_routes(v6).await? {
                if msg.header.protocol != RouteProtocol::Other(RT_PROTOCOL) {
                    continue;
                }
                let dev = route_oif(&msg)
                    .and_then(|i| names.get(&i))
                    .map(|(n, ..)| n.clone())
                    .unwrap_or_default();
                routes.push((
                    RouteSpec {
                        v6,
                        table: route_table(&msg),
                        dev,
                        gateway: route_gateway(&msg),
                    },
                    msg,
                ));
            }
        }
        Ok((rules, routes))
    }

    /// The routers that have their address.
    async fn router_addresses(
        &self,
        names: &BTreeMap<u32, (String, bool, bool, bool)>,
    ) -> SysResult<BTreeSet<String>> {
        let _dump = self.dump_guard().await;
        let mut stream = self.handle().address().get().execute();
        let mut out = BTreeSet::new();
        while let Some(msg) = stream
            .try_next()
            .await
            .map_err(|e| SysError::new("list addresses", e))?
        {
            let Some((name, ..)) = names.get(&msg.header.index) else {
                continue;
            };
            let is_router_address = msg.attributes.iter().any(|a| {
                matches!(a, AddressAttribute::Local(IpAddr::V4(ip)) | AddressAttribute::Address(IpAddr::V4(ip)) if *ip == ROUTER_ADDRESS)
            });
            if is_breakout_name(name) && is_router_address && msg.header.prefix_len == 32 {
                out.insert(name.clone());
            }
        }
        Ok(out)
    }

    /// True if the static entry of `fdb` is on its port.
    async fn has_static_fdb(&self, port: u32, fdb: &StaticFdb) -> SysResult<bool> {
        let mut msg = NeighbourMessage::default();
        msg.header.family = AddressFamily::Bridge;
        msg.header.ifindex = port;
        msg.header.flags = NeighbourFlags::Controller;
        msg.attributes
            .push(NeighbourAttribute::LinkLayerAddress(fdb.mac.to_vec()));
        msg.attributes.push(NeighbourAttribute::Vlan(fdb.vid));
        let mut req = NetlinkMessage::from(RouteNetlinkMessage::GetNeighbour(msg));
        req.header.flags = NLM_F_REQUEST;
        let mut handle = self.handle().clone();
        let mut responses = handle
            .request(req)
            .map_err(|e| SysError::new(format!("read the forwarding entry on {}", fdb.port), e))?;
        let mut found = false;
        while let Some(resp) = responses.next().await {
            match resp.payload {
                NetlinkPayload::Error(err) if err.code.is_some() => return Ok(false),
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewNeighbour(m)) => {
                    found = m.header.ifindex == port
                        && matches!(
                            m.header.state,
                            NeighbourState::Noarp | NeighbourState::Permanent
                        );
                }
                _ => {}
            }
        }
        Ok(found)
    }

    async fn add_static_fdb(&self, port: u32, fdb: &StaticFdb) -> SysResult<()> {
        let mut msg = NeighbourMessage::default();
        msg.header.family = AddressFamily::Bridge;
        msg.header.ifindex = port;
        msg.header.flags = NeighbourFlags::Controller;
        msg.header.state = NeighbourState::Noarp;
        msg.attributes
            .push(NeighbourAttribute::LinkLayerAddress(fdb.mac.to_vec()));
        msg.attributes.push(NeighbourAttribute::Vlan(fdb.vid));
        let mut req = NetlinkMessage::from(RouteNetlinkMessage::NewNeighbour(msg));
        req.header.flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE;
        let fail = |e| {
            SysError::new(
                format!(
                    "add the forwarding entry of {} on {} (VLAN {})",
                    crate::breakout::mac_text(&fdb.mac),
                    fdb.port,
                    fdb.vid
                ),
                e,
            )
        };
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

    async fn add_rule(&self, rule: &RuleSpec) -> SysResult<()> {
        let mut req = self
            .handle()
            .rule()
            .add()
            .table_id(rule.table)
            .priority(rule.priority)
            .action(RuleAction::ToTable);
        if rule.drops() {
            req = req.action(RuleAction::Blackhole);
            let attributes = &mut req.message_mut().attributes;
            attributes.push(RuleAttribute::FwMark(0));
            attributes.push(RuleAttribute::FwMask(GUARD_BIT));
        } else if let Some(mark) = rule.fwmark {
            req = req.fw_mark(mark);
        }
        if let Some(iif) = &rule.iif {
            req = req.input_interface(iif.clone());
        }
        if let Some(oif) = &rule.oif {
            req = req.output_interface(oif.clone());
        }
        req.message_mut()
            .attributes
            .push(RuleAttribute::Protocol(RouteProtocol::Other(RT_PROTOCOL)));
        let result = if rule.v6 {
            req.v6().execute().await
        } else {
            req.v4().execute().await
        };
        match result {
            Err(e) if code(&e) == Some(EEXIST) => Ok(()),
            r => r.map_err(|e| SysError::new(format!("add routing rule {rule:?}"), e)),
        }
    }

    async fn add_route(&self, route: &RouteSpec, dev: u32) -> SysResult<()> {
        let protocol = RouteProtocol::Other(RT_PROTOCOL);
        let msg = match (route.v6, route.gateway) {
            (false, gateway) => {
                let mut b = RouteMessageBuilder::<Ipv4Addr>::new()
                    .table_id(route.table)
                    .output_interface(dev)
                    .protocol(protocol);
                match gateway {
                    Some(IpAddr::V4(g)) => b = b.gateway(g),
                    _ => b = b.scope(RouteScope::Link),
                }
                b.build()
            }
            (true, gateway) => {
                let mut b = RouteMessageBuilder::<Ipv6Addr>::new()
                    .table_id(route.table)
                    .output_interface(dev)
                    .protocol(protocol);
                if let Some(IpAddr::V6(g)) = gateway {
                    b = b.gateway(g);
                }
                b.build()
            }
        };
        match self.handle().route().add(msg).replace().execute().await {
            Err(e) if code(&e) == Some(EEXIST) => Ok(()),
            r => r.map_err(|e| SysError::new(format!("add route {route:?}"), e)),
        }
    }

    async fn del_rule(&self, msg: RuleMessage) -> SysResult<()> {
        match self.handle().rule().del(msg).execute().await {
            Err(e) if code(&e) == Some(ENOENT) => Ok(()),
            r => r.map_err(|e| SysError::new("delete a routing rule of the breakout", e)),
        }
    }

    async fn del_route(&self, msg: RouteMessage) -> SysResult<()> {
        match self.handle().route().del(msg).execute().await {
            Err(e) if code(&e) == Some(ENOENT) || code(&e) == Some(3) => Ok(()),
            r => r.map_err(|e| SysError::new("delete a route of the breakout", e)),
        }
    }

    async fn add_router_address(&self, index: u32, name: &str) -> SysResult<()> {
        match self
            .handle()
            .address()
            .add(index, IpAddr::V4(ROUTER_ADDRESS), 32)
            .execute()
            .await
        {
            Err(e) if code(&e) == Some(EEXIST) => Ok(()),
            r => r.map_err(|e| SysError::new(format!("add {ROUTER_ADDRESS}/32 to {name}"), e)),
        }
    }
}

/// The tables of the breakout, from one `nft -j list tables`: the hash of
/// the table of the breakout, whether the table `bridge wanderlan-breakout`
/// of 1.1.x is there, and the hash of the table of the port mappings.
struct Tables {
    nft: Option<String>,
    old_bridge: bool,
    upnp: Option<String>,
}

/// [`Tables`]; output of `nft` that cannot be read is an error, not the
/// tables gone.
async fn tables() -> SysResult<Tables> {
    let json = list_tables().await?;
    Ok(Tables {
        nft: parse_tables(&json)?,
        old_bridge: parse_old_bridge(&json)?,
        upnp: super::breakout::parse_upnp_table(&json)?,
    })
}

/// The devices of the flowtable of the fast path (none without the table:
/// `nft` is not asked then).
async fn fastpath_devices(nft: Option<&String>) -> SysResult<BTreeSet<String>> {
    if nft.is_none() {
        return Ok(BTreeSet::new());
    }
    let json = nft_json("list nftables flowtables", &["list", "flowtables"]).await?;
    parse_flowtable(&json)
}

/// The maps of the breakout check, made by the first program with the
/// check ([`super::fwcheck_hook::check_maps`]); an error naming `map`
/// before.
fn check_maps(map: &str) -> SysResult<std::sync::Arc<super::fwcheck_hook::CheckMaps>> {
    super::fwcheck_hook::made_check_maps().ok_or_else(|| {
        SysError::new(
            format!("use the BPF map {map}"),
            "no program of the breakout check is loaded",
        )
    })
}

impl BreakoutOps for LinuxSystem {
    async fn uplinks(&self) -> SysResult<Uplinks> {
        self.net.uplinks().await
    }

    fn bridge_netfilter(&self) -> bool {
        !super::bridge_netfilter().is_empty()
    }

    async fn breakout_state(&self, sysctls: &[String]) -> SysResult<BreakoutState> {
        let names = self.net.link_flags().await?;
        let (rules, routes) = self.net.ours(&names).await?;
        let mut fdb = BTreeSet::new();
        for (index, (name, ..)) in &names {
            if !crate::breakout::is_port_name(name) {
                continue;
            }
            // The entry this port should have: the MAC and VLAN follow from
            // its name (segment and VLAN ID).
            if let Some(entry) = expected_fdb(name)
                && self.net.has_static_fdb(*index, &entry).await?
            {
                fdb.insert(entry);
            }
        }
        let Tables {
            nft,
            old_bridge,
            upnp,
        } = tables().await?;
        Ok(BreakoutState {
            fastpath: fastpath_devices(nft.as_ref()).await?,
            nft,
            old_bridge,
            upnp,
            rules: rules.into_iter().map(|(r, _)| r).collect(),
            routes: routes.into_iter().map(|(r, _)| r).collect(),
            addresses: self.net.router_addresses(&names).await?,
            fdb,
            sysctls: sysctls
                .iter()
                .filter_map(|p| self.sysctls.read(p).map(|v| (p.clone(), v)))
                .collect(),
            changed: self.sysctls.changed(),
        })
    }

    async fn set_breakout(&self, specs: &[BreakoutSpec]) -> SysResult<()> {
        let want = wanted(specs);
        // The sysctls first: a router forwards before frames reach it (the
        // programs that send them there follow only once this is done).
        self.sysctls.apply(&want.sysctls)?;
        let names = self.net.link_flags().await?;
        let index_of = |name: &str| -> SysResult<u32> {
            names
                .iter()
                .find(|(_, (n, ..))| n == name)
                .map(|(i, _)| *i)
                .ok_or_else(|| {
                    SysError::new("set up the breakout", format!("interface {name} vanished"))
                })
        };
        for spec in specs {
            self.net
                .add_router_address(index_of(&spec.router)?, &spec.router)
                .await?;
        }
        for entry in &want.fdb {
            self.net
                .add_static_fdb(index_of(&entry.port)?, entry)
                .await?;
        }
        let (rules, routes) = self.net.ours(&names).await?;
        for (spec, msg) in routes {
            if !want.routes.contains(&spec) {
                self.net.del_route(msg).await?;
            }
        }
        for (spec, msg) in rules {
            if !want.rules.contains(&spec) {
                self.net.del_rule(msg).await?;
            }
        }
        for route in &want.routes {
            self.net.add_route(route, index_of(&route.dev)?).await?;
        }
        // The port mappings in a table of their own, so that they change
        // without the table of the breakout.
        let Tables {
            nft,
            old_bridge,
            upnp,
        } = tables().await?;
        if upnp != want.upnp {
            apply_script(
                &format!("apply nftables table inet {}", super::breakout::UPNP_TABLE),
                &super::breakout::upnp_script(specs),
            )
            .await?;
        }
        // The table (and in its place the table of 1.1.x, in one go); also
        // where its flowtable lost an interface (up to kernel 6.15 it does
        // not take one back that comes again).
        if specs.is_empty() {
            if nft.is_some() || old_bridge {
                apply_script(
                    "delete the nftables table of the breakout",
                    &delete_script(old_bridge),
                )
                .await?;
            }
            // (Its rules in Docker's chain go with the last breakout
            // configured on the box, which the daemon knows, and at the
            // teardown.)
        } else if nft != want.nft
            || old_bridge
            || fastpath_devices(nft.as_ref()).await? != want.fastpath
        {
            apply_script(
                &format!("apply nftables table inet {TABLE}"),
                // (In one go: what the pause of a restart held goes on.)
                &format!(
                    "{}{}",
                    super::pause::delete_script(),
                    nft_script(specs, old_bridge)
                ),
            )
            .await?;
        }
        // The uplinks with their addresses: where each connection came in.
        let uplinks = self.net.uplinks().await.unwrap_or_else(|e| {
            tracing::debug!("{e}");
            Uplinks::default()
        });
        cut_closed(specs, &uplinks).await;
        // The routing rules last: with them the rest of a breakout is in
        // place ([`BreakoutState::holds`]).
        for rule in &want.rules {
            self.net.add_rule(rule).await?;
        }
        Ok(())
    }

    async fn delete_breakout(&self, pause: Option<u32>) -> SysResult<()> {
        // Every step even if one fails (also one that reads): what is left
        // of the breakout must not stay after wanderlan.
        let mut errors = Vec::new();
        // The table first (and that of 1.1.x, which still sent frames to
        // the routers). Deleting the table is harmless without it.
        let read = tables().await;
        let old_bridge = read.as_ref().is_ok_and(|t| t.old_bridge);
        let nft = !matches!(&read, Ok(t) if t.nft.is_none() && !t.old_bridge);
        let upnp = !matches!(&read, Ok(t) if t.upnp.is_none());
        if nft
            && let Err(e) = apply_script(
                "delete the nftables table of the breakout",
                // (In one go: nothing of its connections reaches the box.)
                &format!(
                    "{}{}",
                    pause.map(super::pause::script).unwrap_or_default(),
                    delete_script(old_bridge)
                ),
            )
            .await
        {
            errors.push(e.to_string());
        }
        if upnp
            && let Err(e) = apply_script(
                "delete the nftables table of the port mappings",
                &super::breakout::delete_upnp_script(),
            )
            .await
        {
            errors.push(e.to_string());
        }
        // The tables of the breakout check (also when there are none).
        if let Err(e) = apply_script(
            "delete the nftables tables of the breakout check",
            &format!(
                "{}{}",
                crate::fwcheck::delete_script(),
                crate::fwcheck::strict::delete_script()
            ),
        )
        .await
        {
            errors.push(e.to_string());
        }
        // (Those the pause holds: a port that the next start does not open
        // is cut then, or at its end.)
        if pause.is_none() {
            cut_closed(&[], &Uplinks::default()).await;
        }
        let ours = match self.net.link_flags().await {
            Ok(names) => self.net.ours(&names).await,
            Err(e) => Err(e),
        };
        let (rules, routes) = ours.unwrap_or_else(|e| {
            errors.push(e.to_string());
            Default::default()
        });
        for (_, msg) in rules {
            if let Err(e) = self.net.del_rule(msg).await {
                errors.push(e.to_string());
            }
        }
        for (_, msg) in routes {
            if let Err(e) = self.net.del_route(msg).await {
                errors.push(e.to_string());
            }
        }
        if let Err(e) = self.sysctls.restore() {
            errors.push(e.to_string());
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(SysError::new("remove the breakout", errors.join("; ")))
        }
    }

    async fn routers6(&self) -> SysResult<Vec<Router6>> {
        self.net.routers6()
    }

    fn check_gateway(&self, key: &crate::fwcheck::GwKey) -> SysResult<Option<[u8; 6]>> {
        let Some(maps) = super::fwcheck_hook::made_check_maps() else {
            return Ok(None);
        };
        maps.gateway(key)
            .map_err(|e| SysError::new(format!("read the BPF map {}", crate::fwcheck::GW_MAP), e))
    }

    fn check_probe_add(&self, key: &crate::fwcheck::ProbeKey) -> SysResult<()> {
        check_maps(crate::fwcheck::PROBE_MAP)?
            .add_probe(key)
            .map_err(|e| {
                SysError::new(
                    format!("add to the BPF map {}", crate::fwcheck::PROBE_MAP),
                    e,
                )
            })
    }

    fn check_probe_answer(
        &self,
        key: &crate::fwcheck::ProbeKey,
    ) -> SysResult<Option<crate::fwcheck::ProbeAnswer>> {
        let Some(maps) = super::fwcheck_hook::made_check_maps() else {
            return Ok(None);
        };
        maps.answer(key).map_err(|e| {
            SysError::new(format!("read the BPF map {}", crate::fwcheck::PROBE_MAP), e)
        })
    }

    fn check_probe_remove(&self, key: &crate::fwcheck::ProbeKey) -> SysResult<()> {
        let Some(maps) = super::fwcheck_hook::made_check_maps() else {
            return Ok(());
        };
        maps.remove_probe(key).map_err(|e| {
            SysError::new(
                format!("delete from the BPF map {}", crate::fwcheck::PROBE_MAP),
                e,
            )
        })
    }

    fn check_pending(&self, count: u32) -> SysResult<()> {
        if count == 0 && super::fwcheck_hook::made_check_maps().is_none() {
            return Ok(());
        }
        check_maps(crate::fwcheck::PENDING_MAP)?
            .set_pending(count)
            .map_err(|e| {
                SysError::new(
                    format!("write the BPF map {}", crate::fwcheck::PENDING_MAP),
                    e,
                )
            })
    }

    async fn delete_docker_accept(&self) {
        super::breakout::remove_docker_accept().await;
    }
}

/// Cuts the connections of port forwards and mappings that none of `specs`
/// lets in any more ([`still_open`]), once their tables are written; the
/// uplink each came in at is that of `uplinks` with the address it came
/// to. A failure is logged (a kernel without `nf_conntrack_netlink`): the
/// tables are in place either way; one connection that cannot be cut does
/// not keep the others. Off the runtime's threads: each answer may take up
/// to [`ct::TIMEOUT_SECS`].
async fn cut_closed(specs: &[BreakoutSpec], uplinks: &Uplinks) {
    let specs = specs.to_vec();
    let at = uplink_of_address(uplinks);
    let cut = tokio::task::spawn_blocking(move || -> std::io::Result<_> {
        let mut found = ct::opened()?;
        for f in &mut found {
            f.conn.uplink = at.get(&f.at).cloned().flatten();
        }
        let closed: Vec<&ct::Found> = found
            .iter()
            .filter(|f| !still_open(&specs, &f.conn))
            .collect();
        let (went, error) = ct::delete(&closed);
        Ok((went, closed.len() - went, error))
    })
    .await
    .unwrap_or_else(|e| Err(std::io::Error::other(e)));
    match cut {
        Ok((went, left, error)) => {
            if went > 0 {
                // (Marked as a change, as `log_change` of the daemon does.)
                tracing::info!(
                    change = true,
                    "Cut {went} connections of port forwards or mappings that are no longer open"
                );
            }
            if let Some(e) = error {
                tracing::warn!(
                    "Cannot cut {left} connections of port forwards or mappings that are no longer open: {e}"
                );
            }
        }
        Err(e) => tracing::warn!(
            "Cut the connections of port forwards or mappings that are no longer open: {e}"
        ),
    }
}

/// The interface of each address of `uplinks`; `None` for one that
/// several have (where a connection came in is not known then).
fn uplink_of_address(uplinks: &Uplinks) -> BTreeMap<IpAddr, Option<String>> {
    let mut out = BTreeMap::new();
    for (name, uplink) in &uplinks.by_name {
        let addresses = (uplink.v4.iter().copied().map(IpAddr::V4))
            .chain(uplink.v6.iter().copied().map(IpAddr::V6));
        for address in addresses {
            out.entry(address)
                .and_modify(|had: &mut Option<String>| *had = None)
                .or_insert_with(|| Some(name.clone()));
        }
    }
    out
}

/// Deletes the connections of the breakout check (see
/// [`super::fwcheck::cut`]).
pub(super) fn delete_check_conns(
    conns: &[super::fwcheck::Conn],
) -> (usize, Option<std::io::Error>) {
    ct::delete_conns(conns)
}

/// Deletes the connections with the mark `mark` (see
/// [`super::fwcheck::cut_marked`]).
pub(super) fn delete_marked(mark: u32) -> std::io::Result<(usize, Option<std::io::Error>)> {
    ct::delete_marked(mark)
}

/// The running connections with the mark `mark` (see
/// [`super::fwcheck::running`]).
pub(super) fn running(mark: u32) -> std::io::Result<Vec<super::fwcheck::Conn>> {
    ct::running(mark)
}

/// Deletes the connections of the breakouts, of the port forwards and of
/// the mappings (see [`super::pause`]): how many went.
pub(super) fn delete_held() -> std::io::Result<usize> {
    let (opened, mask) = super::breakout::OPENED_MARKS;
    let mut went = 0;
    for (value, mask) in [
        (crate::breakout::MARK_BASE, crate::breakout::MARK_MASK),
        (opened, mask),
    ] {
        let (n, error) = ct::delete_under(value, mask)?;
        went += n;
        if let Some(e) = error {
            return Err(e);
        }
    }
    Ok(went)
}

/// Connection tracking over netlink (ctnetlink, `NETLINK_NETFILTER`): the
/// connections of the port forwards and mappings, read by their marks, and
/// deleted one by one.
mod ct {
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};

    use crate::sys::breakout::{OPENED_MARKS, Opened};

    const NETLINK_NETFILTER: i32 = 12;
    /// Message types: the subsystem (ctnetlink, 1) and its message.
    const CT_NEW: u16 = 1 << 8;
    const CT_GET: u16 = 1 << 8 | 1;
    const CT_DELETE: u16 = 1 << 8 | 2;
    const NLMSG_ERROR: u16 = 2;
    const NLMSG_DONE: u16 = 3;
    const NLM_F_REQUEST: u16 = 1;
    const NLM_F_ACK: u16 = 4;
    const NLM_F_DUMP: u16 = 0x300;
    /// The flag of an attribute that holds attributes.
    const NLA_F_NESTED: u16 = 1 << 15;
    // Attributes of a connection,
    const CTA_TUPLE_ORIG: u16 = 1;
    const CTA_TUPLE_REPLY: u16 = 2;
    const CTA_PROTOINFO: u16 = 4;
    const CTA_MARK: u16 = 8;
    const CTA_MARK_MASK: u16 = 21;
    // of a tuple,
    const CTA_TUPLE_IP: u16 = 1;
    const CTA_TUPLE_PROTO: u16 = 2;
    const CTA_IP_V4_SRC: u16 = 1;
    const CTA_IP_V4_DST: u16 = 2;
    const CTA_IP_V6_SRC: u16 = 3;
    const CTA_IP_V6_DST: u16 = 4;
    const CTA_PROTO_NUM: u16 = 1;
    const CTA_PROTO_SRC_PORT: u16 = 2;
    const CTA_PROTO_DST_PORT: u16 = 3;
    const CTA_PROTO_ICMP_ID: u16 = 4;
    const CTA_PROTO_ICMP_TYPE: u16 = 5;
    const CTA_PROTO_ICMP_CODE: u16 = 6;
    const CTA_PROTO_ICMPV6_ID: u16 = 7;
    const CTA_PROTO_ICMPV6_TYPE: u16 = 8;
    const CTA_PROTO_ICMPV6_CODE: u16 = 9;
    // of the state of a TCP connection, and those of one that ended.
    const CTA_PROTOINFO_TCP: u16 = 1;
    const CTA_PROTOINFO_TCP_STATE: u16 = 1;
    const TCP_TIME_WAIT: u8 = 7;
    const TCP_CLOSE: u8 = 8;
    /// How long an answer may take.
    const TIMEOUT_SECS: libc::time_t = 5;

    /// A connection found: what it is (its uplink not yet known), the
    /// address it came to, its family and its original tuple (the
    /// attributes in it, as the kernel sent them: it is deleted by them).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(super) struct Found {
        pub(super) conn: Opened,
        pub(super) at: IpAddr,
        family: u8,
        orig: Vec<u8>,
    }

    /// The connections with the marks of the port forwards and mappings
    /// ([`OPENED_MARKS`]), of both families.
    pub(super) fn opened() -> io::Result<Vec<Found>> {
        let (value, mask) = OPENED_MARKS;
        let mut out = Vec::new();
        dump(value, mask, |body| out.extend(parse(body)))?;
        // (A kernel that does not filter by them sends all.)
        out.retain(|f| f.conn.mark & mask == value);
        Ok(out)
    }

    /// Reads the connections whose mark is `value` under `mask`, of both
    /// families: each message (after the netlink header) goes to `take`.
    fn dump(value: u32, mask: u32, mut take: impl FnMut(&[u8])) -> io::Result<()> {
        let fd = socket()?;
        let attrs = [
            attr(CTA_MARK, &value.to_be_bytes()),
            attr(CTA_MARK_MASK, &mask.to_be_bytes()),
        ]
        .concat();
        send(&fd, &message(CT_GET, NLM_F_REQUEST | NLM_F_DUMP, 0, &attrs))?;
        receive(&fd, |kind, body| {
            if kind == CT_NEW {
                take(body);
            }
        })
    }

    /// Deletes every connection with the mark `mark`, of whatever protocol:
    /// how many went, and the first error of the others.
    pub(super) fn delete_marked(mark: u32) -> io::Result<(usize, Option<io::Error>)> {
        delete_under(mark, u32::MAX)
    }

    /// The same for every connection whose mark is `value` under `mask`.
    pub(super) fn delete_under(value: u32, mask: u32) -> io::Result<(usize, Option<io::Error>)> {
        let mut found: Vec<(u8, Vec<u8>)> = Vec::new();
        dump(value, mask, |body| {
            found.extend(original(body, value, mask))
        })?;
        if found.is_empty() {
            return Ok((0, None));
        }
        let fd = socket()?;
        Ok(each(&found, |(family, orig)| {
            let attrs = attr(CTA_TUPLE_ORIG | NLA_F_NESTED, orig);
            send(
                &fd,
                &message(CT_DELETE, NLM_F_REQUEST | NLM_F_ACK, *family, &attrs),
            )?;
            receive(&fd, |_, _| {})
        }))
    }

    /// The connections with the mark `mark` that run (TCP: not those that
    /// ended), of the protocols the breakout check tests.
    pub(super) fn running(mark: u32) -> io::Result<Vec<super::super::fwcheck::Conn>> {
        let mut out = Vec::new();
        dump(mark, u32::MAX, |body| out.extend(runs(body, mark)))?;
        Ok(out)
    }

    /// The connection in a message, where it runs and has the mark `mark`.
    fn runs(body: &[u8], mark: u32) -> Option<super::super::fwcheck::Conn> {
        let (family, orig) = original(body, mark, u32::MAX)?;
        // (One in the flow table says no state: it runs.)
        let a = attrs(body.get(4..)?);
        let state = find(&a, CTA_PROTOINFO)
            .and_then(|p| find(&attrs(p), CTA_PROTOINFO_TCP))
            .and_then(|t| find(&attrs(t), CTA_PROTOINFO_TCP_STATE))
            .and_then(|s| s.first().copied());
        if matches!(state, Some(TCP_TIME_WAIT | TCP_CLOSE)) {
            return None;
        }
        if let Some((src, dst, sport, dport, proto @ (6 | 17))) = tuple(&orig) {
            return Some(super::super::fwcheck::Conn {
                proto,
                src,
                dst,
                sport,
                dport,
            });
        }
        // An echo: its identifier for the port of the device.
        let t = attrs(&orig);
        let ip = attrs(find(&t, CTA_TUPLE_IP)?);
        let p = attrs(find(&t, CTA_TUPLE_PROTO)?);
        let (proto, id, kind, echo) = if i32::from(family) == libc::AF_INET {
            (1, CTA_PROTO_ICMP_ID, CTA_PROTO_ICMP_TYPE, 8)
        } else {
            (58, CTA_PROTO_ICMPV6_ID, CTA_PROTO_ICMPV6_TYPE, 128)
        };
        if find(&p, CTA_PROTO_NUM)? != [proto] || find(&p, kind)? != [echo] {
            return None;
        }
        let address = |v4, v6| match find(&ip, v4) {
            Some(a) => Some(IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(a).ok()?))),
            None => Some(IpAddr::V6(Ipv6Addr::from(
                <[u8; 16]>::try_from(find(&ip, v6)?).ok()?,
            ))),
        };
        Some(super::super::fwcheck::Conn {
            proto,
            src: address(CTA_IP_V4_SRC, CTA_IP_V6_SRC)?,
            dst: address(CTA_IP_V4_DST, CTA_IP_V6_DST)?,
            sport: u16::from_be_bytes(find(&p, id)?.try_into().ok()?),
            dport: 0,
        })
    }

    /// The family and the original tuple of the connection in a message,
    /// where it has the mark `mark`.
    fn original(body: &[u8], value: u32, mask: u32) -> Option<(u8, Vec<u8>)> {
        let a = attrs(body.get(4..)?);
        let its = u32::from_be_bytes(find(&a, CTA_MARK)?.try_into().ok()?);
        (its & mask == value).then_some((*body.first()?, find(&a, CTA_TUPLE_ORIG)?.to_vec()))
    }

    /// Deletes the connections `found`, one after the other over one socket
    /// ([`each`]): how many went, and the first error of the others.
    pub(super) fn delete(found: &[&Found]) -> (usize, Option<io::Error>) {
        if found.is_empty() {
            return (0, None);
        }
        let fd = match socket() {
            Ok(fd) => fd,
            Err(e) => return (0, Some(e)),
        };
        each(found, |f| {
            let attrs = attr(CTA_TUPLE_ORIG | NLA_F_NESTED, &f.orig);
            send(
                &fd,
                &message(CT_DELETE, NLM_F_REQUEST | NLM_F_ACK, f.family, &attrs),
            )?;
            receive(&fd, |_, _| {})
        })
    }

    /// Deletes the connections of the breakout check by their original
    /// tuples ([`super::super::fwcheck::Conn`]), one after the other over
    /// one socket: how many went (one gone meanwhile too), and the first
    /// error of the others.
    pub(super) fn delete_conns(
        conns: &[super::super::fwcheck::Conn],
    ) -> (usize, Option<io::Error>) {
        if conns.is_empty() {
            return (0, None);
        }
        let fd = match socket() {
            Ok(fd) => fd,
            Err(e) => return (0, Some(e)),
        };
        each(conns, |c| {
            let (family, ip) = match (c.src, c.dst) {
                (IpAddr::V4(s), IpAddr::V4(d)) => (
                    libc::AF_INET as u8,
                    [
                        attr(CTA_IP_V4_SRC, &s.octets()),
                        attr(CTA_IP_V4_DST, &d.octets()),
                    ]
                    .concat(),
                ),
                (s, d) => {
                    let v6 = |a: IpAddr| match a {
                        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
                        IpAddr::V6(v6) => v6,
                    };
                    (
                        libc::AF_INET6 as u8,
                        [
                            attr(CTA_IP_V6_SRC, &v6(s).octets()),
                            attr(CTA_IP_V6_DST, &v6(d).octets()),
                        ]
                        .concat(),
                    )
                }
            };
            let proto = match c.proto {
                1 => [
                    attr(CTA_PROTO_NUM, &[1]),
                    attr(CTA_PROTO_ICMP_ID, &c.sport.to_be_bytes()),
                    attr(CTA_PROTO_ICMP_TYPE, &[8]),
                    attr(CTA_PROTO_ICMP_CODE, &[0]),
                ]
                .concat(),
                58 => [
                    attr(CTA_PROTO_NUM, &[58]),
                    attr(CTA_PROTO_ICMPV6_ID, &c.sport.to_be_bytes()),
                    attr(CTA_PROTO_ICMPV6_TYPE, &[128]),
                    attr(CTA_PROTO_ICMPV6_CODE, &[0]),
                ]
                .concat(),
                p => [
                    attr(CTA_PROTO_NUM, &[p]),
                    attr(CTA_PROTO_SRC_PORT, &c.sport.to_be_bytes()),
                    attr(CTA_PROTO_DST_PORT, &c.dport.to_be_bytes()),
                ]
                .concat(),
            };
            let tuple = [
                attr(CTA_TUPLE_IP | NLA_F_NESTED, &ip),
                attr(CTA_TUPLE_PROTO | NLA_F_NESTED, &proto),
            ]
            .concat();
            let attrs = attr(CTA_TUPLE_ORIG | NLA_F_NESTED, &tuple);
            send(
                &fd,
                &message(CT_DELETE, NLM_F_REQUEST | NLM_F_ACK, family, &attrs),
            )?;
            receive(&fd, |_, _| {})
        })
    }

    /// `delete_one` for each of `items`: how many went (one gone meanwhile
    /// too), and the first error of the others. One that fails does not
    /// keep the rest, unless no answer came in time: the rest would wait
    /// as long, each.
    fn each<T>(
        items: &[T],
        mut delete_one: impl FnMut(&T) -> io::Result<()>,
    ) -> (usize, Option<io::Error>) {
        let mut went = 0;
        let mut first = None;
        for item in items {
            match delete_one(item) {
                Ok(()) => went += 1,
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => went += 1,
                Err(e) => {
                    let late = matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    );
                    first = first.or(Some(e));
                    if late {
                        break;
                    }
                }
            }
        }
        (went, first)
    }

    /// A message of ctnetlink: the netlink header, that of nfnetlink
    /// (`family`, version 0), `attrs`.
    fn message(kind: u16, flags: u16, family: u8, attrs: &[u8]) -> Vec<u8> {
        let len = u32::try_from(16 + 4 + attrs.len()).unwrap_or(u32::MAX);
        let mut m = Vec::new();
        m.extend_from_slice(&len.to_ne_bytes());
        m.extend_from_slice(&kind.to_ne_bytes());
        m.extend_from_slice(&flags.to_ne_bytes());
        m.extend_from_slice(&1u32.to_ne_bytes());
        m.extend_from_slice(&0u32.to_ne_bytes());
        m.extend_from_slice(&[family, 0, 0, 0]);
        m.extend_from_slice(attrs);
        m
    }

    /// An attribute, padded to 4 bytes.
    fn attr(kind: u16, payload: &[u8]) -> Vec<u8> {
        let len = u16::try_from(4 + payload.len()).unwrap_or(u16::MAX);
        let mut a = Vec::new();
        a.extend_from_slice(&len.to_ne_bytes());
        a.extend_from_slice(&kind.to_ne_bytes());
        a.extend_from_slice(payload);
        a.resize(a.len().next_multiple_of(4), 0);
        a
    }

    /// The attributes in `buf`: type (without its flags) and payload.
    fn attrs(mut buf: &[u8]) -> Vec<(u16, &[u8])> {
        let mut out = Vec::new();
        while buf.len() >= 4 {
            let len = usize::from(u16::from_ne_bytes([buf[0], buf[1]]));
            let kind = u16::from_ne_bytes([buf[2], buf[3]]) & 0x3fff;
            if len < 4 || len > buf.len() {
                break;
            }
            out.push((kind, &buf[4..len]));
            buf = &buf[len.next_multiple_of(4).min(buf.len())..];
        }
        out
    }

    fn find<'a>(attrs: &[(u16, &'a [u8])], kind: u16) -> Option<&'a [u8]> {
        attrs.iter().find(|(k, _)| *k == kind).map(|(_, v)| *v)
    }

    /// A tuple: its source and destination, source port and destination
    /// port, its protocol (`None` for one without ports).
    fn tuple(payload: &[u8]) -> Option<(IpAddr, IpAddr, u16, u16, u8)> {
        let t = attrs(payload);
        let ip = attrs(find(&t, CTA_TUPLE_IP)?);
        let address = |v4, v6| match find(&ip, v4) {
            Some(a) => Some(IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(a).ok()?))),
            None => Some(IpAddr::V6(Ipv6Addr::from(
                <[u8; 16]>::try_from(find(&ip, v6)?).ok()?,
            ))),
        };
        let proto = attrs(find(&t, CTA_TUPLE_PROTO)?);
        let num = *find(&proto, CTA_PROTO_NUM)?.first()?;
        let port = |kind| {
            find(&proto, kind)
                .and_then(|p| <[u8; 2]>::try_from(p).ok())
                .map(u16::from_be_bytes)
        };
        Some((
            address(CTA_IP_V4_SRC, CTA_IP_V6_SRC)?,
            address(CTA_IP_V4_DST, CTA_IP_V6_DST)?,
            port(CTA_PROTO_SRC_PORT)?,
            port(CTA_PROTO_DST_PORT)?,
            num,
        ))
    }

    /// The connection in a message of ctnetlink (after the netlink
    /// header); `None` for one without ports or mark.
    fn parse(body: &[u8]) -> Option<Found> {
        let family = *body.first()?;
        let a = attrs(body.get(4..)?);
        let orig = find(&a, CTA_TUPLE_ORIG)?;
        let mark = u32::from_be_bytes(find(&a, CTA_MARK)?.try_into().ok()?);
        let (from, at, _, port, proto) = tuple(orig)?;
        let (to, answered, to_port, _, _) = tuple(find(&a, CTA_TUPLE_REPLY)?)?;
        Some(Found {
            conn: Opened {
                mark,
                proto,
                from,
                port,
                to: SocketAddr::new(to, to_port),
                masked: answered != from,
                uplink: None,
            },
            at,
            family,
            orig: orig.to_vec(),
        })
    }

    /// A socket of `NETLINK_NETFILTER`, its answers within
    /// [`TIMEOUT_SECS`].
    #[allow(unsafe_code)]
    fn socket() -> io::Result<OwnedFd> {
        // SAFETY: socket(2) with constant arguments.
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                NETLINK_NETFILTER,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the kernel just returned this descriptor; nobody else
        // owns it.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let timeout = libc::timeval {
            tv_sec: TIMEOUT_SECS,
            tv_usec: 0,
        };
        let size = libc::socklen_t::try_from(std::mem::size_of::<libc::timeval>()).unwrap_or(16);
        // SAFETY: a timeval for SO_RCVTIMEO, alive for the call, with its
        // size.
        let rc = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&raw const timeout).cast(),
                size,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(fd)
    }

    /// Sends `msg` to the kernel.
    #[allow(unsafe_code)]
    fn send(fd: &OwnedFd, msg: &[u8]) -> io::Result<()> {
        // SAFETY: `msg` is alive for the call, with its length.
        let n = unsafe { libc::send(fd.as_raw_fd(), msg.as_ptr().cast(), msg.len(), 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// The answer to the message sent: `each(type, body)` for its messages
    /// up to the end of a dump or the acknowledgement; an error the kernel
    /// sent as one.
    #[allow(unsafe_code)]
    fn receive(fd: &OwnedFd, mut each: impl FnMut(u16, &[u8])) -> io::Result<()> {
        let mut buf = vec![0u8; 1 << 16];
        loop {
            // SAFETY: `buf` is alive for the call, with its length.
            let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            let n = usize::try_from(n).map_err(|_| io::Error::last_os_error())?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            if let Some(done) = messages(&buf[..n], &mut each) {
                return done;
            }
        }
    }

    /// The messages in what one receive got: `Some` with the end of the
    /// answer (a dump done, an acknowledgement or an error), `None` where
    /// more is to come.
    fn messages(mut got: &[u8], each: &mut impl FnMut(u16, &[u8])) -> Option<io::Result<()>> {
        let code = |body: &[u8]| {
            body.get(..4)
                .and_then(|b| <[u8; 4]>::try_from(b).ok())
                .map_or(0, i32::from_ne_bytes)
        };
        while got.len() >= 16 {
            let len = usize::try_from(u32::from_ne_bytes([got[0], got[1], got[2], got[3]]))
                .unwrap_or(usize::MAX);
            if len < 16 || len > got.len() {
                return Some(Err(io::ErrorKind::InvalidData.into()));
            }
            let kind = u16::from_ne_bytes([got[4], got[5]]);
            let body = &got[16..len];
            match kind {
                NLMSG_DONE | NLMSG_ERROR => {
                    return Some(match code(body) {
                        0 => Ok(()),
                        e => Err(io::Error::from_raw_os_error(-e)),
                    });
                }
                _ => each(kind, body),
            }
            got = &got[len.next_multiple_of(4).min(got.len())..];
        }
        None
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// A connection as ctnetlink sends it: its tuples, its mark; its
        /// device answers `answered`.
        fn connection(mark: u32, answered: [u8; 4]) -> Vec<u8> {
            let tuple = |src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16| {
                let ip = [attr(CTA_IP_V4_SRC, &src), attr(CTA_IP_V4_DST, &dst)].concat();
                let proto = [
                    attr(CTA_PROTO_NUM, &[6]),
                    attr(CTA_PROTO_SRC_PORT, &sport.to_be_bytes()),
                    attr(CTA_PROTO_DST_PORT, &dport.to_be_bytes()),
                ]
                .concat();
                [
                    attr(CTA_TUPLE_IP | NLA_F_NESTED, &ip),
                    attr(CTA_TUPLE_PROTO | NLA_F_NESTED, &proto),
                ]
                .concat()
            };
            let orig = tuple([198, 51, 100, 7], [192, 0, 2, 1], 40000, 443);
            let reply = tuple([10, 30, 0, 5], answered, 8443, 40000);
            let attrs = [
                attr(CTA_TUPLE_ORIG | NLA_F_NESTED, &orig),
                attr(CTA_TUPLE_REPLY | NLA_F_NESTED, &reply),
                attr(CTA_MARK, &mark.to_be_bytes()),
            ]
            .concat();
            message(CT_NEW, 2, 2, &attrs)
        }

        #[test]
        fn a_connection_is_read_from_its_message() {
            let msg = connection(0x5745_000a, [198, 51, 100, 7]);
            let mut found = Vec::new();
            let done = messages(&msg, &mut |kind, body| {
                assert_eq!(kind, CT_NEW);
                found.extend(parse(body));
            });
            assert!(done.is_none(), "more to come");
            assert_eq!(
                found[0].conn,
                Opened {
                    mark: 0x5745_000a,
                    proto: 6,
                    from: "198.51.100.7".parse().unwrap(),
                    port: 443,
                    to: "10.30.0.5:8443".parse().unwrap(),
                    masked: false,
                    uplink: None,
                }
            );
            // One whose device answers the box.
            let masked = connection(0x5745_000a, [192, 0, 0, 8]);
            let done = messages(&masked, &mut |_, body| found.extend(parse(body)));
            assert!(done.is_none() && found[1].conn.masked);
            // The address of the box it came to (its uplink's).
            assert_eq!(found[0].at, "192.0.2.1".parse::<IpAddr>().unwrap());
            assert_eq!(found[0].family, 2);
            // Deleted by its original tuple, as it came.
            let delete = attr(CTA_TUPLE_ORIG | NLA_F_NESTED, &found[0].orig);
            assert!(msg.windows(delete.len()).any(|w| w == delete.as_slice()));
            // The end of a dump; an error.
            let done = message(NLMSG_DONE, 2, 0, &[]);
            assert!(matches!(
                messages(&done[..20], &mut |_, _| {}),
                Some(Ok(()))
            ));
            let mut error = message(NLMSG_ERROR, 0, 0, &[]);
            error[16..20].copy_from_slice(&(-libc::ENOENT).to_ne_bytes());
            let e = messages(&error, &mut |_, _| {}).unwrap().unwrap_err();
            assert_eq!(e.raw_os_error(), Some(libc::ENOENT));
        }

        /// The connections that run: not a TCP connection that ended, and an
        /// echo by its identifier.
        #[test]
        fn the_running_connections_of_a_mark_are_read() {
            const MARK: u32 = 0x5742_0003;
            let nested = |kind, parts: &[Vec<u8>]| attr(kind | NLA_F_NESTED, &parts.concat());
            let port = |kind, n: u16| attr(kind, &n.to_be_bytes());
            let read = |mark: u32, proto: &[Vec<u8>], state: Option<u8>| {
                let ip = [
                    attr(CTA_IP_V4_SRC, &[10, 30, 0, 5]),
                    attr(CTA_IP_V4_DST, &[192, 0, 2, 1]),
                ];
                let orig = [nested(CTA_TUPLE_IP, &ip), nested(CTA_TUPLE_PROTO, proto)];
                let state = state.map(|s| {
                    let tcp = [attr(CTA_PROTOINFO_TCP_STATE, &[s])];
                    nested(CTA_PROTOINFO, &[nested(CTA_PROTOINFO_TCP, &tcp)])
                });
                let attrs = [
                    nested(CTA_TUPLE_ORIG, &orig),
                    state.unwrap_or_default(),
                    attr(CTA_MARK, &mark.to_be_bytes()),
                ];
                let mut found = Vec::new();
                messages(&message(CT_NEW, 2, 2, &attrs.concat()), &mut |_, body| {
                    found.extend(runs(body, MARK))
                });
                found
            };
            let with_ports = |proto: u8| {
                [
                    attr(CTA_PROTO_NUM, &[proto]),
                    port(CTA_PROTO_SRC_PORT, 40000),
                    port(CTA_PROTO_DST_PORT, 443),
                ]
            };
            let conn = |proto, sport, dport| super::super::super::fwcheck::Conn {
                proto,
                src: "10.30.0.5".parse().unwrap(),
                dst: "192.0.2.1".parse().unwrap(),
                sport,
                dport,
            };
            // (3: established. In the flow table: none.)
            for state in [Some(3), None] {
                assert_eq!(read(MARK, &with_ports(6), state), [conn(6, 40000, 443)]);
            }
            for state in [TCP_TIME_WAIT, TCP_CLOSE] {
                assert_eq!(read(MARK, &with_ports(6), Some(state)), []);
            }
            assert_eq!(read(MARK, &with_ports(17), None), [conn(17, 40000, 443)]);
            assert_eq!(read(MARK + 1, &with_ports(17), None), []);
            let echo = |kind: u8| {
                [
                    attr(CTA_PROTO_NUM, &[1]),
                    port(CTA_PROTO_ICMP_ID, 77),
                    attr(CTA_PROTO_ICMP_TYPE, &[kind]),
                    attr(CTA_PROTO_ICMP_CODE, &[0]),
                ]
            };
            assert_eq!(read(MARK, &echo(8), None), [conn(1, 77, 0)]);
            assert_eq!(read(MARK, &echo(13), None), []);
        }

        /// One connection that cannot be deleted does not keep the others;
        /// one gone meanwhile went; no answer in time ends it.
        #[test]
        fn a_failed_delete_does_not_keep_the_others() {
            let answers = [0, libc::EPERM, libc::ENOENT, 0, libc::EBUSY];
            let mut asked = 0;
            let (went, first) = each(&answers, |code| {
                asked += 1;
                match code {
                    0 => Ok(()),
                    e => Err(io::Error::from_raw_os_error(*e)),
                }
            });
            assert_eq!((asked, went), (5, 3));
            assert_eq!(first.unwrap().raw_os_error(), Some(libc::EPERM));
            let mut asked = 0;
            let (went, first) = each(&[0, libc::EAGAIN, 0], |code| {
                asked += 1;
                match code {
                    0 => Ok(()),
                    e => Err(io::Error::from_raw_os_error(*e)),
                }
            });
            assert_eq!((asked, went), (2, 1));
            assert_eq!(first.unwrap().kind(), io::ErrorKind::WouldBlock);
            assert!(each(&[0, 0], |_| Ok(())).1.is_none());
        }
    }
}

/// The static forwarding entry a breakout port has (from its name).
fn expected_fdb(port: &str) -> Option<StaticFdb> {
    if !crate::breakout::is_port_name(port) {
        return None;
    }
    let (segment, vid) = crate::breakout::parse_name(port)?;
    Some(StaticFdb {
        port: port.to_string(),
        mac: crate::breakout::mac(segment, vid),
        vid,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_entry_of_a_port_follows_from_its_name() {
        let e = expected_fdb("wlbp10").unwrap();
        assert_eq!((e.vid, e.mac), (10, crate::breakout::mac(0, 10)));
        let e = expected_fdb("wlbp4094s3").unwrap();
        assert_eq!((e.vid, e.mac), (4094, crate::breakout::mac(3, 4094)));
        assert!(expected_fdb("wlbo10").is_none());
    }

    #[test]
    fn a_connection_came_in_at_the_uplink_with_its_address() {
        let mut uplinks = Uplinks::default();
        let uplink = |v4: &str, v6: &str| Uplink {
            v4: vec![v4.parse().unwrap()],
            v6: vec![v6.parse().unwrap()],
            ..Uplink::default()
        };
        uplinks
            .by_name
            .insert("eth0".into(), uplink("192.0.2.2", "2001:db8::2"));
        uplinks
            .by_name
            .insert("eth1".into(), uplink("198.51.100.2", "2001:db8::2"));
        let at = uplink_of_address(&uplinks);
        let of = |a: &str| at.get(&a.parse::<IpAddr>().unwrap()).cloned().flatten();
        assert_eq!(of("192.0.2.2").as_deref(), Some("eth0"));
        assert_eq!(of("198.51.100.2").as_deref(), Some("eth1"));
        // On both: not known.
        assert_eq!(of("2001:db8::2"), None);
        assert_eq!(of("203.0.113.9"), None);
    }
}
