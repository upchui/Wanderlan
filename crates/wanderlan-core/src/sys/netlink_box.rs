//! [`BoxOps`] for Linux: the box interfaces with rtnetlink, `nft` and
//! procfs. Their rules and routes have `proto` [`RT_PROTOCOL`] (89), which
//! nothing else writes.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use rtnetlink::packet_route::address::{AddressAttribute, AddressFlags, AddressMessage};
use rtnetlink::packet_route::link::{InfoKind, LinkAttribute, LinkFlags, LinkInfo, LinkMessage};
use rtnetlink::packet_route::route::{
    RouteAddress, RouteAttribute, RouteMessage, RouteProtocol, RouteScope, RouteType,
};
use rtnetlink::packet_route::rule::{RuleAction, RuleAttribute, RuleMessage, RulePortRange};
use rtnetlink::packet_route::{AddressFamily, IpProtocol, RouteNetlinkMessage};
use rtnetlink::{LinkUnspec, RouteMessageBuilder};

use super::linux::LinuxSystem;
use super::netlink::Netlink;
use super::nft_ip::{apply_script, list_tables, nft_json};
use super::{LinkUpdate, NetOps as _, SysError, SysResult, VlanFlags};
use crate::boxif::filter::{COMMENT_PREFIX, TABLE, chain_in};
use crate::boxif::plan::{BoxLink, BoxOps, BoxState, Step, sysctl_paths};
use crate::boxif::route::{BoxRoute, BoxRule, MAIN, RT_PROTOCOL};
use crate::boxif::{MTU, is_box_name, is_port_name, is_table};
use crate::desired::{OWNER_ALIAS, is_owner_alias};

/// Where the sysctls are.
const SYSCTLS: &str = "/proc/sys/net";
/// The metric of the `unreachable` at the end of a table: behind every
/// other route there (as the kernel's documentation of VRFs has it).
const LAST: u32 = 4_278_198_272;
/// The table `local`: the addresses of the box itself.
const LOCAL: u32 = 255;

/// `ENOENT`, `ESRCH`, `ENODEV`, `EEXIST`, `EOPNOTSUPP`, `EAFNOSUPPORT`,
/// `EADDRNOTAVAIL`.
const ENOENT: i32 = 2;
const ESRCH: i32 = 3;
const ENODEV: i32 = 19;
const EEXIST: i32 = 17;
const EOPNOTSUPP: i32 = 95;
const EAFNOSUPPORT: i32 = 97;
const EADDRNOTAVAIL: i32 = 99;

fn code(e: &rtnetlink::Error) -> Option<i32> {
    match e {
        rtnetlink::Error::NetlinkError(err) => err.code.map(|c| -c.get()),
        _ => None,
    }
}

/// `result`, with the errors `fine` of the kernel as success.
fn unless(result: Result<(), rtnetlink::Error>, fine: &[i32], op: &Step) -> SysResult<()> {
    match result {
        Err(e) if code(&e).is_some_and(|c| fine.contains(&c)) => Ok(()),
        r => r.map_err(|e| SysError::new(op.what(), e)),
    }
}

fn family(v6: bool) -> AddressFamily {
    if v6 {
        AddressFamily::Inet6
    } else {
        AddressFamily::Inet
    }
}

/// `rule` as a message: to add it, and to delete it (the kernel deletes the
/// first rule that has all the message names, and this names all).
fn rule_message(rule: &BoxRule) -> RuleMessage {
    let mut msg = RuleMessage::default();
    msg.header.family = family(rule.v6);
    msg.header.action = RuleAction::ToTable;
    let attrs = &mut msg.attributes;
    attrs.push(RuleAttribute::Table(rule.table));
    attrs.push(RuleAttribute::Priority(rule.priority));
    attrs.push(RuleAttribute::Protocol(RouteProtocol::Other(RT_PROTOCOL)));
    if rule.local {
        attrs.push(RuleAttribute::Iifname("lo".into()));
    }
    if let Some(oif) = &rule.oif {
        attrs.push(RuleAttribute::Oifname(oif.clone()));
    }
    if let Some(port) = rule.udp_sport {
        attrs.push(RuleAttribute::IpProtocol(IpProtocol::Udp));
        attrs.push(RuleAttribute::SourcePortRange(RulePortRange {
            start: port,
            end: port,
        }));
    }
    if rule.no_default {
        attrs.push(RuleAttribute::SuppressPrefixLen(0));
    }
    if let Some(from) = rule.from {
        attrs.push(RuleAttribute::Source(from.addr()));
        msg.header.src_len = from.prefix_len();
    }
    if let Some(to) = rule.to {
        msg.attributes.push(RuleAttribute::Destination(to.addr()));
        msg.header.dst_len = to.prefix_len();
    }
    msg
}

/// The rule of `msg`, where it is one of the box interfaces.
fn rule_of(msg: &RuleMessage, v6: bool) -> Option<BoxRule> {
    let ours = msg.attributes.iter().any(
        |a| matches!(a, RuleAttribute::Protocol(RouteProtocol::Other(p)) if *p == RT_PROTOCOL),
    );
    if !ours {
        return None;
    }
    let mut rule = BoxRule {
        v6,
        priority: 0,
        from: None,
        to: None,
        oif: None,
        local: false,
        udp_sport: None,
        table: u32::from(msg.header.table),
        no_default: false,
    };
    for a in &msg.attributes {
        match a {
            RuleAttribute::Priority(p) => rule.priority = *p,
            RuleAttribute::Table(t) => rule.table = *t,
            RuleAttribute::Source(a) => rule.from = IpNet::new(*a, msg.header.src_len).ok(),
            RuleAttribute::Destination(a) => rule.to = IpNet::new(*a, msg.header.dst_len).ok(),
            RuleAttribute::Oifname(n) => rule.oif = Some(n.clone()),
            RuleAttribute::Iifname(n) => rule.local = n == "lo",
            RuleAttribute::SourcePortRange(r) if r.start > 0 => rule.udp_sport = Some(r.start),
            RuleAttribute::SuppressPrefixLen(0) => rule.no_default = true,
            _ => {}
        }
    }
    Some(rule)
}

/// `route` as a message; `dev`: the index of its interface. `add`: to add
/// it, else to delete it (then without what only a new one says).
fn route_message(route: &BoxRoute, dev: Option<u32>, add: bool) -> RouteMessage {
    let (protocol, scope) = match (add, route.gateway.is_none() && route.dev.is_some()) {
        (false, _) => (RouteProtocol::Unspec, RouteScope::NoWhere),
        (true, true) => (RouteProtocol::Other(RT_PROTOCOL), RouteScope::Link),
        (true, false) => (RouteProtocol::Other(RT_PROTOCOL), RouteScope::Universe),
    };
    let kind = if route.dev.is_some() {
        RouteType::Unicast
    } else {
        RouteType::Unreachable
    };
    let mut msg = match route.to {
        IpNet::V4(net) => {
            let mut b = RouteMessageBuilder::<Ipv4Addr>::new()
                .destination_prefix(net.network(), net.prefix_len())
                .scope(scope);
            if let Some(IpAddr::V4(gateway)) = route.gateway {
                b = b.gateway(gateway);
            }
            if let Some(src) = route.src.filter(|_| add) {
                b = b.pref_source(src);
            }
            b.build()
        }
        IpNet::V6(net) => {
            // (IPv6 knows no scopes.)
            let mut b = RouteMessageBuilder::<Ipv6Addr>::new()
                .destination_prefix(net.network(), net.prefix_len());
            if let Some(IpAddr::V6(gateway)) = route.gateway {
                b = b.gateway(gateway);
            }
            b.build()
        }
    };
    msg.header.protocol = protocol;
    msg.header.kind = kind;
    msg.header.table = 0;
    msg.attributes.push(RouteAttribute::Table(route.table));
    match dev {
        Some(index) => msg.attributes.push(RouteAttribute::Oif(index)),
        None => msg.attributes.push(RouteAttribute::Priority(LAST)),
    }
    msg
}

/// The route of `msg`: one in the table of a box interface, or one in
/// another table that leads out of one ([`BoxState::routes`]).
fn route_of(msg: &RouteMessage, v6: bool, links: &BTreeMap<u32, String>) -> Option<BoxRoute> {
    let mut route = route_of_table(msg, v6)?;
    let dev = msg.attributes.iter().find_map(|a| match a {
        RouteAttribute::Oif(i) => Some(*i),
        _ => None,
    });
    if route.table == LOCAL {
        return None;
    }
    let link = dev.and_then(|i| links.get(&i));
    if msg.header.kind == RouteType::Unicast {
        // (Another interface in our table: without a name of ours it is
        // like none of those wanted, and goes.)
        route.dev = Some(link.cloned().unwrap_or_default());
    }
    if is_table(route.table) {
        return Some(route);
    }
    (link.is_some_and(|l| !is_port_name(l)) && !of_every_link(&route.to)).then_some(route)
}

/// True for the networks the kernel itself needs on every link with IPv6.
fn of_every_link(net: &IpNet) -> bool {
    match net {
        IpNet::V6(net) => net.network().is_unicast_link_local() || net.network().is_multicast(),
        IpNet::V4(_) => false,
    }
}

/// What a route of any table says, but for its interface.
fn route_of_table(msg: &RouteMessage, v6: bool) -> Option<BoxRoute> {
    let mut route = BoxRoute {
        table: u32::from(msg.header.table),
        to: if v6 {
            IpNet::V6(Ipv6Net::default())
        } else {
            IpNet::V4(Ipv4Net::default())
        },
        dev: None,
        gateway: None,
        src: None,
    };
    for a in &msg.attributes {
        match a {
            RouteAttribute::Table(t) => route.table = *t,
            RouteAttribute::Destination(RouteAddress::Inet(d)) => {
                route.to = IpNet::new(IpAddr::V4(*d), msg.header.destination_prefix_length).ok()?;
            }
            RouteAttribute::Destination(RouteAddress::Inet6(d)) => {
                route.to = IpNet::new(IpAddr::V6(*d), msg.header.destination_prefix_length).ok()?;
            }
            RouteAttribute::Gateway(RouteAddress::Inet(g)) => route.gateway = Some(IpAddr::V4(*g)),
            RouteAttribute::Gateway(RouteAddress::Inet6(g)) => {
                route.gateway = Some(IpAddr::V6(*g));
            }
            RouteAttribute::PrefSource(RouteAddress::Inet(s)) => route.src = Some(*s),
            _ => {}
        }
    }
    Some(route)
}

/// The network of a route of the main table, but the default one and those
/// the kernel has on every link.
fn main_net(msg: &RouteMessage, v6: bool) -> Option<IpNet> {
    let route = route_of_table(msg, v6)?;
    (route.table == MAIN
        && msg.header.kind == RouteType::Unicast
        && route.to.prefix_len() > 0
        && !of_every_link(&route.to))
    .then_some(route.to)
}

/// A link with the name of a box interface.
fn link_of(msg: &LinkMessage) -> Option<(String, BoxLink)> {
    let name = msg.attributes.iter().find_map(|a| match a {
        LinkAttribute::IfName(n) => Some(n.clone()),
        _ => None,
    })?;
    if !is_box_name(&name) {
        return None;
    }
    let mut link = BoxLink {
        index: msg.header.index,
        up: msg.header.flags.contains(LinkFlags::Up),
        ..BoxLink::default()
    };
    let mut veth = false;
    for a in &msg.attributes {
        match a {
            LinkAttribute::Address(mac) => {
                link.mac = <[u8; 6]>::try_from(mac.as_slice()).unwrap_or_default();
            }
            LinkAttribute::Mtu(mtu) => link.mtu = *mtu,
            LinkAttribute::Link(peer) => link.peer = Some(*peer),
            LinkAttribute::Controller(master) => link.master = Some(*master),
            LinkAttribute::IfAlias(alias) => link.owned = is_owner_alias(Some(alias)),
            LinkAttribute::LinkInfo(infos) => {
                veth = infos.contains(&LinkInfo::Kind(InfoKind::Veth));
            }
            _ => {}
        }
    }
    if !veth {
        link.peer = None;
    }
    Some((name, link))
}

/// The address of `msg` with its prefix, and whether the kernel found it on
/// another device; `None` for the link-local ones the kernel makes.
fn address_of(msg: &AddressMessage) -> Option<(IpNet, bool)> {
    let find = |local: bool| {
        msg.attributes.iter().find_map(|a| match a {
            AddressAttribute::Local(ip) if local => Some(*ip),
            AddressAttribute::Address(ip) if !local => Some(*ip),
            _ => None,
        })
    };
    let address = find(true).or_else(|| find(false))?;
    if matches!(address, IpAddr::V6(a) if a.is_unicast_link_local()) {
        return None;
    }
    let failed = msg
        .attributes
        .iter()
        .any(|a| matches!(a, AddressAttribute::Flags(f) if f.contains(AddressFlags::Dadfailed)));
    Some((IpNet::new(address, msg.header.prefix_len).ok()?, failed))
}

/// The IPv4 address of `msg`, and that of the other end where it names one.
fn ends_of(msg: &AddressMessage) -> (Option<Ipv4Addr>, Option<Ipv4Addr>) {
    let find = |local: bool| {
        msg.attributes.iter().find_map(|a| match a {
            AddressAttribute::Local(IpAddr::V4(ip)) if local => Some(*ip),
            AddressAttribute::Address(IpAddr::V4(ip)) if !local => Some(*ip),
            _ => None,
        })
    };
    let (local, address) = (find(true), find(false));
    let own = local.or(address);
    (own, address.filter(|_| address != own))
}

/// The IPv4 gateways of a route: one, or one per way.
fn gateways(msg: &RouteMessage) -> Vec<Ipv4Addr> {
    let of = |attributes: &[RouteAttribute]| {
        attributes
            .iter()
            .filter_map(|a| match a {
                RouteAttribute::Gateway(RouteAddress::Inet(g)) => Some(*g),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    let mut out = of(&msg.attributes);
    for a in &msg.attributes {
        if let RouteAttribute::MultiPath(ways) = a {
            out.extend(ways.iter().flat_map(|w| of(&w.attributes)));
        }
    }
    out
}

/// The hashes of the tables [`TABLE`] (the one of `netdev` and `inet`: only
/// with both there, and the one of `arp`) in the output of `nft -j list
/// tables`.
fn table_hashes(json: &str) -> SysResult<(Option<String>, Option<String>)> {
    let value = super::nft::read_json("list nftables tables", json)?;
    let mut found: BTreeMap<String, String> = BTreeMap::new();
    for object in value
        .get("nftables")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
    {
        let Some(table) = object.get("table") else {
            continue;
        };
        let text = |key: &str| table.get(key).and_then(|v| v.as_str()).unwrap_or_default();
        if text("name") == TABLE {
            let hash = text("comment").strip_prefix(COMMENT_PREFIX).unwrap_or("?");
            found.insert(text("family").into(), hash.into());
        }
    }
    let arp = found.remove("arp");
    // One of the two alone is not the filter.
    let filter = match (found.remove("netdev"), found.remove("inet")) {
        (Some(a), Some(b)) if a == b => Some(a),
        (None, None) => None,
        _ => Some("?".into()),
    };
    Ok((filter, arp))
}

/// From `nft -j list chains`: the interfaces whose chain of what comes in
/// is there, and the chains of others that drop what they do not accept of
/// what comes to the box ([`BoxState::drops`]).
fn chains(json: &str) -> SysResult<(BTreeSet<String>, BTreeSet<String>)> {
    let value = super::nft::read_json("list nftables chains", json)?;
    let mut filtered = BTreeSet::new();
    let mut drops = BTreeSet::new();
    for object in value
        .get("nftables")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
    {
        let Some(chain) = object.get("chain") else {
            continue;
        };
        let text = |key: &str| chain.get(key).and_then(|v| v.as_str()).unwrap_or_default();
        if text("table") != TABLE && text("hook") == "input" && text("policy") == "drop" {
            let chain = format!("{} {} {}", text("family"), text("table"), text("name"));
            drops.insert(chain);
        }
        if text("table") != TABLE || text("family") != "netdev" {
            continue;
        }
        // One device, or a list of them.
        let devices = match chain.get("dev") {
            Some(serde_json::Value::String(one)) => vec![one.clone()],
            Some(serde_json::Value::Array(all)) => all
                .iter()
                .filter_map(|d| d.as_str().map(str::to_string))
                .collect(),
            _ => Vec::new(),
        };
        filtered.extend(devices.into_iter().filter(|d| chain_in(d) == text("name")));
    }
    Ok((filtered, drops))
}

/// The MAC address of the bridge port of an interface with `mac`: high, so
/// that a bridge without one of its own does not take it, and another one
/// than the interface's.
fn port_mac(mac: [u8; 6]) -> [u8; 6] {
    let mut out = mac;
    out[0] = if mac[0] == 0xfe { 0xfa } else { 0xfe };
    out
}

impl Netlink {
    /// The index of the interface `name`.
    async fn box_index(&self, name: &str) -> SysResult<u32> {
        use futures_util::TryStreamExt as _;
        let mut stream = self
            .handle()
            .link()
            .get()
            .match_name(name.to_string())
            .execute();
        let found = stream
            .try_next()
            .await
            .map_err(|e| SysError::new(format!("find interface {name}"), e))?;
        found
            .map(|m| m.header.index)
            .ok_or_else(|| SysError::new(format!("find interface {name}"), "it is not there"))
    }

    /// The links with the names of box interfaces, and the bridges; the
    /// names of the other links by their index.
    async fn box_links(&self, state: &mut BoxState) -> SysResult<BTreeMap<u32, String>> {
        let mut others = BTreeMap::new();
        let msg = RouteNetlinkMessage::GetLink(LinkMessage::default());
        for m in self.run_dump("list network interfaces", msg).await? {
            let RouteNetlinkMessage::NewLink(m) = m else {
                continue;
            };
            if let Some((name, link)) = link_of(&m) {
                state.links.insert(name, link);
                continue;
            }
            let bridge = m.attributes.iter().any(|a| {
                matches!(a, LinkAttribute::LinkInfo(infos)
                    if infos.contains(&LinkInfo::Kind(InfoKind::Bridge)))
            });
            let name = m.attributes.iter().find_map(|a| match a {
                LinkAttribute::IfName(n) => Some(n.clone()),
                _ => None,
            });
            let Some(name) = name else {
                continue;
            };
            others.insert(m.header.index, name.clone());
            if bridge {
                state.bridges.insert(name, m.header.index);
            }
        }
        if state.links.is_empty() {
            return Ok(others);
        }
        let mut vlans = self.port_vlans().await?;
        for link in state.links.values_mut() {
            link.vlans = vlans.remove(&link.index).unwrap_or_default();
        }
        Ok(others)
    }

    /// The rules and routes of one family, with none for a kernel without
    /// it.
    async fn box_routing(&self, v6: bool, state: &mut BoxState) -> SysResult<()> {
        let links: BTreeMap<u32, String> = state
            .links
            .iter()
            .map(|(name, link)| (link.index, name.clone()))
            .collect();
        let mut get = RuleMessage::default();
        get.header.family = family(v6);
        let rules = match self
            .run_dump("list routing rules", RouteNetlinkMessage::GetRule(get))
            .await
        {
            Err(e) if v6 && no_family(&e) => return Ok(()),
            r => r?,
        };
        state.rules.extend(rules.iter().filter_map(|m| match m {
            RouteNetlinkMessage::NewRule(m) => rule_of(m, v6),
            _ => None,
        }));
        let mut get = RouteMessage::default();
        get.header.address_family = family(v6);
        let routes = self
            .run_dump("list routes", RouteNetlinkMessage::GetRoute(get))
            .await?;
        for m in &routes {
            let RouteNetlinkMessage::NewRoute(m) = m else {
                continue;
            };
            if let Some(route) = route_of(m, v6, &links) {
                state.routes.insert(route);
            } else {
                state.main.extend(main_net(m, v6));
                state.gateways.extend(gateways(m));
            }
        }
        Ok(())
    }

    /// The addresses of the box interfaces, and the IPv4 ones of the
    /// `others`.
    async fn box_addresses(
        &self,
        state: &mut BoxState,
        others: &BTreeMap<u32, String>,
    ) -> SysResult<()> {
        let hosts: BTreeMap<u32, &String> = state
            .links
            .iter()
            .filter(|(name, _)| !is_port_name(name))
            .map(|(name, link)| (link.index, name))
            .collect();
        let msg = RouteNetlinkMessage::GetAddress(AddressMessage::default());
        for m in self.run_dump("list addresses", msg).await? {
            let RouteNetlinkMessage::NewAddress(m) = m else {
                continue;
            };
            if let Some(name) = hosts.get(&m.header.index) {
                if let Some((net, failed)) = address_of(&m) {
                    state.addresses.insert(((*name).clone(), net), failed);
                }
                continue;
            }
            // (One without a name came after the links were read: its
            // address counts all the same.)
            let name = others
                .get(&m.header.index)
                .cloned()
                .unwrap_or_else(|| format!("interface {}", m.header.index));
            let (own, far) = ends_of(&m);
            state.others.extend(own.map(|a| (a, name.clone())));
            state.far_ends.extend(far.map(|a| (a, name)));
        }
        Ok(())
    }
}

fn no_family(e: &SysError) -> bool {
    e.source
        .downcast_ref::<rtnetlink::Error>()
        .and_then(code)
        .is_some_and(|c| matches!(c, EAFNOSUPPORT | EOPNOTSUPP))
}

impl BoxOps for LinuxSystem {
    async fn box_state(&self) -> SysResult<BoxState> {
        let mut state = BoxState::default();
        let others = self.net.box_links(&mut state).await?;
        self.net.box_addresses(&mut state, &others).await?;
        self.net.box_routing(false, &mut state).await?;
        self.net.box_routing(true, &mut state).await?;
        for name in state.links.keys().filter(|n| !is_port_name(n)) {
            for path in sysctl_paths(name) {
                if let Ok(value) = std::fs::read_to_string(format!("{SYSCTLS}/{path}")) {
                    state.sysctls.insert(path, value.trim().to_string());
                }
            }
        }
        let (filter, arp) = table_hashes(&list_tables().await?)?;
        if filter.is_some() && !state.links.is_empty() {
            let json = nft_json("list nftables chains", &["list", "chains"]).await?;
            (state.filtered, state.drops) = chains(&json)?;
        }
        state.filter = filter;
        state.arp = arp;
        Ok(state)
    }

    async fn box_step(&self, step: &Step) -> SysResult<()> {
        let net = &self.net;
        let handle = net.handle();
        match step {
            Step::DelAddress(name, address) => {
                let mut msg = AddressMessage::default();
                msg.header.family = family(address.addr().is_ipv6());
                msg.header.prefix_len = address.prefix_len();
                msg.header.index = net.box_index(name).await?;
                msg.attributes = vec![
                    AddressAttribute::Local(address.addr()),
                    AddressAttribute::Address(address.addr()),
                ];
                let done = handle.address().del(msg).execute().await;
                unless(done, &[EADDRNOTAVAIL, ENODEV], step)
            }
            Step::DelLink(name) => {
                let done = handle
                    .link()
                    .del_with_message(LinkUnspec::new_with_name(name).build())
                    .execute()
                    .await;
                unless(done, &[ENODEV], step)
            }
            Step::DelRule(rule) => {
                let done = handle.rule().del(rule_message(rule)).execute().await;
                unless(done, &[ENOENT], step)
            }
            Step::DelRoute(route) => {
                let dev = match &route.dev {
                    // (An interface of another name, see `route_of`: by the
                    // destination alone.)
                    Some(name) if name.is_empty() => Some(0),
                    Some(name) => Some(net.box_index(name).await?),
                    None => None,
                };
                let msg = route_message(route, dev, false);
                let done = handle.route().del(msg).execute().await;
                unless(done, &[ESRCH, ENOENT, ENODEV], step)
            }
            Step::Create { name, port, mac } => {
                net.create_veth(name, port, *mac).await?;
                net.label_new(name, OWNER_ALIAS).await?;
                net.label_new(port, OWNER_ALIAS).await?;
                let set = LinkUnspec::new_with_name(port)
                    .address(port_mac(*mac).to_vec())
                    .build();
                unless(handle.link().set(set).execute().await, &[], step)
            }
            Step::Mark(name) => net.label_new(name, OWNER_ALIAS).await,
            Step::Mtu(name) => {
                let change = LinkUpdate {
                    mtu: Some(MTU),
                    ..LinkUpdate::default()
                };
                net.update_link(net.box_index(name).await?, &change).await
            }
            Step::Filter(script) | Step::Unfilter(script, _) => {
                apply_script(&format!("apply nftables table netdev {TABLE}"), script).await
            }
            Step::Arp(script) => {
                apply_script(&format!("apply nftables table arp {TABLE}"), script).await
            }
            Step::Sysctl(path, value) => {
                let file = format!("{SYSCTLS}/{path}");
                match std::fs::write(&file, value) {
                    // Read-only (a container), but as it is to be.
                    Err(_)
                        if std::fs::read_to_string(&file).is_ok_and(|has| has.trim() == *value) =>
                    {
                        Ok(())
                    }
                    // A kernel without IPv6: nothing to switch off.
                    Err(e)
                        if e.kind() == std::io::ErrorKind::NotFound
                            && path.ends_with("/disable_ipv6")
                            && *value == "1" =>
                    {
                        Ok(())
                    }
                    r => r.map_err(|e| SysError::new(step.what(), e)),
                }
            }
            Step::Attach(name, bridge) => {
                let change = LinkUpdate {
                    master: Some(Some(net.box_index(bridge).await?)),
                    ..LinkUpdate::default()
                };
                net.update_link(net.box_index(name).await?, &change).await
            }
            Step::Vlan(name, vid, others) => {
                let index = net.box_index(name).await?;
                net.del_vlans(index, false, others).await?;
                net.add_vlans(index, false, &[(*vid, VlanFlags::NATIVE)])
                    .await
            }
            Step::Up(name, up) => {
                let change = LinkUpdate {
                    up: Some(*up),
                    ..LinkUpdate::default()
                };
                net.update_link(net.box_index(name).await?, &change).await
            }
            Step::AddRule(rule) => {
                let mut req = handle.rule().add();
                *req.message_mut() = rule_message(rule);
                unless(req.execute().await, &[EEXIST], step)
            }
            Step::AddRoute(route) => {
                let dev = match &route.dev {
                    Some(name) => Some(net.box_index(name).await?),
                    None => None,
                };
                let msg = route_message(route, dev, true);
                let done = handle.route().add(msg).replace().execute().await;
                unless(done, &[EEXIST], step)
            }
            Step::AddAddress(name, address) => {
                let mut req = handle.address().add(
                    net.box_index(name).await?,
                    address.addr(),
                    address.prefix_len(),
                );
                // Without the route in the main table.
                req.message_mut()
                    .attributes
                    .push(AddressAttribute::Flags(AddressFlags::Noprefixroute));
                unless(req.execute().await, &[EEXIST], step)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtnetlink::packet_route::route::RouteNextHop;

    fn rule() -> BoxRule {
        BoxRule {
            v6: false,
            priority: 1112,
            from: Some("0.0.0.0/32".parse().unwrap()),
            to: Some("192.0.2.0/24".parse().unwrap()),
            oif: None,
            local: false,
            udp_sport: None,
            table: 254,
            no_default: true,
        }
    }

    #[test]
    fn a_rule_is_read_back_as_written() {
        let own = BoxRule {
            from: None,
            to: None,
            oif: Some("wlh10".into()),
            table: 0x5780_000a,
            no_default: false,
            ..rule()
        };
        let port = BoxRule {
            v6: true,
            from: None,
            to: None,
            local: true,
            udp_sport: Some(51823),
            no_default: false,
            ..rule()
        };
        for rule in [rule(), own, port] {
            assert_eq!(rule_of(&rule_message(&rule), rule.v6), Some(rule.clone()));
        }
        // What the kernel adds, and a rule of another program.
        let mut msg = rule_message(&rule());
        msg.attributes
            .push(RuleAttribute::SuppressPrefixLen(u32::MAX));
        assert_eq!(rule_of(&msg, false), Some(rule()));
        msg.attributes
            .retain(|a| !matches!(a, RuleAttribute::Protocol(_)));
        assert_eq!(rule_of(&msg, false), None);
    }

    #[test]
    fn a_route_is_read_back_as_written() {
        let links: BTreeMap<u32, String> =
            [(7, "wlh10".to_string()), (8, "wlhp10".to_string())].into();
        let end = BoxRoute {
            table: 0x5780_000a,
            to: "0.0.0.0/0".parse().unwrap(),
            dev: None,
            gateway: None,
            src: None,
        };
        let net = BoxRoute {
            to: "192.0.2.0/24".parse().unwrap(),
            dev: Some("wlh10".into()),
            src: Some("192.0.2.57".parse().unwrap()),
            ..end.clone()
        };
        let far = BoxRoute {
            to: "2001:db8:20::/64".parse().unwrap(),
            dev: Some("wlh10".into()),
            gateway: Some("fe80::1".parse().unwrap()),
            ..end.clone()
        };
        for route in [&end, &net, &far] {
            let v6 = matches!(route.to, IpNet::V6(_));
            let dev = route.dev.as_ref().map(|_| 7);
            let msg = route_message(route, dev, true);
            assert_eq!(route_of(&msg, v6, &links).as_ref(), Some(route));
        }
        // One in the main table goes, but not what the kernel needs there,
        // nor one of another interface.
        let main = BoxRoute {
            table: 254,
            ..net.clone()
        };
        let msg = route_message(&main, Some(7), true);
        assert_eq!(route_of(&msg, false, &links), Some(main.clone()));
        let msg = route_message(&main, Some(3), true);
        assert_eq!(route_of(&msg, false, &links), None);
        assert_eq!(main_net(&msg, false), Some(main.to));
        let default = BoxRoute {
            to: "0.0.0.0/0".parse().unwrap(),
            ..main.clone()
        };
        assert_eq!(
            main_net(&route_message(&default, Some(3), true), false),
            None
        );
        let link_local = BoxRoute {
            to: "fe80::/64".parse().unwrap(),
            src: None,
            ..main
        };
        let msg = route_message(&link_local, Some(7), true);
        assert_eq!(route_of(&msg, true, &links), None);
    }

    #[test]
    fn the_addresses_and_gateways_of_other_interfaces_are_found() {
        let a = |text: &str| text.parse::<Ipv4Addr>().unwrap();
        let message = |local: Option<&str>, address: &str| {
            let mut m = AddressMessage::default();
            m.attributes = local
                .map(|l| AddressAttribute::Local(a(l).into()))
                .into_iter()
                .chain([AddressAttribute::Address(a(address).into())])
                .collect();
            m
        };
        let (own, far) = (a("198.51.100.7"), a("198.51.100.1"));
        // An Ethernet interface names its address twice, PPP both ends.
        for (m, ends) in [
            (
                message(Some("198.51.100.7"), "198.51.100.7"),
                (Some(own), None),
            ),
            (message(None, "198.51.100.7"), (Some(own), None)),
            (
                message(Some("198.51.100.7"), "198.51.100.1"),
                (Some(own), Some(far)),
            ),
            (AddressMessage::default(), (None, None)),
        ] {
            assert_eq!(ends_of(&m), ends);
        }
        let mut route = RouteMessage::default();
        assert!(gateways(&route).is_empty());
        route
            .attributes
            .push(RouteAttribute::Gateway(RouteAddress::Inet(far)));
        assert_eq!(gateways(&route), [far]);
        let way = |gateway| {
            let mut out = RouteNextHop::default();
            out.attributes
                .push(RouteAttribute::Gateway(RouteAddress::Inet(gateway)));
            out
        };
        route.attributes = vec![RouteAttribute::MultiPath(vec![way(far), way(own)])];
        assert_eq!(gateways(&route), [far, own]);
    }

    #[test]
    fn the_filter_is_found_by_its_tables_and_chains() {
        let json = r#"{"nftables": [
            {"metainfo": {"version": "1.1.3"}},
            {"table": {"family": "ip", "name": "nat", "handle": 1}},
            {"table": {"family": "netdev", "name": "wanderlan-box", "handle": 2, "comment": "wanderlan box 0123"}},
            {"table": {"family": "inet", "name": "wanderlan-box", "handle": 3, "comment": "wanderlan box 0123"}},
            {"table": {"family": "arp", "name": "wanderlan-box", "handle": 4, "comment": "wanderlan box 4567"}}
        ]}"#;
        assert_eq!(
            table_hashes(json).unwrap(),
            (Some("0123".into()), Some("4567".into()))
        );
        // Half of it is not the filter.
        let half = json.replace("\"inet\"", "\"bridge\"");
        assert_eq!(table_hashes(&half).unwrap().0, Some("?".into()));
        let json = r#"{"nftables": [
            {"chain": {"family": "netdev", "table": "wanderlan-box", "name": "in_wlh10", "handle": 1, "dev": "wlh10", "type": "filter", "hook": "ingress", "prio": 0, "policy": "drop"}},
            {"chain": {"family": "netdev", "table": "wanderlan-box", "name": "out_wlh10", "handle": 2, "dev": "wlh10", "type": "filter", "hook": "egress", "prio": 0, "policy": "accept"}},
            {"chain": {"family": "netdev", "table": "wanderlan-box", "name": "in_wlh20_a", "handle": 3, "dev": ["wlh20-a"], "type": "filter", "hook": "ingress", "prio": 0, "policy": "drop"}},
            {"chain": {"family": "netdev", "table": "wanderlan-box", "name": "in_wlh30", "handle": 4}},
            {"chain": {"family": "netdev", "table": "other", "name": "in_wlh40", "handle": 1, "dev": "wlh40"}},
            {"chain": {"family": "inet", "table": "filter", "name": "input", "handle": 1, "type": "filter", "hook": "input", "prio": 0, "policy": "drop"}},
            {"chain": {"family": "inet", "table": "filter", "name": "output", "handle": 2, "type": "filter", "hook": "output", "prio": 0, "policy": "accept"}}
        ]}"#;
        let (filtered, drops) = chains(json).unwrap();
        assert_eq!(
            filtered,
            ["wlh10".to_string(), "wlh20-a".to_string()].into()
        );
        assert_eq!(drops, ["inet filter input".to_string()].into());
    }

    #[test]
    fn the_port_has_a_mac_of_its_own() {
        assert_eq!(port_mac([2, 1, 2, 3, 4, 5]), [0xfe, 1, 2, 3, 4, 5]);
        assert_eq!(port_mac([0xfe, 1, 2, 3, 4, 5]), [0xfa, 1, 2, 3, 4, 5]);
    }
}
