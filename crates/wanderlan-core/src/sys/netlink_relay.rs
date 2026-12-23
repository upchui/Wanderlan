//! The routing of the lane relay's legs ([`crate::relay`]) with rtnetlink:
//! its rules by TCP port and its routes in the lane tables, all of
//! `proto` [`RT_PROTOCOL`] (88), which only the relay writes and removes
//! (the breakout's reconcile takes 87 for its own). Only where the relay
//! runs, and at the cleanup after a run that had it.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use rtnetlink::RouteMessageBuilder;
use rtnetlink::packet_route::IpProtocol;
use rtnetlink::packet_route::route::{
    RouteAddress, RouteAttribute, RouteMessage, RouteMetric, RouteProtocol, RouteScope, RouteType,
};
use rtnetlink::packet_route::rule::{RuleAction, RuleAttribute, RuleMessage, RulePortRange};

use super::netlink::Netlink;
use super::{SysError, SysResult};
use crate::relay::{
    LEG_ADVMSS, PORTS, RT_PROTOCOL, RelayRoute, RelayRule, RouteTarget, TABLE_BASE,
};

/// `EEXIST`, `ENOENT`, `ESRCH`.
const EEXIST: i32 = 17;
const ENOENT: i32 = 2;
const ESRCH: i32 = 3;

fn code(e: &rtnetlink::Error) -> Option<i32> {
    match e {
        rtnetlink::Error::NetlinkError(err) => err.code.map(|c| -c.get()),
        _ => None,
    }
}

/// The relay's rule of `msg`, if it is one (its protocol); one it cannot
/// read as such (also one by another input interface than `lo`) is `None`
/// in the pair (it goes).
fn rule_of(msg: &RuleMessage) -> Option<Option<RelayRule>> {
    let ours = msg.attributes.iter().any(
        |a| matches!(a, RuleAttribute::Protocol(RouteProtocol::Other(p)) if *p == RT_PROTOCOL),
    );
    if !ours {
        return None;
    }
    let mut rule = RelayRule {
        pref: 0,
        table: u32::from(msg.header.table),
        from: None,
        to: None,
        sport: None,
        dport: None,
        iif_lo: false,
    };
    let mut tcp = false;
    let mut other_iif = false;
    for a in &msg.attributes {
        match a {
            RuleAttribute::Iifname(n) if n == "lo" => rule.iif_lo = true,
            RuleAttribute::Iifname(_) => other_iif = true,
            RuleAttribute::Priority(p) => rule.pref = *p,
            RuleAttribute::Table(t) => rule.table = *t,
            RuleAttribute::Source(IpAddr::V4(s)) if msg.header.src_len == 32 => {
                rule.from = Some(*s);
            }
            RuleAttribute::Destination(IpAddr::V4(d)) => rule.to = Some((*d, msg.header.dst_len)),
            RuleAttribute::IpProtocol(IpProtocol::Tcp) => tcp = true,
            RuleAttribute::SourcePortRange(r) if r.start == r.end => rule.sport = Some(r.start),
            RuleAttribute::DestinationPortRange(r) if r.start == r.end => {
                rule.dport = Some(r.start);
            }
            _ => {}
        }
    }
    Some((tcp && !other_iif).then_some(rule))
}

/// The metrics of a leg's route that stay as they are: its MTU
/// (`RTAX_LOCK`, a bit per metric). Its segments then go without DF. With
/// it one larger than a route whose MTU just fell was answered by this box
/// itself (ICMP "fragmentation needed"), and the kernel kept that MTU for
/// 10 minutes for the peer's inner address in the main table: it
/// fragmented the tunnel's packets there before the bundling got them
/// ([`super::bundle`]).
const MTU_LOCKED: u32 = 1 << 2;

/// The relay's route of `msg` (by its protocol, in a lane table), with
/// the names of the interfaces by index; one it cannot read as such is
/// `None` in the pair. An MTU that is not locked ([`MTU_LOCKED`]) is read
/// as 0, which no route wanted has: it is replaced in its place.
fn route_of(msg: &RouteMessage, names: &BTreeMap<u32, String>) -> Option<Option<RelayRoute>> {
    if msg.header.protocol != RouteProtocol::Other(RT_PROTOCOL) {
        return None;
    }
    let mut table = u32::from(msg.header.table);
    let mut dst = None;
    let mut oif = None;
    let mut src = None;
    let mut mtu = None;
    let mut locked = false;
    for a in &msg.attributes {
        match a {
            RouteAttribute::Table(t) => table = *t,
            RouteAttribute::Destination(RouteAddress::Inet(d)) => dst = Some(*d),
            RouteAttribute::Oif(i) => oif = Some(*i),
            RouteAttribute::PrefSource(RouteAddress::Inet(s)) => src = Some(*s),
            RouteAttribute::Metrics(m) => {
                mtu = m.iter().find_map(|m| match m {
                    RouteMetric::Mtu(v) => u16::try_from(*v).ok(),
                    _ => None,
                });
                locked = m.contains(&RouteMetric::Lock(MTU_LOCKED));
            }
            _ => {}
        }
    }
    if !(0..PORTS.len()).any(|slot| table == TABLE_BASE + slot as u32) {
        return None;
    }
    let dst = (
        dst.unwrap_or(Ipv4Addr::UNSPECIFIED),
        msg.header.destination_prefix_length,
    );
    let target = match msg.header.kind {
        RouteType::Unreachable => RouteTarget::Unreachable,
        RouteType::Unicast => {
            let (Some(dev), Some(src), Some(mtu)) = (oif.and_then(|i| names.get(&i)), src, mtu)
            else {
                return Some(None);
            };
            RouteTarget::Dev {
                dev: dev.clone(),
                src,
                mtu: if locked { mtu } else { 0 },
            }
        }
        _ => return Some(None),
    };
    Some(Some(RelayRoute { table, dst, target }))
}

impl Netlink {
    /// The relay's rules (IPv4) with the messages to delete them, those by
    /// an input interface first: the kernel deletes the first rule that
    /// matches what a message names, and one without an input interface
    /// names none (it would take one with `iif lo` that differs only in
    /// that and comes first; deleted after those, it finds only itself).
    pub async fn relay_rules(&self) -> SysResult<Vec<(Option<RelayRule>, RuleMessage)>> {
        let mut rules: Vec<(Option<RelayRule>, RuleMessage)> = self
            .dump_rules(false)
            .await?
            .into_iter()
            .filter_map(|m| rule_of(&m).map(|r| (r, m)))
            .collect();
        rules.sort_by_key(|(_, m)| {
            !m.attributes
                .iter()
                .any(|a| matches!(a, RuleAttribute::Iifname(_)))
        });
        Ok(rules)
    }

    /// Adds the relay's rule `rule` (there already: fine).
    pub async fn add_relay_rule(&self, rule: &RelayRule) -> SysResult<()> {
        let mut req = self
            .handle()
            .rule()
            .add()
            .v4()
            .table_id(rule.table)
            .priority(rule.pref)
            .action(RuleAction::ToTable);
        if let Some(from) = rule.from {
            req = req.source_prefix(from, 32);
        }
        if let Some((to, len)) = rule.to {
            req = req.destination_prefix(to, len);
        }
        let attrs = &mut req.message_mut().attributes;
        if rule.iif_lo {
            attrs.push(RuleAttribute::Iifname("lo".into()));
        }
        attrs.push(RuleAttribute::IpProtocol(IpProtocol::Tcp));
        if let Some(p) = rule.sport {
            attrs.push(RuleAttribute::SourcePortRange(RulePortRange {
                start: p,
                end: p,
            }));
        }
        if let Some(p) = rule.dport {
            attrs.push(RuleAttribute::DestinationPortRange(RulePortRange {
                start: p,
                end: p,
            }));
        }
        attrs.push(RuleAttribute::Protocol(RouteProtocol::Other(RT_PROTOCOL)));
        match req.execute().await {
            Err(e) if code(&e) == Some(EEXIST) => Ok(()),
            r => r.map_err(|e| SysError::new(format!("add the routing rule {rule:?}"), e)),
        }
    }

    /// Deletes a rule as it was read.
    pub async fn del_relay_rule(&self, msg: RuleMessage) -> SysResult<()> {
        match self.handle().rule().del(msg).execute().await {
            Err(e) if code(&e) == Some(ENOENT) => Ok(()),
            r => r.map_err(|e| SysError::new("delete a routing rule of the lane relay", e)),
        }
    }

    /// The relay's routes (in its lane tables) with the messages to delete
    /// them.
    pub async fn relay_routes(&self) -> SysResult<Vec<(Option<RelayRoute>, RouteMessage)>> {
        let names: BTreeMap<u32, String> = self
            .link_flags()
            .await?
            .into_iter()
            .map(|(i, (n, ..))| (i, n))
            .collect();
        Ok(self
            .dump_routes(false)
            .await?
            .into_iter()
            .filter_map(|m| route_of(&m, &names).map(|r| (r, m)))
            .collect())
    }

    /// Puts the relay's route `route` in place (replacing one to the same
    /// destination in its table: a lane that changes its device changes it
    /// in one step). `index`: the index of its device (where it has one).
    pub async fn put_relay_route(&self, route: &RelayRoute, index: Option<u32>) -> SysResult<()> {
        let mut b = RouteMessageBuilder::<Ipv4Addr>::new()
            .table_id(route.table)
            .destination_prefix(route.dst.0, route.dst.1)
            .protocol(RouteProtocol::Other(RT_PROTOCOL));
        let mut metrics = None;
        match &route.target {
            RouteTarget::Unreachable => b = b.kind(RouteType::Unreachable),
            RouteTarget::Dev { dev, src, mtu } => {
                let Some(index) = index else {
                    return Err(SysError::new(
                        format!("add the route {route:?}"),
                        format!("interface {dev} is not there"),
                    ));
                };
                b = b
                    .output_interface(index)
                    .scope(RouteScope::Link)
                    .pref_source(*src);
                metrics = Some(vec![
                    RouteMetric::Lock(MTU_LOCKED),
                    RouteMetric::Mtu(u32::from(*mtu)),
                    RouteMetric::Advmss(u32::from(LEG_ADVMSS)),
                ]);
            }
        }
        let mut msg = b.build();
        if let Some(m) = metrics {
            msg.attributes.push(RouteAttribute::Metrics(m));
        }
        match self.handle().route().add(msg).replace().execute().await {
            Err(e) if code(&e) == Some(EEXIST) => Ok(()),
            r => r.map_err(|e| SysError::new(format!("add the route {route:?}"), e)),
        }
    }

    /// Deletes a route as it was read.
    pub async fn del_relay_route(&self, msg: RouteMessage) -> SysResult<()> {
        match self.handle().route().del(msg).execute().await {
            Err(e) if matches!(code(&e), Some(ENOENT | ESRCH)) => Ok(()),
            r => r.map_err(|e| SysError::new("delete a route of the lane relay", e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rule_of_the_relay_is_read_back_as_written() {
        let mut msg = RuleMessage::default();
        msg.header.family = rtnetlink::packet_route::AddressFamily::Inet;
        msg.header.src_len = 32;
        msg.attributes.extend([
            RuleAttribute::Priority(1061),
            RuleAttribute::Table(TABLE_BASE + 1),
            RuleAttribute::Source(IpAddr::V4(Ipv4Addr::new(241, 1, 2, 3))),
            RuleAttribute::IpProtocol(IpProtocol::Tcp),
            RuleAttribute::SourcePortRange(RulePortRange {
                start: 51825,
                end: 51825,
            }),
        ]);
        // Not of the relay without its protocol.
        assert_eq!(rule_of(&msg), None);
        msg.attributes
            .push(RuleAttribute::Protocol(RouteProtocol::Other(RT_PROTOCOL)));
        let want = crate::relay::rules(Ipv4Addr::new(241, 1, 2, 3), true, 4)[1];
        assert_eq!(rule_of(&msg), Some(Some(want)));
        // With `iif lo`: the rule of a box without strict reverse path
        // filtering; another input interface is none of the relay's.
        msg.attributes.push(RuleAttribute::Iifname("lo".into()));
        let want = crate::relay::rules(Ipv4Addr::new(241, 1, 2, 3), false, 4)[1];
        assert_eq!(rule_of(&msg), Some(Some(want)));
        msg.attributes.pop();
        msg.attributes.push(RuleAttribute::Iifname("eth0".into()));
        assert_eq!(rule_of(&msg), Some(None));
    }

    #[test]
    fn a_route_of_the_relay_is_read_back_as_written() {
        let names: BTreeMap<u32, String> = [(5, "wlgx1".to_string())].into();
        let mut msg = RouteMessageBuilder::<Ipv4Addr>::new()
            .table_id(TABLE_BASE + 1)
            .destination_prefix(Ipv4Addr::new(242, 0, 0, 1), 32)
            .protocol(RouteProtocol::Other(RT_PROTOCOL))
            .output_interface(5)
            .pref_source(Ipv4Addr::new(241, 1, 2, 3))
            .build();
        let route = |mtu| {
            Some(Some(RelayRoute {
                table: TABLE_BASE + 1,
                dst: (Ipv4Addr::new(242, 0, 0, 1), 32),
                target: RouteTarget::Dev {
                    dev: "wlgx1".into(),
                    src: Ipv4Addr::new(241, 1, 2, 3),
                    mtu,
                },
            }))
        };
        msg.attributes.push(RouteAttribute::Metrics(vec![
            RouteMetric::Lock(MTU_LOCKED),
            RouteMetric::Mtu(1420),
            RouteMetric::Advmss(1380),
        ]));
        assert_eq!(route_of(&msg, &names), route(1420));
        // One of a version that did not lock the MTU: another than wanted,
        // to the same destination.
        msg.attributes.pop();
        msg.attributes.push(RouteAttribute::Metrics(vec![
            RouteMetric::Mtu(1420),
            RouteMetric::Advmss(1380),
        ]));
        assert_eq!(route_of(&msg, &names), route(0));
        let unreachable = RouteMessageBuilder::<Ipv4Addr>::new()
            .table_id(TABLE_BASE + 3)
            .destination_prefix(Ipv4Addr::new(240, 0, 0, 0), 5)
            .protocol(RouteProtocol::Other(RT_PROTOCOL))
            .kind(RouteType::Unreachable)
            .build();
        assert_eq!(
            route_of(&unreachable, &names),
            Some(Some(RelayRoute {
                table: TABLE_BASE + 3,
                dst: crate::relay::INNER_NET,
                target: RouteTarget::Unreachable,
            }))
        );
        // Another table, another protocol: not the relay's.
        let other = RouteMessageBuilder::<Ipv4Addr>::new()
            .table_id(TABLE_BASE + 16)
            .protocol(RouteProtocol::Other(RT_PROTOCOL))
            .build();
        assert_eq!(route_of(&other, &names), None);
        let breakout = RouteMessageBuilder::<Ipv4Addr>::new()
            .table_id(TABLE_BASE)
            .protocol(RouteProtocol::Other(87))
            .build();
        assert_eq!(route_of(&breakout, &names), None);
    }

    mod in_kernel {
        use super::*;

        /// The rules and routes of the relay in this network namespace
        /// (that of the test container): written, read back as written,
        /// and gone again; the routing takes a subflow's port to its
        /// lane's table.
        #[test]
        #[ignore = "needs CAP_NET_ADMIN"]
        fn rules_and_routes_round_trip() {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                let net = Netlink::connect().unwrap();
                let own = Ipv4Addr::new(240, 98, 0, 1);
                let peer = Ipv4Addr::new(240, 98, 0, 2);
                // Those of strict reverse path filtering (as versions
                // before 1.3.18 wrote them everywhere), then those of `iif
                // lo` next to them (they differ only in that): the first
                // go by their messages and leave the others.
                let strict = crate::relay::rules(own, true, 16);
                let rules = crate::relay::rules(own, false, 16);
                for r in strict.iter().chain(&rules) {
                    net.add_relay_rule(r).await.unwrap();
                }
                let mut got: Vec<RelayRule> = net
                    .relay_rules()
                    .await
                    .unwrap()
                    .into_iter()
                    .filter_map(|(r, _)| r)
                    .collect();
                got.sort();
                let mut want: Vec<RelayRule> = strict.iter().chain(&rules).copied().collect();
                want.sort();
                assert_eq!(got, want);
                for (r, m) in net.relay_rules().await.unwrap() {
                    if r.is_some_and(|r| !r.iif_lo) {
                        net.del_relay_rule(m).await.unwrap();
                    }
                }
                // Twice: fine.
                net.add_relay_rule(&rules[0]).await.unwrap();
                let mut got: Vec<RelayRule> = net
                    .relay_rules()
                    .await
                    .unwrap()
                    .into_iter()
                    .filter_map(|(r, _)| r)
                    .collect();
                got.sort();
                let mut want = rules.clone();
                want.sort();
                assert_eq!(got, want);
                // lo stands in for a lane device.
                let routes = crate::relay::routes(
                    own,
                    |_| "lo".to_string(),
                    &[crate::relay::LegPeer {
                        inner: peer,
                        active: 2,
                        live: [1].into(),
                        mtu: 1420,
                        mtus: [1440, 1440, 1420, 1440],
                    }],
                    16,
                );
                net.wg_add_address(1, "lo", own).await.unwrap();
                for r in &routes {
                    let index = matches!(r.target, RouteTarget::Dev { .. }).then_some(1);
                    net.put_relay_route(r, index).await.unwrap();
                }
                let got: std::collections::BTreeSet<RelayRoute> = net
                    .relay_routes()
                    .await
                    .unwrap()
                    .into_iter()
                    .filter_map(|(r, _)| r)
                    .collect();
                assert_eq!(got, routes);
                for (_, m) in net.relay_routes().await.unwrap() {
                    net.del_relay_route(m).await.unwrap();
                }
                for (_, m) in net.relay_rules().await.unwrap() {
                    net.del_relay_rule(m).await.unwrap();
                }
                assert!(net.relay_routes().await.unwrap().is_empty());
                assert!(net.relay_rules().await.unwrap().is_empty());
                net.wg_del_address(1, "lo", own).await.unwrap();
            });
        }
    }
}
