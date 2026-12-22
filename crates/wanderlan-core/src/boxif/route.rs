//! The routing of the box interfaces: the rules and the routing table of
//! each, from its settings and its addresses ([`Live`]). The main table
//! never changes.
//!
//! In IPv4 a rule `from 0.0.0.0/32` matches what has no source yet: a new
//! connection of the box, never an answer and never a forwarded packet. In
//! IPv6 a rule with `from` matches only once there is a source, so there
//! what has one is sent to the main table first ([`WITH_SOURCE`]).

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};

use super::{BoxSpec, Common};

/// Routing protocol of the rules and routes of the box interfaces (`proto
/// 89`): the cleanup finds them by it. (The breakouts have 87, the lane
/// relay 88.)
pub const RT_PROTOCOL: u8 = 89;
/// The main routing table.
pub const MAIN: u32 = 254;
/// What has the address of an interface, or is bound to one: its table.
/// After the rules of the breakouts ([`crate::breakout::RULE_PRIORITY`]).
pub const OWN: u32 = 1110;
/// What never goes to an interface: the peers, and in IPv6 what has another
/// source already.
pub const NEVER: u32 = 1111;
/// New connections to a network of an interface: a way of the main table
/// there (besides its default route) goes first.
pub const KNOWN: u32 = 1112;
/// Then the table of the interface: the longest prefix first, this one less
/// its length from the longest there is (to 1241 for IPv6).
pub const NETS: u32 = 1113;
/// The rules of a default route, after those of the usual VPNs (Tailscale
/// from 5210) and before the main table (32766): wanderlan's own packets
/// and, in IPv6, what has a source stay; then a way of the main table that
/// is no default route; then the interface.
pub const DEFAULT: u32 = 32_700;
/// The sources of IPv6 connections that have chosen one: global and unique
/// local addresses.
const WITH_SOURCE: [Ipv6Net; 2] = [
    Ipv6Net::new_assert(Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0), 3),
    Ipv6Net::new_assert(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
];

/// What an interface has now: from its settings, DHCP or the router.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Live {
    /// Its IPv4 address with the prefix of its subnet.
    pub v4: Option<Ipv4Net>,
    /// The gateway of the VLAN.
    pub gateway: Option<Ipv4Addr>,
    /// Its IPv6 address with the prefix of its subnet.
    pub v6: Option<Ipv6Net>,
    /// The IPv6 gateway of the VLAN.
    pub gateway6: Option<Ipv6Addr>,
}

impl Live {
    /// Its address of a family with the prefix.
    pub fn address(&self, v6: bool) -> Option<IpNet> {
        if v6 {
            self.v6.map(IpNet::V6)
        } else {
            self.v4.map(IpNet::V4)
        }
    }

    /// Only a router on this link can carry replies. A configured override
    /// may no longer fit after DHCP or a router gives us a new prefix.
    pub(super) fn gateway(&self, v6: bool) -> Option<IpAddr> {
        if v6 {
            let (net, g) = (self.v6?, self.gateway6?);
            (g != net.addr()
                && !g.is_unspecified()
                && !g.is_loopback()
                && !g.is_multicast()
                && g.to_ipv4_mapped().is_none()
                && (g.is_unicast_link_local() || net.contains(&g)))
            .then_some(IpAddr::V6(g))
        } else {
            let (net, g) = (self.v4?, self.gateway?);
            gateway4(net, g).then_some(IpAddr::V4(g))
        }
    }
}

/// A possible next hop, including the other end of a /31.
pub(super) fn gateway4(net: Ipv4Net, g: Ipv4Addr) -> bool {
    g != net.addr()
        && net.contains(&g)
        && !g.is_unspecified()
        && !g.is_broadcast()
        && (net.prefix_len() >= 31 || (g != net.network() && g != net.broadcast()))
}

/// A routing rule of a box interface.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct BoxRule {
    /// IPv6 (else IPv4).
    pub v6: bool,
    /// Its priority.
    pub priority: u32,
    /// Only this source.
    pub from: Option<IpNet>,
    /// Only this destination.
    pub to: Option<IpNet>,
    /// Only what is bound to this interface.
    pub oif: Option<String>,
    /// Only what the box sends itself (`iif lo`).
    pub local: bool,
    /// Only UDP from this port.
    pub udp_sport: Option<u16>,
    /// The table it leads to.
    pub table: u32,
    /// Not its default route (`suppress_prefixlength 0`).
    pub no_default: bool,
}

/// A route in the table of a box interface.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct BoxRoute {
    /// The table.
    pub table: u32,
    /// The destination.
    pub to: IpNet,
    /// The interface; `None`: unreachable.
    pub dev: Option<String>,
    /// The next hop; `None`: on the link.
    pub gateway: Option<IpAddr>,
    /// The source new connections get (IPv4; in IPv6 the kernel chooses the
    /// address of the interface anyway).
    pub src: Option<Ipv4Addr>,
}

fn any(v6: bool) -> IpNet {
    if v6 {
        IpNet::V6(Ipv6Net::default())
    } else {
        IpNet::V4(Ipv4Net::default())
    }
}

fn is_v6(net: &IpNet) -> bool {
    matches!(net, IpNet::V6(_))
}

/// The rules of `boxes`, beside what wanderlan itself needs, and the
/// networks the box reaches through an earlier one of them already (by the
/// name of the later one; the first keeps new connections to them).
pub fn rules(
    boxes: &[(&BoxSpec, &Live)],
    common: &Common,
) -> (BTreeSet<BoxRule>, Vec<(String, IpNet)>) {
    let mut out = BTreeSet::new();
    let mut taken: BTreeSet<IpNet> = BTreeSet::new();
    let mut doubled = Vec::new();
    for (spec, live) in boxes {
        for v6 in [false, true] {
            let Some(address) = live.address(v6) else {
                continue;
            };
            let rule = |priority: u32, table: u32| BoxRule {
                v6,
                priority,
                from: None,
                to: None,
                oif: None,
                local: false,
                udp_sport: None,
                table,
                no_default: false,
            };
            out.insert(BoxRule {
                from: Some(IpNet::from(address.addr())),
                ..rule(OWN, spec.table)
            });
            out.insert(BoxRule {
                oif: Some(spec.name.clone()),
                ..rule(OWN, spec.table)
            });
            // What has no source yet.
            let new = |r: BoxRule| BoxRule {
                from: (!v6).then(|| IpNet::from(IpAddr::V4(Ipv4Addr::UNSPECIFIED))),
                local: v6,
                ..r
            };
            let gateway = live.gateway(v6).is_some();
            let everything = spec.settings.default_route && gateway;
            let nets = std::iter::once(address.trunc()).chain(
                spec.settings
                    .routes
                    .iter()
                    .filter(|n| gateway && is_v6(n) == v6)
                    .copied(),
            );
            let mut own = Vec::new();
            for net in nets {
                if !taken.insert(net) {
                    if !own.contains(&net) {
                        doubled.push((spec.name.clone(), net));
                    }
                    continue;
                }
                own.push(net);
                if v6 {
                    out.extend(WITH_SOURCE.iter().map(|from| BoxRule {
                        from: Some(IpNet::V6(*from)),
                        to: Some(net),
                        ..rule(NEVER, MAIN)
                    }));
                }
                out.insert(new(BoxRule {
                    to: Some(net),
                    no_default: true,
                    ..rule(KNOWN, MAIN)
                }));
                let first = NETS + u32::from(net.max_prefix_len() - net.prefix_len());
                out.insert(new(BoxRule {
                    to: Some(net),
                    ..rule(first, spec.table)
                }));
            }
            out.extend(
                common
                    .peers
                    .iter()
                    .filter(|p| p.is_ipv6() == v6)
                    .filter(|p| everything || own.iter().any(|n| n.contains(*p)))
                    .map(|p| BoxRule {
                        to: Some(IpNet::from(*p)),
                        ..rule(NEVER, MAIN)
                    }),
            );
            if !(everything && spec.carried) {
                continue;
            }
            out.extend(common.uplink_ports.iter().map(|port| BoxRule {
                local: true,
                udp_sport: Some(*port),
                ..rule(DEFAULT, MAIN)
            }));
            if v6 {
                out.extend(WITH_SOURCE.iter().map(|from| BoxRule {
                    from: Some(IpNet::V6(*from)),
                    ..rule(DEFAULT, MAIN)
                }));
            }
            out.insert(new(BoxRule {
                no_default: true,
                ..rule(DEFAULT + 1, MAIN)
            }));
            out.insert(new(rule(DEFAULT + 2, spec.table)));
        }
    }
    (out, doubled)
}

/// The routes of one interface. The `unreachable` at the end of each table
/// is there before the address: nothing with that address falls through to
/// the main table.
pub fn routes(spec: &BoxSpec, live: &Live) -> BTreeSet<BoxRoute> {
    let mut out = BTreeSet::new();
    for v6 in [false, true] {
        let Some(address) = live.address(v6) else {
            continue;
        };
        let src = match address.addr() {
            IpAddr::V4(a) => Some(a),
            IpAddr::V6(_) => None,
        };
        out.insert(BoxRoute {
            table: spec.table,
            to: any(v6),
            dev: None,
            gateway: None,
            src: None,
        });
        let mut add = |to: IpNet, gateway: Option<IpAddr>| {
            out.insert(BoxRoute {
                table: spec.table,
                to,
                dev: Some(spec.name.clone()),
                gateway,
                src,
            });
        };
        add(address.trunc(), None);
        if let Some(gateway) = live.gateway(v6) {
            for net in spec.settings.routes.iter().filter(|n| is_v6(n) == v6) {
                if *net != address.trunc() {
                    add(*net, Some(gateway));
                }
            }
            // OWN sends replies here whatever the sender's network. Only
            // rules() can direct new, unbound connections here too.
            add(any(v6), Some(gateway));
        }
    }
    out
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::config::BoxInterface;

    /// `wlh10` with the table 1000.
    pub(in crate::boxif) fn spec(settings: BoxInterface) -> BoxSpec {
        BoxSpec {
            network: None,
            tunnel: None,
            tunnel_name: None,
            vid: 10,
            name: "wlh10".into(),
            port: "wlhp10".into(),
            bridge: "br0".into(),
            table: 1000,
            mac: Some([0x0a, 0x5e, 0x21, 0x9c, 0x44, 0xb7]),
            mac_parts: Vec::new(),
            settings,
            idle: None,
            carried: true,
        }
    }

    pub(in crate::boxif) fn common() -> Common {
        Common {
            peers: [
                "203.0.113.5".parse().unwrap(),
                "192.0.2.200".parse().unwrap(),
            ]
            .into(),
            own_ports: [51821, 51822].into(),
            uplink_ports: [51821, 51823].into(),
        }
    }

    pub(in crate::boxif) fn live() -> Live {
        Live {
            v4: Some("192.0.2.57/24".parse().unwrap()),
            gateway: Some("192.0.2.1".parse().unwrap()),
            ..Live::default()
        }
    }

    /// A rule as `ip rule` says it.
    fn text(r: &BoxRule) -> String {
        let mut out = format!("{}:", r.priority);
        if let Some(from) = r.from {
            out += &format!(" from {from}");
        }
        if let Some(to) = r.to {
            out += &format!(" to {to}");
        }
        if let Some(oif) = &r.oif {
            out += &format!(" oif {oif}");
        }
        if r.local {
            out += " iif lo";
        }
        if let Some(port) = r.udp_sport {
            out += &format!(" udp sport {port}");
        }
        let table = if r.table == MAIN {
            "main".to_string()
        } else {
            r.table.to_string()
        };
        out += &format!(" lookup {table}");
        if r.no_default {
            out += " suppress_prefixlength 0";
        }
        out
    }

    fn texts(spec: &BoxSpec, live: &Live) -> Vec<String> {
        rules(&[(spec, live)], &common())
            .0
            .iter()
            .map(text)
            .collect()
    }

    fn route_texts(spec: &BoxSpec, live: &Live) -> Vec<String> {
        routes(spec, live)
            .iter()
            .map(|r| {
                let via = r.gateway.map_or(String::new(), |g| format!(" via {g}"));
                match &r.dev {
                    Some(dev) => format!("{}{via} dev {dev}", r.to),
                    None => format!("unreachable {}", r.to),
                }
            })
            .collect()
    }

    #[test]
    fn by_default_the_gateway_carries_replies_but_no_new_unbound_connections() {
        let spec = spec(BoxInterface::default());
        assert_eq!(
            texts(&spec, &live()),
            [
                "1110: oif wlh10 lookup 1000",
                "1110: from 192.0.2.57/32 lookup 1000",
                "1111: to 192.0.2.200/32 lookup main",
                "1112: from 0.0.0.0/32 to 192.0.2.0/24 lookup main suppress_prefixlength 0",
                "1121: from 0.0.0.0/32 to 192.0.2.0/24 lookup 1000",
            ]
        );
        assert_eq!(
            route_texts(&spec, &live()),
            [
                "unreachable 0.0.0.0/0",
                "0.0.0.0/0 via 192.0.2.1 dev wlh10",
                "192.0.2.0/24 dev wlh10"
            ]
        );
        assert!(texts(&spec, &Live::default()).is_empty());
    }

    #[test]
    fn routes_go_through_the_gateway() {
        let mut spec = spec(BoxInterface::default());
        spec.settings.routes = crate::config::parse_networks("198.51.100.0/24").unwrap();
        let rules = texts(&spec, &live());
        assert!(
            rules.contains(&"1121: from 0.0.0.0/32 to 198.51.100.0/24 lookup 1000".into()),
            "{rules:#?}"
        );
        assert_eq!(
            route_texts(&spec, &live()),
            [
                "unreachable 0.0.0.0/0",
                "0.0.0.0/0 via 192.0.2.1 dev wlh10",
                "192.0.2.0/24 dev wlh10",
                "198.51.100.0/24 via 192.0.2.1 dev wlh10"
            ]
        );
        // No gateway yet: the subnet alone.
        let bare = Live {
            gateway: None,
            ..live()
        };
        assert_eq!(
            route_texts(&spec, &bare),
            ["unreachable 0.0.0.0/0", "192.0.2.0/24 dev wlh10"]
        );
        assert!(!texts(&spec, &bare).iter().any(|r| r.contains("198.51.100")));
    }

    #[test]
    fn a_default_route_leaves_the_tunnels_alone() {
        let mut spec = spec(BoxInterface {
            default_route: true,
            ..BoxInterface::default()
        });
        let rules = texts(&spec, &live());
        for wanted in [
            "1111: to 203.0.113.5/32 lookup main",
            "32700: iif lo udp sport 51823 lookup main",
            "32701: from 0.0.0.0/32 lookup main suppress_prefixlength 0",
            "32702: from 0.0.0.0/32 lookup 1000",
        ] {
            assert!(rules.contains(&wanted.into()), "{wanted}: {rules:#?}");
        }
        assert!(route_texts(&spec, &live()).contains(&"0.0.0.0/0 via 192.0.2.1 dev wlh10".into()));
        // Without a tunnel that carries the VLAN new connections stay.
        spec.carried = false;
        assert!(texts(&spec, &live()).iter().all(|r| !r.starts_with("327")));
    }

    #[test]
    fn ipv6_sends_what_has_a_source_to_the_main_table_first() {
        let spec = spec(BoxInterface::default());
        let live = Live {
            v6: Some("2001:db8:10::57/64".parse().unwrap()),
            gateway6: Some("fe80::1".parse().unwrap()),
            ..Live::default()
        };
        assert_eq!(
            route_texts(&spec, &live),
            [
                "unreachable ::/0",
                "::/0 via fe80::1 dev wlh10",
                "2001:db8:10::/64 dev wlh10"
            ]
        );
        assert_eq!(
            texts(&spec, &live),
            [
                "1110: oif wlh10 lookup 1000",
                "1110: from 2001:db8:10::57/128 lookup 1000",
                "1111: from 2000::/3 to 2001:db8:10::/64 lookup main",
                "1111: from fc00::/7 to 2001:db8:10::/64 lookup main",
                "1112: to 2001:db8:10::/64 iif lo lookup main suppress_prefixlength 0",
                "1177: to 2001:db8:10::/64 iif lo lookup 1000",
            ]
        );
    }

    #[test]
    fn one_subnet_twice_the_first_keeps_new_connections() {
        let first = spec(BoxInterface::default());
        let mut second = first.clone();
        second.name = "wlh20".into();
        second.table = 2000;
        let other = Live {
            v4: Some("192.0.2.58/24".parse().unwrap()),
            ..Live::default()
        };
        let (rules, doubled) = rules(&[(&first, &live()), (&second, &other)], &common());
        assert_eq!(doubled, [("wlh20".into(), "192.0.2.0/24".parse().unwrap())]);
        let to_second: Vec<String> = rules.iter().filter(|r| r.table == 2000).map(text).collect();
        assert_eq!(
            to_second,
            [
                "1110: oif wlh20 lookup 2000",
                "1110: from 192.0.2.58/32 lookup 2000"
            ],
            "it still answers"
        );
    }
}
