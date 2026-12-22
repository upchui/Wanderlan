//! The box interfaces of `local.toml`: what is wrong with them in this
//! file (errors), and what has no effect in the network as it is (only
//! warnings: a change of the network that another site made is never refused
//! for what stands in `local.toml`).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use crate::config::box_interface::{BoxInterface, BoxIpv4, BoxIpv6};
use crate::config::{Local, Network, PortRange};
use crate::identity::SiteId;

/// The table of a box interface in `local.toml`.
fn path(tunnel: Option<SiteId>, vid: u16) -> String {
    match tunnel {
        None => format!("interfaces.{vid}"),
        Some(peer) => format!("tunnels.{peer}.interfaces.{vid}"),
    }
}

/// Its static addresses.
fn addresses(i: &BoxInterface) -> impl Iterator<Item = IpAddr> {
    let v4 = match i.ipv4 {
        BoxIpv4::Static(net) => Some(IpAddr::V4(net.addr())),
        _ => None,
    };
    let v6 = match i.ipv6 {
        BoxIpv6::Static(net) => Some(IpAddr::V6(net.addr())),
        _ => None,
    };
    v4.into_iter().chain(v6)
}

/// What is wrong, by the key of `local.toml`.
pub(super) fn errors(network: &Network, local: &Local) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut by_address: BTreeMap<IpAddr, String> = BTreeMap::new();
    let mut by_mac: BTreeMap<[u8; 6], String> = BTreeMap::new();
    let mut by_place: BTreeMap<(&[String], u16), String> = BTreeMap::new();
    let mut default_route: Option<String> = None;
    for (tunnel, vid, i) in local.box_interfaces() {
        let table = path(tunnel, vid);
        let what = match tunnel {
            None => format!("the interface of VLAN {vid}"),
            Some(peer) => format!(
                "the interface of VLAN {vid} at the trunk of the tunnel to \"{}\"",
                network.label(peer)
            ),
        };
        for (key, why) in i.problems() {
            out.push((format!("{table}.{key}"), format!("{what}: {key}: {why}")));
        }
        for address in addresses(i) {
            if let Some(other) = by_address.insert(address, what.clone()) {
                let key = if address.is_ipv6() { "ipv6" } else { "ipv4" };
                out.push((
                    format!("{table}.{key}"),
                    format!("{what}: {other} has the address {address} too"),
                ));
            }
        }
        if let Some(mac) = i.mac.address()
            && let Some(other) = by_mac.insert(mac, what.clone())
        {
            out.push((
                format!("{table}.mac"),
                format!(
                    "{what}: {other} has the MAC address {} too",
                    crate::breakout::mac_text(&mac)
                ),
            ));
        }
        if i.default_route
            && let Some(other) = default_route.replace(what.clone())
        {
            out.push((
                format!("{table}.default_route"),
                format!("{what}: {other} has default_route too; only one interface of the box can"),
            ));
        }
        // Tunnels with the same trunk of their own are in one bridge.
        if let Some(trunk) = tunnel.and_then(|peer| local.tunnel_trunks.get(&peer))
            && let Some(other) = by_place.insert((trunk.as_slice(), vid), what.clone())
        {
            out.push((
                table,
                format!("{what}: {other} is in the same VLAN of the same trunk"),
            ));
        }
    }
    out
}

/// What has no effect, by the key of `local.toml`.
pub(super) fn unused(network: &Network, local: &Local) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let Some(site) = local.self_id.and_then(|id| network.site(id)) else {
        return out;
    };
    let (shared, own) = (network.effective_vlans(site), network.own_vlans(site));
    let peers: BTreeSet<SiteId> = crate::topology::tunnels_for(network, site.id)
        .iter()
        .map(|t| t.peer.id)
        .collect();
    let own_ports = crate::boxif::own_ports(network, site.id);
    for (tunnel, vid, i) in local.box_interfaces() {
        let table = path(tunnel, vid);
        if let Some(peer) = tunnel {
            let label = network.label(peer);
            let why = if !peers.contains(&peer) {
                Some(format!(
                    "there is no tunnel to \"{label}\" (not a peer of this site)"
                ))
            } else if !local.tunnel_trunks.contains_key(&peer) {
                Some(format!(
                    "the tunnel to \"{label}\" has no trunk of its own, so its VLANs are those of the network: write [interfaces.{vid}]"
                ))
            } else {
                None
            };
            if let Some(why) = why {
                out.push((table, format!("{why}; the interface is not made")));
                continue;
            }
        }
        if !shared.contains(vid) && !own.contains(vid) {
            out.push((
                table,
                format!(
                    "site \"{}\" has no VLAN {vid} (network.toml); the interface is not made",
                    site.name
                ),
            ));
            continue;
        }
        let closed: BTreeSet<String> = i
            .allow
            .iter()
            .filter(|s| {
                let hit = |ports: Option<PortRange>| {
                    ports.is_some_and(|ports| own_ports.iter().any(|p| ports.contains(*p)))
                };
                hit(s.tcp()) || hit(s.udp())
            })
            .map(ToString::to_string)
            .collect();
        if !closed.is_empty() {
            out.push((
                format!("{table}.allow"),
                format!(
                    "{}: ports of wanderlan itself are in it, which stay closed there",
                    closed.into_iter().collect::<Vec<_>>().join(", ")
                ),
            ));
        }
        for address in addresses(i) {
            if let Some(f) = site
                .forward
                .iter()
                .find(|f| f.enabled && f.vlan == vid && f.to == address)
            {
                out.push((
                    table.clone(),
                    format!(
                        "the port forward {} leads to {address}, the address of the box itself: it does not reach it",
                        f.title()
                    ),
                ));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::validate;
    use super::*;
    use crate::config::{BoxMac, Forward, Severity, Site, VlanSet, parse_networks, parse_services};

    /// A client of `hq` with a trunk and an interface in VLAN 10.
    fn example() -> (Network, Local) {
        let mut network = Network::new(VlanSet::from_range(10, 20));
        network.sites = vec![
            Site::new("hq", "203.0.113.1".parse::<IpAddr>().unwrap()),
            Site::new("home", "203.0.113.2".parse::<IpAddr>().unwrap()),
        ];
        network.sites[1].uplink = Some("hq".into());
        let local = Local {
            self_id: Some("home".into()),
            trunk: vec!["eth1".into()],
            interfaces: [(10, BoxInterface::default())].into(),
            ..Local::default()
        };
        (network, local)
    }

    /// The diagnostics of the box interfaces: an error or not, key, text.
    fn said(network: &Network, local: &Local) -> Vec<(bool, String, String)> {
        validate(network, Some(local))
            .into_iter()
            .filter(|d| d.path.as_str().contains("interfaces"))
            .map(|d| {
                (
                    d.severity == Severity::Error,
                    d.path.as_str().to_string(),
                    d.message,
                )
            })
            .collect()
    }

    fn fixed(net: &str) -> BoxInterface {
        BoxInterface {
            ipv4: net.parse().unwrap(),
            ..BoxInterface::default()
        }
    }

    #[test]
    fn a_plain_one_is_fine() {
        let (network, local) = example();
        assert_eq!(said(&network, &local), []);
    }

    #[test]
    fn two_of_one_kind_are_refused() {
        let (network, mut local) = example();
        local.interfaces = [(10, fixed("192.0.2.57/24")), (20, fixed("192.0.2.57/25"))].into();
        for i in local.interfaces.values_mut() {
            i.mac = BoxMac::Manual([2, 0, 0x5e, 0, 0x53, 1]);
            i.gateway = Some("192.0.2.1".parse().unwrap());
            i.default_route = true;
        }
        let said = said(&network, &local);
        assert!(said.iter().all(|(error, ..)| *error), "{said:?}");
        let keys: Vec<&str> = said.iter().map(|(_, key, _)| key.as_str()).collect();
        assert_eq!(
            keys,
            [
                "interfaces.20.ipv4",
                "interfaces.20.mac",
                "interfaces.20.default_route"
            ]
        );
        assert!(said[0].2.contains("VLAN 10"), "{said:?}");
    }

    #[test]
    fn what_the_network_makes_idle_only_warns() {
        let (mut network, mut local) = example();
        let hq = SiteId::from("hq");
        network.vlans = "20-30".parse().unwrap();
        local
            .tunnel_interfaces
            .insert(hq, [(20, BoxInterface::default())].into());
        let said = said(&network, &local);
        assert!(said.iter().all(|(error, ..)| !error), "{said:?}");
        assert!(said[0].2.contains("has no VLAN 10"), "{said:?}");
        assert!(said[1].2.contains("[interfaces.20]"), "{said:?}");
    }

    #[test]
    fn wanderlans_ports_and_a_forward_to_the_box_are_named() {
        let (mut network, mut local) = example();
        let mut i = fixed("192.0.2.57/24");
        i.allow = parse_services("ssh,udp/51000-52000,tcp/443").unwrap();
        i.allow_from = parse_networks("192.0.2.0/28").unwrap();
        local.interfaces = [(10, i)].into();
        network.sites[1].forward = vec![Forward::new(
            10,
            crate::config::ForwardProto::Tcp,
            PortRange::single(2222),
            "192.0.2.57".parse().unwrap(),
        )];
        let said = said(&network, &local);
        assert_eq!(said.len(), 2, "{said:?}");
        assert!(said[0].2.starts_with("udp/51000-52000"), "{said:?}");
        assert!(said[1].2.contains("192.0.2.57"), "{said:?}");
    }
}
