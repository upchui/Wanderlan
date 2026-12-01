//! What the BPF program of each interface and direction does
//! ([`crate::sys::hook`]): derived from the desired state, for the links
//! there are.
//!
//! * A trunk port with VLAN mappings: its rules per direction
//!   ([`crate::sys::vlan`]).
//! * The other ports of the bridge of a trunk port whose DHCP requests ask
//!   for broadcast replies ([`Desired::dhcp`]): the trunk ports and tunnels
//!   there set the broadcast flag of those requests as they leave
//!   ([`crate::sys::dhcp`]). Not the breakout ports: they carry their VLAN
//!   untagged, and only copies that leave tagged ask (as with nftables).
//! * Every tunnel with an MSS: clamping TCP SYNs both ways, to the MSS of
//!   the rules of [`Desired::mss`] ([`crate::sys::mss`]).
//! * A tunnel towards a peer whose path loses fragments: splitting packets
//!   on its egress ([`crate::sys::frag`]).
//! * The tunnels of a group of the split horizon ([`Desired::split`]): on
//!   its egress, each drops the VLANs of the group that came in through
//!   another tunnel of it ([`crate::sys::split`]).
//! * A tunnel through NAT (in [`Desired::learn`]): on its egress, its
//!   packets leave from the tunnel port ([`crate::sys::nat`]).
//! * On a site with clients behind NAT ([`Desired::learn`]), every uplink
//!   ([`uplinks`]): on its ingress, the keepalives of the clients tell where
//!   they are ([`crate::sys::learn`]).
//!
//! An interface and direction with nothing to do gets no program. Where the
//! kernel runs no BPF programs of wanderlan, nothing gets one.

use std::collections::{BTreeMap, BTreeSet};

use crate::breakout::is_breakout_name;
use crate::desired::Desired;
use crate::reconcile::{Actual, is_owned};
use crate::sys::hook::{DhcpFrom, HookSpec, Learn, Mss, SplitFrom};
use crate::sys::nft::{MssRule, PortDir};
use crate::sys::nft_ip::FixedRule;
use crate::sys::tc::Direction;
use crate::sys::{ARPHRD_ETHER, ARPHRD_LOOPBACK, LinkKind, LinkState, vlan};
use crate::topology::is_tunnel_name;

/// The programs the desired state asks for, by interface and direction;
/// only for interfaces that exist, never an empty one.
pub fn hooks(desired: &Desired, actual: &Actual) -> BTreeMap<(String, Direction), HookSpec> {
    let mut out: BTreeMap<(String, Direction), HookSpec> = BTreeMap::new();
    if actual.bpf_unavailable.is_some() {
        return out;
    }
    for trunk in desired
        .trunks
        .iter()
        .filter(|t| actual.links.contains_key(&t.name))
    {
        for direction in [Direction::Ingress, Direction::Egress] {
            let rules = vlan::rules_of(direction, &trunk.tc);
            if !rules.is_empty() {
                out.entry((trunk.name.clone(), direction))
                    .or_insert_with(|| HookSpec::new(direction))
                    .vlan = rules;
            }
        }
    }
    for tunnel in desired
        .tunnels
        .iter()
        .filter(|t| actual.links.contains_key(&t.name))
    {
        for (direction, dir) in [
            (Direction::Ingress, PortDir::In),
            (Direction::Egress, PortDir::Out),
        ] {
            if let Some(mss) = mss_of(&desired.mss, &tunnel.name, dir) {
                out.entry((tunnel.name.clone(), direction))
                    .or_insert_with(|| HookSpec::new(direction))
                    .mss = Some(mss);
            }
        }
        if let Some(limit) = desired.frag.get(&tunnel.name) {
            out.entry((tunnel.name.clone(), Direction::Egress))
                .or_insert_with(|| HookSpec::new(Direction::Egress))
                .frag = Some(*limit);
        }
        let through_nat = FixedRule {
            port: tunnel.params.port,
            vni: tunnel.params.vni,
        };
        if desired.learn.fixed.contains(&through_nat) {
            out.entry((tunnel.name.clone(), Direction::Egress))
                .or_insert_with(|| HookSpec::new(Direction::Egress))
                .nat = Some(through_nat.port);
        }
    }
    // Where the tunnel packets of the clients behind NAT come in.
    let ports = desired.learn.ports();
    if !ports.is_empty() {
        for link in uplinks(desired, actual) {
            out.entry((link.name.clone(), Direction::Ingress))
                .or_insert_with(|| HookSpec::new(Direction::Ingress))
                .learn = Some(Learn {
                l3: link.link_type != ARPHRD_ETHER,
                ports: ports.clone(),
            });
        }
    }
    // The DHCP requests of a trunk ask for broadcast replies as they leave
    // through the other ports of its bridge: each copy with the tag the
    // bridge gave it for its port, as the nftables rule of older versions
    // saw them (in the forward hook).
    for rule in &desired.dhcp {
        let Some(trunk) = desired.trunks.iter().find(|t| t.name == rule.port) else {
            continue;
        };
        let Some(link) = actual.links.get(&trunk.name) else {
            continue;
        };
        let from = DhcpFrom {
            port: trunk.name.clone(),
            ifindex: link.index,
            vid: rule.vid,
        };
        for port in ports_of(desired, &trunk.bridge) {
            if port != trunk.name && actual.links.contains_key(port) {
                out.entry((port.to_string(), Direction::Egress))
                    .or_insert_with(|| HookSpec::new(Direction::Egress))
                    .dhcp
                    .push(from.clone());
            }
        }
    }
    for spec in out.values_mut() {
        spec.dhcp.sort();
    }
    // The split horizon of a site that passes VLANs on between server
    // tunnels: each tunnel does not pass on the VLANs of its groups that came
    // in through another tunnel of them, as the nftables rules of older
    // versions did (`iifname {ports} oifname {ports} vlan id {vlans} drop`),
    // on its way out.
    for (tunnel, split) in split_of(desired, actual) {
        out.entry((tunnel, Direction::Egress))
            .or_insert_with(|| HookSpec::new(Direction::Egress))
            .split = split;
    }
    out.retain(|_, spec| !spec.is_empty());
    out
}

/// The interfaces the tunnel packets of the clients behind NAT may come in
/// through: those up (and with a carrier) with an IPv4 address (the tunnel
/// packets are for one of the box), but the loopback, not of wanderlan (its
/// bridges, trunk ports, tunnels, breakouts) and no port of another (a
/// bridge, a bond, a team, Open vSwitch: the packets come in through it; a
/// VRF passes them on to its ports).
pub fn uplinks<'a>(desired: &Desired, actual: &'a Actual) -> Vec<&'a LinkState> {
    let ours = |link: &LinkState| {
        is_owned(link)
            || is_tunnel_name(&link.name)
            || is_breakout_name(&link.name)
            || desired.bridges().any(|b| b == link.name)
            || desired.trunks.iter().any(|t| t.name == link.name)
            || desired.tunnels.iter().any(|t| t.name == link.name)
    };
    let in_vrf = |master: u32| {
        actual
            .links
            .values()
            .any(|l| l.index == master && l.kind == LinkKind::Other("vrf".into()))
    };
    actual
        .links
        .values()
        .filter(|l| l.admin_up && l.oper_up && l.link_type != ARPHRD_LOOPBACK)
        .filter(|l| actual.ipv4.contains(&l.index))
        .filter(|l| !ours(l))
        .filter(|l| l.master.is_none_or(in_vrf))
        .collect()
}

/// The split horizon on the way out of each tunnel there is: from each other
/// tunnel there is of its groups, the VLANs of all the groups with both
/// (merged), sorted by that tunnel.
fn split_of(desired: &Desired, actual: &Actual) -> BTreeMap<String, Vec<SplitFrom>> {
    let index = |name: &str| {
        desired
            .tunnels
            .iter()
            .any(|t| t.name == name)
            .then(|| actual.links.get(name).map(|l| l.index))
            .flatten()
    };
    let mut pairs: BTreeMap<(&str, &str), SplitFrom> = BTreeMap::new();
    for rule in &desired.split {
        for to in rule.ports.iter().filter(|p| index(p).is_some()) {
            for from in rule.ports.iter().filter(|p| *p != to) {
                if let Some(ifindex) = index(from) {
                    pairs
                        .entry((to, from))
                        .or_insert_with(|| SplitFrom {
                            port: from.clone(),
                            ifindex,
                            vlans: Vec::new(),
                        })
                        .vlans
                        .extend(&rule.vlans);
                }
            }
        }
    }
    let mut out: BTreeMap<String, Vec<SplitFrom>> = BTreeMap::new();
    for ((to, _), mut from) in pairs {
        from.vlans = merged(from.vlans);
        out.entry(to.to_string()).or_default().push(from);
    }
    out
}

/// VLAN ranges sorted, those that overlap or touch made one.
fn merged(mut ranges: Vec<(u16, u16)>) -> Vec<(u16, u16)> {
    ranges.sort_unstable();
    let mut out: Vec<(u16, u16)> = Vec::new();
    for (a, b) in ranges {
        match out.last_mut() {
            Some((_, last)) if a <= last.saturating_add(1) => *last = (*last).max(b),
            _ => out.push((a, b)),
        }
    }
    out
}

/// The ports of `bridge` in the desired state that carry VLANs tagged: its
/// trunk ports and its tunnels (the bridge end of a breakout is a port of
/// its VLAN untagged).
fn ports_of<'a>(desired: &'a Desired, bridge: &'a str) -> impl Iterator<Item = &'a str> {
    let trunks = desired
        .trunks
        .iter()
        .filter(move |t| t.bridge == bridge)
        .map(|t| t.name.as_str());
    let tunnels = desired
        .tunnels
        .iter()
        .filter(move |t| t.bridge == bridge)
        .map(|t| t.name.as_str());
    trunks.chain(tunnels)
}

/// The MSS of the rules of `port` in `dir`, for IPv4 and IPv6; `None`
/// without them (the rules always come for both).
fn mss_of(rules: &BTreeSet<MssRule>, port: &str, dir: PortDir) -> Option<Mss> {
    let of = |ipv6| {
        rules
            .iter()
            .find(|r| r.port == port && r.dir == dir && r.ipv6 == ipv6)
            .map(|r| r.mss)
    };
    match (of(false), of(true)) {
        (Some(v4), Some(v6)) => Some(Mss { v4, v6 }),
        (v4, v6) => {
            debug_assert!(
                v4.is_none() && v6.is_none(),
                "MSS rules of {port} for one IP version only"
            );
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Loaded, load};
    use crate::desired::{Runtime, derive};
    use crate::sys::nft::SplitRule;
    use crate::sys::tc::TcAction;
    use crate::sys::{LinkKind, LinkState};

    const NETWORK: &str = include_str!("config/testdata/network-v1.toml");

    fn desired(site: &str) -> Desired {
        let local = format!("self = \"{site}\"\ntrunk = \"ens19\"\n");
        match load(NETWORK, &local).unwrap().loaded {
            Loaded::Configured(cfg) => derive(&cfg, &Runtime::default()),
            Loaded::Unconfigured { .. } => panic!("configured"),
        }
    }

    /// The links of the desired state (and `more`) as if they were there.
    fn actual(desired: &Desired, more: &[&str]) -> Actual {
        let names = desired
            .trunks
            .iter()
            .map(|t| t.name.as_str())
            .chain(desired.tunnels.iter().map(|t| t.name.as_str()))
            .chain(more.iter().copied());
        let links = names
            .enumerate()
            .map(|(i, name)| {
                let link = LinkState {
                    index: u32::try_from(i).unwrap() + 1,
                    name: name.to_string(),
                    kind: LinkKind::Other(String::new()),
                    link_type: ARPHRD_ETHER,
                    alias: None,
                    master: None,
                    admin_up: true,
                    oper_up: true,
                    mtu: 1500,
                    isolated: None,
                    traffic: crate::api::Traffic::default(),
                };
                (name.to_string(), link)
            })
            .collect();
        Actual {
            links,
            ..Actual::default()
        }
    }

    #[test]
    fn trunks_with_mappings_and_tunnels_that_split_get_programs() {
        let mut d = desired("haus3");
        let tunnel = d.tunnels[0].name.clone();
        d.frag.insert(tunnel.clone(), 1446);
        let hooks = hooks(&d, &actual(&d, &[]));
        let keys: Vec<(&str, Direction)> = hooks.keys().map(|(n, d)| (n.as_str(), *d)).collect();
        assert_eq!(
            keys,
            [
                ("ens19", Direction::Ingress),
                ("ens19", Direction::Egress),
                (tunnel.as_str(), Direction::Egress)
            ]
        );
        let ingress = &hooks[&("ens19".to_string(), Direction::Ingress)];
        assert_eq!(
            ingress.vlan,
            [
                (20, TcAction::Drop),
                (30, TcAction::Drop),
                (130, TcAction::Translate(30))
            ]
        );
        assert_eq!(ingress.frag, None);
        let split = &hooks[&(tunnel, Direction::Egress)];
        assert_eq!((split.vlan.len(), split.frag), (0, Some(1446)));
    }

    #[test]
    fn tunnels_clamp_both_ways() {
        let mut d = desired("heim");
        let tunnel = d.tunnels[0].name.clone();
        // Other values each way, to tell them apart.
        for (dir, v4) in [(PortDir::In, 1306), (PortDir::Out, 1406)] {
            for ipv6 in [false, true] {
                d.mss.insert(MssRule {
                    port: tunnel.clone(),
                    dir,
                    ipv6,
                    mss: if ipv6 { v4 - 20 } else { v4 },
                });
            }
        }
        d.frag.insert(tunnel.clone(), 1446);
        let hooks = hooks(&d, &actual(&d, &[]));
        assert_eq!(hooks.len(), 2, "only that tunnel has an MSS: {hooks:?}");
        let ingress = &hooks[&(tunnel.clone(), Direction::Ingress)];
        assert_eq!(
            (ingress.mss, ingress.frag),
            (Some(Mss { v4: 1306, v6: 1286 }), None)
        );
        let egress = &hooks[&(tunnel, Direction::Egress)];
        assert_eq!(
            (egress.mss, egress.frag),
            (Some(Mss { v4: 1406, v6: 1386 }), Some(1446)),
            "one program does both"
        );
    }

    #[test]
    fn dhcp_requests_of_a_trunk_ask_for_broadcast_replies_on_the_other_ports() {
        // haus3 maps VLAN 30 to 130 on ens19, as a client of heim with a
        // breakout of VLAN 20 in br0.
        let network = NETWORK.replace(
            "# uplink = \"heim\"             # would make haus3 a client of heim",
            "uplink = \"heim\"\nbreakout = { 20 = {} }",
        );
        assert_ne!(network, NETWORK);
        let local = "self = \"haus3\"\ntrunk = \"ens19\"\n";
        let Loaded::Configured(cfg) = load(&network, local).unwrap().loaded else {
            panic!("configured");
        };
        let runtime = Runtime {
            dhcp_broadcast: BTreeSet::from([("ens19".to_string(), 30)]),
            ..Runtime::default()
        };
        let mut d = derive(&cfg, &runtime);
        // A further trunk port of br0, and one with a bridge of its own.
        let mut other = d.trunks[0].clone();
        other.tc.clear();
        other.name = "ens20".into();
        d.trunks.push(other.clone());
        other.name = "ens21".into();
        other.bridge = "wl-ens21".into();
        d.trunks.push(other);
        let tunnel = d.tunnels[0].name.clone();
        let breakout = d.breakout[0].port.clone();
        let there = actual(&d, &[breakout.as_str()]);
        let from = DhcpFrom {
            port: "ens19".into(),
            ifindex: there.links["ens19"].index,
            vid: 30,
        };
        let dhcp: Vec<(String, Direction, Vec<DhcpFrom>)> = hooks(&d, &there)
            .into_iter()
            .filter(|(_, spec)| !spec.dhcp.is_empty())
            .map(|((name, direction), spec)| (name, direction, spec.dhcp))
            .collect();
        let mut want: Vec<(String, Direction, Vec<DhcpFrom>)> = [tunnel.as_str(), "ens20"]
            .into_iter()
            .map(|name| (name.to_string(), Direction::Egress, vec![from.clone()]))
            .collect();
        want.sort();
        assert_eq!(
            dhcp, want,
            "not on ens19 itself, not on the breakout port (untagged), not in another bridge"
        );
        // Only on the ports there are, and only while the trunk is there.
        let mut gone = there.clone();
        gone.links.remove(&tunnel);
        assert!(!hooks(&d, &gone).contains_key(&(tunnel, Direction::Egress)));
        gone.links.remove("ens19");
        assert!(hooks(&d, &gone).values().all(|spec| spec.dhcp.is_empty()));
    }

    #[test]
    fn the_tunnels_of_a_split_group_drop_what_came_from_the_others() {
        let mut d = desired("heim");
        let names: Vec<String> = d.tunnels.iter().map(|t| t.name.clone()).collect();
        let (a, b, c) = (names[0].as_str(), names[1].as_str(), names[2].as_str());
        let ports =
            |p: &[&str]| -> BTreeSet<String> { p.iter().map(|p| (*p).to_string()).collect() };
        // Two groups with a and b: their VLANs overlap (15-20) and touch
        // (30, 31-40). c is in one of them, with a tunnel not there.
        d.split = BTreeSet::from([
            SplitRule {
                ports: ports(&[a, b, c, "vx-gone"]),
                vlans: vec![(10, 20), (30, 30)],
            },
            SplitRule {
                ports: ports(&[a, b]),
                vlans: vec![(15, 25), (31, 40)],
            },
        ]);
        let there = actual(&d, &[]);
        let from = |name: &str, vlans: &[(u16, u16)]| SplitFrom {
            port: name.to_string(),
            ifindex: there.links[name].index,
            vlans: vlans.to_vec(),
        };
        let hooks = hooks(&d, &there);
        let split = |name: &str| hooks[&(name.to_string(), Direction::Egress)].split.clone();
        assert_eq!(
            split(a),
            [
                from(b, &[(10, 25), (30, 40)]),
                from(c, &[(10, 20), (30, 30)])
            ]
        );
        assert_eq!(
            split(c),
            [
                from(a, &[(10, 20), (30, 30)]),
                from(b, &[(10, 20), (30, 30)])
            ]
        );
        assert!(
            hooks
                .keys()
                .all(|(_, direction)| *direction == Direction::Egress),
            "only on the way out: {hooks:?}"
        );
        // A tunnel that is not there yet: none for it, and none from it.
        let mut without = there.clone();
        without.links.remove(c);
        let hooks = super::hooks(&d, &without);
        assert!(!hooks.contains_key(&(c.to_string(), Direction::Egress)));
        assert_eq!(
            hooks[&(a.to_string(), Direction::Egress)].split,
            [from(b, &[(10, 25), (30, 40)])]
        );
    }

    /// heim with haus3 as a client behind NAT.
    fn with_client(site: &str) -> Desired {
        let network = NETWORK.replacen(
            "address = \"10.8.0.12\"",
            "address = \"10.8.0.12\"\nuplink = \"heim\"",
            1,
        );
        assert_ne!(network, NETWORK);
        let local = format!("self = \"{site}\"\ntrunk = \"ens19\"\n");
        let Loaded::Configured(cfg) = load(&network, &local).unwrap().loaded else {
            panic!("configured");
        };
        derive(&cfg, &Runtime::default())
    }

    #[test]
    fn a_tunnel_through_nat_sends_from_the_tunnel_port() {
        let d = with_client("haus3");
        let tunnel = &d.tunnels[0];
        assert_eq!(tunnel.params.source_port, Some(51822));
        let hooks = hooks(&d, &actual(&d, &[]));
        let egress = &hooks[&(tunnel.name.clone(), Direction::Egress)];
        assert_eq!(egress.nat, Some(51822));
        assert!(
            hooks.values().all(|spec| spec.learn.is_none()),
            "a client learns nothing"
        );
        // Both ends: its server too, only on that tunnel.
        let server = with_client("heim");
        let nat: Vec<String> = super::hooks(&server, &actual(&server, &[]))
            .into_iter()
            .filter(|(_, spec)| spec.nat.is_some())
            .map(|((name, _), _)| name)
            .collect();
        assert_eq!(nat, ["vx-haus3"]);
    }

    #[test]
    fn the_uplinks_learn_where_the_clients_are() {
        let d = with_client("heim");
        let client = d.tunnels.iter().find(|t| t.peer_name == "haus3").unwrap();
        let mut there = actual(&d, &[]);
        fn add(there: &mut Actual, name: &str, kind: &str, link_type: u16, master: Option<&str>) {
            let link = LinkState {
                index: u32::try_from(there.links.len()).unwrap() + 100,
                name: name.to_string(),
                kind: LinkKind::Other(kind.into()),
                link_type,
                master: master.map(|m| there.links[m].index),
                ..there.links["ens19"].clone()
            };
            there.links.insert(name.to_string(), link);
        }
        // ens19 is a port of br0 (ours); the tunnels are ours by name.
        add(&mut there, "br0", "bridge", ARPHRD_ETHER, None);
        there.links.get_mut("br0").unwrap().alias = Some(crate::desired::OWNER_ALIAS.into());
        there.links.get_mut("ens19").unwrap().master = Some(there.links["br0"].index);
        add(&mut there, "lo", "", ARPHRD_LOOPBACK, None);
        add(&mut there, "eth0", "", ARPHRD_ETHER, None);
        add(&mut there, "eth0.10", "vlan", ARPHRD_ETHER, None);
        add(&mut there, "wg0", "wireguard", 0xfffe, None);
        add(&mut there, "ppp0", "ppp", 512, None);
        add(&mut there, "docker0", "bridge", ARPHRD_ETHER, None);
        add(
            &mut there,
            "veth1a2b",
            "veth",
            ARPHRD_ETHER,
            Some("docker0"),
        );
        add(&mut there, "bond0", "bond", ARPHRD_ETHER, None);
        add(&mut there, "eth1", "", ARPHRD_ETHER, Some("bond0"));
        add(&mut there, "eth2", "", ARPHRD_ETHER, Some("bond0"));
        add(&mut there, "blue", "vrf", ARPHRD_ETHER, None);
        add(&mut there, "eth3", "", ARPHRD_ETHER, Some("blue"));
        add(&mut there, "eth4", "", ARPHRD_ETHER, None);
        there.links.get_mut("eth4").unwrap().oper_up = false;
        // A routed veth of a container (Calico): no address of the box.
        add(&mut there, "cali1a2b3c", "veth", ARPHRD_ETHER, None);
        // Everything but the bond slaves, the VRF itself and that veth
        // has an IPv4 address (also ours: they are left out by that).
        there.ipv4 = there
            .links
            .values()
            .filter(|l| !["eth1", "eth2", "blue", "cali1a2b3c"].contains(&l.name.as_str()))
            .map(|l| l.index)
            .collect();
        let hooks = hooks(&d, &there);
        let learning: Vec<(&str, bool)> = hooks
            .iter()
            .filter_map(|((name, direction), spec)| {
                let learn = spec.learn.as_ref()?;
                assert_eq!(*direction, Direction::Ingress);
                assert_eq!(
                    learn.ports,
                    BTreeMap::from([(51822, BTreeSet::from([client.params.vni]))])
                );
                Some((name.as_str(), learn.l3))
            })
            .collect();
        assert_eq!(
            learning,
            [
                ("bond0", false),
                ("docker0", false),
                ("eth0", false),
                ("eth0.10", false),
                ("eth3", false),
                ("ppp0", true),
                ("wg0", true),
            ],
            "not the loopback, a port of a bridge or bond (but a VRF), one without a carrier or address, nor ours"
        );
        // Without clients behind NAT: none.
        let d = desired("heim");
        assert!(super::hooks(&d, &there).values().all(|s| s.learn.is_none()));
    }

    #[test]
    fn nothing_to_do_no_program() {
        // heim maps nothing; a tunnel that is not there gets none.
        let mut d = desired("heim");
        assert!(hooks(&d, &actual(&d, &[])).is_empty());
        let mut there = actual(&d, &[]);
        let tunnel = d.tunnels[0].name.clone();
        there.links.remove(&tunnel);
        d.frag.insert(tunnel, 1446);
        assert!(hooks(&d, &there).is_empty());
        // Without BPF: none at all.
        let d = desired("haus3");
        let mut there = actual(&d, &[]);
        assert!(!hooks(&d, &there).is_empty());
        there.bpf_unavailable = Some("no BPF".into());
        assert!(hooks(&d, &there).is_empty());
    }
}
