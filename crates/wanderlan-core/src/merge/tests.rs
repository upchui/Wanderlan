use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, SocketAddrV4};

use super::*;
use crate::desired::{BRIDGE_OPTIONS, TunnelSpec};
use crate::identity::SiteId;
use crate::sys::nft_ip::{LearnRule, LearnTable};
use crate::sys::tc::{Direction, TcAction, TcRule};
use crate::sys::{VlanFlags, VxlanParams};

/// A network with one trunk port in `bridge` and a tunnel per peer, all
/// with `vlans`.
fn network(port: u16, trunk: &str, bridge: &str, vlans: &[u16], peers: &[&str]) -> Desired {
    let vlans: crate::sys::PortVlans = vlans.iter().map(|v| (*v, VlanFlags::TAGGED)).collect();
    let tunnels: Vec<TunnelSpec> = peers
        .iter()
        .enumerate()
        .map(|(i, peer)| TunnelSpec {
            name: format!("vx{peer}"),
            peer: SiteId::from(*peer),
            peer_name: (*peer).to_string(),
            alias: format!("wanderlan {peer}"),
            bridge: bridge.to_string(),
            params: VxlanParams {
                vni: 100 + i as u32,
                port,
                source_port: None,
                local: None,
            },
            udp_csum: false,
            encap: crate::mtu::Encap::default(),
            remote: Some(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), port).into()),
            isolated: true,
            enabled: true,
            down_reason: None,
            vlans: vlans.clone(),
            shape: None,
            rps: false,
            storm: None,
            priority: Vec::new(),
        })
        .collect();
    Desired {
        bridge_options: BRIDGE_OPTIONS,
        trunks: vec![TrunkSpec {
            name: trunk.to_string(),
            bridge: bridge.to_string(),
            vlans,
            tc: Vec::new(),
            required: true,
            down_reason: None,
        }],
        learn: LearnTable {
            rules: tunnels
                .iter()
                .map(|t| LearnRule {
                    client: t.name.clone(),
                    vni: t.params.vni,
                    port,
                })
                .collect(),
            ..LearnTable::default()
        },
        tunnels,
        local_address: Ipv4Addr::new(10, 0, 0, 1).into(),
        mss: BTreeSet::new(),
        split: BTreeSet::new(),
        dhcp: BTreeSet::new(),
        tunnel_port: port,
        control_port: port - 1,
        unbuilt: BTreeMap::new(),
        collisions: BTreeSet::new(),
        breakout: Vec::new(),
        frag: BTreeMap::new(),
        bundled: BTreeSet::new(),
        whole: BTreeSet::new(),
        learn_devices: false,
        spanning_tree: crate::config::SpanningTree::Auto,
        wireguard: Vec::new(),
        boxes: crate::boxif::Boxes::default(),
    }
}

#[test]
fn an_inner_address_stays_with_the_network_added_first() {
    // Encrypted tunnels to the inner addresses `inner`, by peer.
    let encrypted = |mut d: Desired, inner: &[[u8; 4]]| {
        for (t, address) in d.tunnels.iter_mut().zip(inner) {
            t.encap.wireguard = true;
            t.remote = Some(SocketAddrV4::new((*address).into(), 51824).into());
        }
        d
    };
    let home = encrypted(
        network(51822, "trunk0", "br0", &[10], &["a"]),
        &[[240, 0, 0, 5]],
    );
    let lab = encrypted(
        network(51832, "trunk1", "br1", &[20], &["x", "y"]),
        &[[240, 0, 0, 5], [240, 0, 0, 6]],
    );
    let merged = merge(&[("default", &home), ("lab", &lab)]).unwrap();
    let names: Vec<&str> = merged
        .desired
        .tunnels
        .iter()
        .map(|t| t.name.as_str())
        .collect();
    assert_eq!(names, ["vxa", "vxy"]);
    assert_eq!(
        merged.lost["lab"],
        [Lost::Inner {
            address: Ipv4Addr::new(240, 0, 0, 5),
            owner: "default".into()
        }]
    );
    assert!(merged.conflicts["lab"][0].contains("inner address 240.0.0.5"));
}

#[test]
fn one_network_is_the_box() {
    let home = network(51822, "trunk0", "br0", &[10, 20], &["a", "b"]);
    let merged = merge(&[("default", &home)]).unwrap();
    assert_eq!(merged.desired, home);
    assert!(merged.conflicts.is_empty());
    assert!(merge(&[]).is_none());
}

#[test]
fn networks_add_up_and_the_later_one_gives_way() {
    let home = network(51822, "trunk0", "br0", &[10, 20], &["a"]);
    // Its own port and bridge: everything stays, the VLANs may overlap.
    let iso = network(51830, "trunk1", "wl-trunk1", &[20], &["xa"]);
    // The trunk of the default network: into br0, without VLAN 20.
    let lab = network(51840, "trunk0", "wl-trunk0", &[20, 60], &["la"]);
    let merged = merge(&[("default", &home), ("iso", &iso), ("lab", &lab)]).unwrap();
    let box_ = &merged.desired;
    let names: Vec<&str> = box_.tunnels.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(names, ["vxa", "vxla", "vxxa"]);
    let bridges: Vec<&str> = box_.bridges().collect();
    assert_eq!(bridges, ["br0", "wl-trunk1"]);
    let la = box_.tunnels.iter().find(|t| t.name == "vxla").unwrap();
    assert_eq!(la.bridge, "br0");
    assert_eq!(la.vlans.keys().copied().collect::<Vec<_>>(), [60]);
    let trunk0 = box_.trunks.iter().find(|t| t.name == "trunk0").unwrap();
    assert_eq!(
        trunk0.vlans.keys().copied().collect::<Vec<_>>(),
        [10, 20, 60]
    );
    assert_eq!(
        box_.learn.ports().into_keys().collect::<Vec<_>>(),
        [51822, 51830, 51840]
    );
    assert!(!merged.conflicts.contains_key("iso"));
    let lost = &merged.conflicts["lab"];
    assert!(lost[0].contains("VLANs 20 in bridge br0"), "{lost:?}");

    // The same tunnel port: no tunnels of the later network.
    let twin = network(51822, "trunk2", "wl-trunk2", &[30], &["ta"]);
    let merged = merge(&[("default", &home), ("twin", &twin)]).unwrap();
    assert_eq!(merged.desired, home);
    assert!(merged.conflicts["twin"][0].contains("port 51821"));

    // A port with VLAN mappings is not shared.
    let mut mapped = home.clone();
    mapped.trunks[0].tc = vec![TcRule {
        direction: Direction::Ingress,
        vid: 30,
        action: TcAction::Translate(130),
    }];
    let merged = merge(&[("default", &mapped), ("lab", &lab)]).unwrap();
    assert_eq!(merged.desired, mapped, "nothing of lab is left");
    let lost = &merged.conflicts["lab"];
    assert!(lost[0].contains("maps VLANs"), "{lost:?}");
    assert!(lost[1].contains("tunnels vxla"), "{lost:?}");
}

/// A breakout of VLAN `vid` in `bridge` (which way it leaves does not
/// matter here).
fn breakout(bridge: &str, vid: u16) -> crate::sys::breakout::BreakoutSpec {
    crate::sys::breakout::BreakoutSpec {
        bridge: bridge.into(),
        vid,
        id: vid,
        router: format!("wlbo{vid}"),
        port: format!("wlbp{vid}"),
        mac: [2, 0, 0, 0, 0, 1],
        trunks: Vec::new(),
        untagged: Vec::new(),
        except: BTreeSet::new(),
        v4: Err("test".into()),
        v6: Err("test".into()),
        sysctls: BTreeMap::new(),
        upnp: false,
        natpmp: true,
        mappings: Vec::new(),
        fastpath: false,
        public: true,
        forwards: Vec::new(),
        next_hops: Vec::new(),
        check: crate::config::BreakoutCheck::default(),
    }
}

#[test]
fn a_later_network_needs_no_trunk_and_keeps_no_breakout_without_one() {
    let home = network(51822, "trunk0", "br0", &[10, 20], &["a"]);
    let mut lab = network(51840, "trunk0", "wl-trunk0", &[20, 60], &["la"]);
    let mut iso = network(51830, "trunk1", "wl-trunk1", &[20], &["xa"]);
    iso.breakout = vec![breakout("wl-trunk1", 20)];
    let merged = merge(&[("default", &home), ("lab", &lab), ("iso", &iso)]).unwrap();
    // A missing trunk1 leaves iso's segment out, it does not stop the box.
    let trunk1 = merged
        .desired
        .trunks
        .iter()
        .find(|t| t.name == "trunk1")
        .unwrap();
    assert!(!trunk1.required);
    assert!(
        merged.desired.trunks[0].required,
        "the main port of the first"
    );
    // Where the segments of each network are.
    assert_eq!(merged.bridges["lab"], ["br0"]);
    assert_eq!(merged.bridges["iso"], ["wl-trunk1"]);
    assert!(merged.has_ports("lab"));
    assert_eq!(merged.lost["lab"][0].what(), (4, "br0".to_string(), 20));
    // Its trunk port mapped by the default network: lab loses the port,
    // and with it its tunnels and its breakout (no segment left).
    let mut mapped = home.clone();
    mapped.trunks[0].tc = vec![TcRule {
        direction: Direction::Ingress,
        vid: 30,
        action: TcAction::Translate(130),
    }];
    lab.breakout = vec![breakout("wl-trunk0", 60)];
    let merged = merge(&[("default", &mapped), ("lab", &lab), ("iso", &iso)]).unwrap();
    assert!(
        merged
            .desired
            .breakout
            .iter()
            .all(|b| b.bridge != "wl-trunk0")
    );
    assert_eq!(merged.desired.breakout.len(), 1, "iso breaks out");
    assert!(merged.bridges["lab"].is_empty());
    // Same ports: nothing, and its sockets stay closed.
    let twin = network(51822, "trunk2", "wl-trunk2", &[30], &["ta"]);
    let merged = merge(&[("default", &home), ("twin", &twin)]).unwrap();
    assert!(!merged.has_ports("twin"));
}

/// A later network finds its segments on the box by the bridges of its own
/// desired state; the breakouts of one network run, those of a VLAN it lost
/// are none of them.
#[test]
fn a_network_finds_its_segments_and_breakouts_on_the_box() {
    let mut home = network(51822, "trunk0", "br0", &[10, 20], &["a"]);
    let mut lab = network(51840, "trunk0", "wl-trunk0", &[60], &["la"]);
    let iso = network(51830, "trunk1", "wl-trunk1", &[20], &["xa"]);
    lab.breakout = vec![breakout("wl-trunk0", 60)];
    let merged = merge(&[("default", &home), ("lab", &lab), ("iso", &iso)]).unwrap();
    let pair = |own: &str, on_box: &str| BTreeMap::from([(own.to_string(), on_box.to_string())]);
    assert_eq!(merged.segments["default"], pair("br0", "br0"));
    assert_eq!(merged.segments["lab"], pair("wl-trunk0", "br0"));
    assert_eq!(merged.segments["iso"], pair("wl-trunk1", "wl-trunk1"));
    assert_eq!(merged.breakouts("lab"), BTreeSet::from([60]));
    assert!(merged.breakouts("default").is_empty());
    // The default network breaks out VLAN 60 too, which lab loses on br0
    // with its breakout: only those of the default network run.
    home.trunks[0].vlans.insert(60, VlanFlags::TAGGED);
    home.breakout = vec![breakout("br0", 60)];
    let merged = merge(&[("default", &home), ("lab", &lab)]).unwrap();
    assert_eq!(merged.breakouts("default"), BTreeSet::from([60]));
    assert!(merged.breakouts("lab").is_empty());
    // A network that lost its ports has no segment.
    let twin = network(51822, "trunk2", "wl-trunk2", &[30], &["ta"]);
    let merged = merge(&[("default", &home), ("twin", &twin)]).unwrap();
    assert!(!merged.segments.contains_key("twin"));
}

#[test]
fn a_lost_trunk_port_is_no_port_of_the_breakout_either() {
    // trunk0 is mapped by the default network: lab loses it, but keeps its
    // segment on trunk3, and its breakout no longer names trunk0.
    let mut home = network(51822, "trunk0", "br0", &[10, 20], &["a"]);
    home.trunks[0].tc = vec![TcRule {
        direction: Direction::Ingress,
        vid: 30,
        action: TcAction::Translate(130),
    }];
    let mut lab = network(51840, "trunk3", "wl-trunk3", &[60], &["la"]);
    let mut second = lab.trunks[0].clone();
    second.name = "trunk0".into();
    lab.trunks.push(second);
    let mut b = breakout("wl-trunk3", 60);
    b.trunks = vec!["trunk0".into(), "trunk3".into()];
    b.untagged = vec!["trunk0".into()];
    lab.breakout = vec![b];
    let merged = merge(&[("default", &home), ("lab", &lab)]).unwrap();
    let b = &merged.desired.breakout[0];
    assert_eq!(b.trunks, ["trunk3"]);
    assert!(b.untagged.is_empty());
}

#[test]
fn the_tunnels_of_every_network_keep_their_split() {
    // The box splits the packets towards a peer of each network; a tunnel
    // a later network loses takes its split along.
    let mut home = network(51822, "trunk0", "br0", &[10, 20], &["a"]);
    home.frag.insert("vxa".into(), 1446);
    let mut iso = network(51830, "trunk1", "wl-trunk1", &[20], &["xa", "xb"]);
    iso.frag.insert("vxxa".into(), 1346);
    iso.frag.insert("vxxb".into(), 1400);
    let merged = merge(&[("default", &home), ("iso", &iso)]).unwrap();
    assert_eq!(
        merged.desired.frag,
        [
            ("vxa".to_string(), 1446),
            ("vxxa".to_string(), 1346),
            ("vxxb".to_string(), 1400)
        ]
        .into()
    );
    // The same tunnel name: the first network's tunnel and split stay.
    let mut twin = network(51840, "trunk2", "wl-trunk2", &[30], &["a"]);
    twin.frag.insert("vxa".into(), 1300);
    let merged = merge(&[("default", &home), ("twin", &twin)]).unwrap();
    assert_eq!(merged.desired.frag, [("vxa".to_string(), 1446)].into());
    // A segment without a trunk port: its tunnels go, and their split.
    let mut mapped = home.clone();
    mapped.trunks[0].tc = vec![TcRule {
        direction: Direction::Ingress,
        vid: 30,
        action: TcAction::Translate(130),
    }];
    let mut lab = network(51850, "trunk0", "wl-trunk0", &[60], &["la"]);
    lab.frag.insert("vxla".into(), 1446);
    let merged = merge(&[("default", &mapped), ("lab", &lab)]).unwrap();
    assert!(merged.desired.tunnels.iter().all(|t| t.name != "vxla"));
    assert_eq!(merged.desired.frag, [("vxa".to_string(), 1446)].into());
}

#[test]
fn port_forwards_leave_the_ports_of_other_networks_alone() {
    use crate::forward::{Forward, PortRange, Proto};
    let forward = |proto, first, last| {
        Forward::new(
            20,
            proto,
            PortRange { first, last },
            "10.20.0.5".parse().unwrap(),
        )
    };
    // home forwards 50000-60000 (TCP and UDP): iso, with its ports in
    // there, gets nothing.
    let mut home = network(51822, "trunk0", "br0", &[10, 20], &["a"]);
    let mut b = breakout("br0", 20);
    b.forwards = vec![forward(Proto::Both, 50000, 60000)];
    home.breakout = vec![b];
    let iso = network(51832, "trunk1", "wl-trunk1", &[20], &["xa"]);
    let merged = merge(&[("default", &home), ("iso", &iso)]).unwrap();
    assert_eq!(merged.desired, home);
    assert!(
        merged.conflicts["iso"][0].contains("port 51831"),
        "{:?}",
        merged.conflicts
    );
    // A TCP forward leaves its tunnel port (UDP) alone, not its control
    // port.
    home.breakout[0].forwards = vec![forward(Proto::Tcp, 51832, 51832)];
    let merged = merge(&[("default", &home), ("iso", &iso)]).unwrap();
    assert!(!merged.conflicts.contains_key("iso"));
    home.breakout[0].forwards = vec![forward(Proto::Tcp, 51831, 51831)];
    let merged = merge(&[("default", &home), ("iso", &iso)]).unwrap();
    assert!(merged.conflicts.contains_key("iso"));

    // The other way round: the later network keeps its breakout, without
    // the forward that takes a port of the earlier one.
    let mut lab = network(51842, "trunk2", "wl-trunk2", &[20], &["la"]);
    let mut b = breakout("wl-trunk2", 20);
    b.forwards = vec![
        forward(Proto::Udp, 51822, 51822),
        forward(Proto::Tcp, 443, 443),
    ];
    lab.breakout = vec![b];
    let plain = network(51822, "trunk0", "br0", &[10, 20], &["a"]);
    let merged = merge(&[("default", &plain), ("lab", &lab)]).unwrap();
    let kept = &merged.desired.breakout[0].forwards;
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].ports.first, 443);
    let lost = &merged.conflicts["lab"];
    assert!(
        lost[0].contains("port 51822 is a port of network \"default\""),
        "{lost:?}"
    );
}
