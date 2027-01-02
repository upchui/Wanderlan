use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use super::*;
use crate::config::{Config, Loaded, load};
use crate::desired::{BRIDGE_OPTIONS, Runtime};
use crate::sys::fake::FakeNet;
use crate::sys::hook::{Count, DhcpFrom, HookName, HookSpec, Mss, SplitFrom};
use crate::sys::tc::{Direction, IfTc, SwitchFilter, TcAction, TcRule};
use crate::sys::{BridgeOptions, EndpointSet, LinkKind, LinkState, NetOps, VlanFlags};

const NETWORK: &str = include_str!("../config/testdata/network-v1.toml");

/// [`crate::desired::derive`] with a key for every peer
/// ([`crate::desired::keyed`]: the sites of the tests have no identities).
fn derive(cfg: &Config, runtime: &Runtime) -> Desired {
    crate::desired::derive(cfg, &crate::desired::keyed(cfg, runtime))
}

fn config_from(network: &str, self_name: &str) -> Config {
    let local = format!("self = \"{self_name}\"\ntrunk = \"ens19\"\n");
    match load(network, &local).unwrap().loaded {
        Loaded::Configured(cfg) => cfg,
        Loaded::Unconfigured { .. } => panic!("configured"),
    }
}

fn desired(self_name: &str) -> Desired {
    derive(&config_from(NETWORK, self_name), &Runtime::default())
}

async fn run(net: &FakeNet, d: &Desired) -> Vec<Change> {
    reconcile(net, d, |_| {}).await.expect("reconcile")
}

fn fresh() -> FakeNet {
    let net = FakeNet::new();
    net.add_physical("ens19");
    net.add_physical("eth0");
    net
}

#[tokio::test]
async fn builds_a_site_from_scratch() {
    let net = fresh();
    let d = desired("heim");
    let changes = run(&net, &d).await;
    assert!(!changes.is_empty());

    let br = net.link("br0").unwrap();
    assert_eq!(br.alias.as_deref(), Some(OWNER_ALIAS));
    assert_eq!(br.kind, LinkKind::Bridge(BRIDGE_OPTIONS));
    assert!(br.admin_up);
    assert!(net.vlans("br0").is_empty());

    let trunk = net.link("ens19").unwrap();
    assert_eq!(trunk.master, Some(br.index));
    assert!(trunk.admin_up);
    assert_eq!(trunk.alias, None, "the trunk is not ours");
    assert_eq!(net.vlans("ens19").len(), 41);

    let buero = net.link("vx-buero").unwrap();
    assert_eq!(buero.master, Some(br.index));
    assert_eq!(buero.isolated, Some(true));
    assert_eq!(buero.mtu, 1500);
    assert!(buero.admin_up);
    match buero.kind {
        LinkKind::Vxlan(p) => {
            assert_eq!(p.port, 51822);
            assert_eq!(p.source_port, None, "between servers: a port per flow");
        }
        other => panic!("unexpected kind {other:?}"),
    }
    assert_eq!(
        net.state().remotes.get(&buero.index),
        Some(&std::net::SocketAddr::from(std::net::SocketAddrV4::new(
            Ipv4Addr::new(10, 8, 0, 2),
            51822
        )))
    );
    for port in ["vx-haus2", "vx-haus3"] {
        assert_eq!(net.link(port).unwrap().isolated, Some(true), "{port}");
    }
    // haus2 only takes part in VLANs 20 and 30.
    let vlans = net.vlans("vx-haus2");
    assert_eq!(vlans.keys().copied().collect::<Vec<_>>(), vec![20, 30]);
    assert!(vlans.values().all(|f| *f == VlanFlags::TAGGED));
    let vlans = net.vlans("vx-haus3");
    assert_eq!(vlans.len(), 41);
    assert!(!vlans.contains_key(&1));

    // The untouched interface stays as it was.
    assert_eq!(net.link("eth0").unwrap().master, None);
}

#[tokio::test]
async fn second_run_changes_nothing() {
    let net = fresh();
    let d = desired("heim");
    run(&net, &d).await;
    net.take_calls();
    let changes = run(&net, &d).await;
    assert!(changes.is_empty(), "unexpected changes: {changes:?}");
    assert!(net.take_calls().is_empty());
}

/// The desired state of `site` with the path MTU to `peer` measured.
fn measured(site: &str, peer: &str, pmtu: u16) -> Desired {
    let mut runtime = Runtime::default();
    runtime.pmtu.insert(peer.into(), pmtu);
    derive(&config_from(NETWORK, site), &runtime)
}

/// The program of a tunnel that splits packets larger than `limit` (and
/// counts, as those of the daemon do; it measures, as that of every
/// tunnel).
fn split(limit: u16) -> HookSpec {
    HookSpec {
        frag: Some(limit),
        ..measuring(Direction::Egress)
    }
}

/// The program of a tunnel with nothing else to do but measure for its
/// pacer (and, on the frames going out, give each the hash of its flow).
fn measuring(direction: Direction) -> HookSpec {
    HookSpec {
        pacer: true,
        count: true,
        flow_hash: direction == Direction::Egress,
        ..HookSpec::new(direction)
    }
}

/// What the name of the filter of `spec` tells.
fn name_of(spec: &HookSpec) -> HookName {
    crate::sys::hook::parse_name(&spec.name()).expect("a name of ours")
}

#[tokio::test]
async fn packets_are_split_on_the_tunnels_that_need_it() {
    let net = fresh();
    let mut d = desired("heim");
    d.frag.insert("vx-buero".into(), 1446);
    run(&net, &d).await;
    let index = net.link("vx-buero").unwrap().index;
    let frag = |net: &FakeNet| net.hook("vx-buero", Direction::Egress).and_then(|s| s.frag);
    assert_eq!(frag(&net), Some(1446));
    assert!(run(&net, &d).await.is_empty(), "in place: nothing to do");
    // Another path: the program is replaced, the qdisc stays.
    let before = split(1446);
    d.frag.insert("vx-buero".into(), 1346);
    assert_eq!(
        run(&net, &d).await,
        vec![Change::SetHook {
            dev: "vx-buero".into(),
            spec: split(1346),
            old: Some(HookName {
                direction: Direction::Egress,
                hash: before.hash(),
                vlan: false,
                split: false,
                dhcp: false,
                mss: None,
                nat: None,
                learn: false,
                breakout: false,
                frag: Some(1446),
                whole: false,
            }),
            tcx: false,
        }]
    );
    // No longer needed: the program measures alone again.
    d.frag.clear();
    run(&net, &d).await;
    assert_eq!(
        net.hook("vx-buero", Direction::Egress),
        Some(measuring(Direction::Egress))
    );
    assert!(net.state().tc.get(&index).is_some_and(|t| t.clsact));
    // A kernel that cannot: nothing is tried.
    let net = fresh();
    net.without_bpf();
    run(&net, &d).await;
    assert!(net.state().hooks.is_empty());
    d.frag.insert("vx-buero".into(), 1446);
    assert!(run(&net, &d).await.is_empty());
}

#[tokio::test]
async fn native_mapping_sets_pvid_on_trunk() {
    let net = fresh();
    run(&net, &desired("haus3")).await;
    let vlans = net.vlans("ens19");
    assert_eq!(vlans.get(&20), Some(&VlanFlags::NATIVE));
    assert_eq!(vlans.get(&21), Some(&VlanFlags::TAGGED));
    // The tunnel carries VLAN 20 tagged.
    assert_eq!(net.vlans("vx-buero").get(&20), Some(&VlanFlags::TAGGED));
}

#[tokio::test]
async fn removed_peer_is_deleted_and_changed_address_changed_in_place() {
    let net = fresh();
    run(&net, &desired("heim")).await;
    let index = net.link("vx-buero").unwrap().index;

    // haus2 leaves the network, buero gets a new address.
    let network = NETWORK
        .replace(
            "[[site]]\nname = \"haus2\"\naddress = \"10.8.0.11\"\nvlans = \"20,30\"               # haus2 only takes part in VLANs 20 and 30\n",
            "",
        )
        .replace("10.8.0.2\"", "10.8.0.22\"");
    assert!(!network.contains("haus2"));
    let d = derive(&config_from(&network, "heim"), &Runtime::default());
    let changes = run(&net, &d).await;
    let text: Vec<String> = changes.iter().map(ToString::to_string).collect();
    assert!(
        text.iter()
            .any(|t| t.contains("Deleting interface vx-haus2 (the site is no longer a peer)")),
        "{text:?}"
    );
    assert!(
        text.iter()
            .any(|t| t == "Tunnel vx-buero sends to 10.8.0.22:51822"),
        "{text:?}"
    );
    assert!(net.link("vx-haus2").is_none());
    let buero = net.link("vx-buero").unwrap();
    assert_eq!(buero.index, index, "the same interface, its port stays");
    assert_eq!(
        net.state().remotes.get(&index),
        Some(&std::net::SocketAddr::from(std::net::SocketAddrV4::new(
            Ipv4Addr::new(10, 8, 0, 22),
            51822
        )))
    );
    assert!(run(&net, &d).await.is_empty());

    // A VNI from the identities (both sites got one): built anew, the
    // tunnel waits for the peer to prove its identity.
    let mut runtime = Runtime::default();
    runtime.vnis.insert("buero".into(), 0x12_3456);
    let keyed = derive(&config_from(&network, "heim"), &runtime);
    let tunnel = keyed
        .tunnels
        .iter()
        .find(|t| t.peer_name == "buero")
        .unwrap();
    assert!(!tunnel.enabled);
    assert!(
        tunnel
            .down_reason
            .as_deref()
            .is_some_and(|r| r.contains("not confirmed yet")),
        "{:?}",
        tunnel.down_reason
    );
    let text: Vec<String> = run(&net, &keyed)
        .await
        .iter()
        .map(ToString::to_string)
        .collect();
    assert!(
        text.iter()
            .any(|t| t.contains("Deleting interface vx-buero (its VNI changes")),
        "{text:?}"
    );
    let buero = net.link("vx-buero").unwrap();
    assert!(matches!(buero.kind, LinkKind::Vxlan(p) if p.vni == 0x12_3456));
    runtime
        .identity
        .insert("buero".into(), crate::identity::PeerIdentity::Confirmed);
    let confirmed = derive(&config_from(&network, "heim"), &runtime);
    assert!(
        confirmed
            .tunnels
            .iter()
            .find(|t| t.peer_name == "buero")
            .unwrap()
            .enabled
    );
    let mut wrong = runtime.clone();
    wrong
        .identity
        .insert("buero".into(), crate::identity::PeerIdentity::WrongKey);
    let wrong = derive(&config_from(&network, "heim"), &wrong);
    let tunnel = wrong
        .tunnels
        .iter()
        .find(|t| t.peer_name == "buero")
        .unwrap();
    assert!(!tunnel.enabled);
    assert!(
        tunnel
            .down_reason
            .as_deref()
            .is_some_and(|r| r.contains("another key"))
    );
}

#[tokio::test]
async fn vlan_range_change_only_touches_vlans() {
    let net = fresh();
    run(&net, &desired("heim")).await;
    let network = NETWORK.replace("vlans = \"10-50\"", "vlans = \"10-40,60\"");
    let d = derive(&config_from(&network, "heim"), &Runtime::default());
    let changes = run(&net, &d).await;
    assert!(
        changes
            .iter()
            .all(|c| matches!(c, Change::AddVlans { .. } | Change::DelVlans { .. })),
        "{changes:?}"
    );
    let vlans = net.vlans("vx-buero");
    assert!(vlans.contains_key(&60) && !vlans.contains_key(&45));
    let del = changes
        .iter()
        .find(|c| matches!(c, Change::DelVlans { port, .. } if port == "ens19"))
        .unwrap();
    assert_eq!(del.to_string(), "Removing VLANs 41-50 from port ens19");
}

#[tokio::test]
async fn foreign_interfaces_are_not_touched() {
    let net = fresh();
    net.insert_link(LinkState {
        index: 0,
        name: "br0".into(),
        kind: LinkKind::Bridge(BRIDGE_OPTIONS),
        link_type: crate::sys::ARPHRD_ETHER,
        alias: None,
        master: None,
        admin_up: true,
        oper_up: true,
        mtu: 1500,
        isolated: None,
        traffic: crate::api::Traffic::default(),
    });
    let err = reconcile(&net, &desired("heim"), |_| {}).await.unwrap_err();
    assert!(
        err.to_string()
            .contains("br0 already exists and was not created by wanderlan; give wanderlan's bridge another name"),
        "{err}"
    );
    assert!(net.take_calls().is_empty());

    let net = fresh();
    net.insert_link(LinkState {
        index: 0,
        name: "vx-buero".into(),
        kind: LinkKind::Other("dummy".into()),
        link_type: crate::sys::ARPHRD_ETHER,
        alias: None,
        master: None,
        admin_up: false,
        oper_up: false,
        mtu: 1500,
        isolated: None,
        traffic: crate::api::Traffic::default(),
    });
    let err = plan(&desired("heim"), &Actual::observe(&net).await.unwrap()).unwrap_err();
    assert_eq!(err, PlanError::Foreign("vx-buero".into()));
}

#[tokio::test]
async fn trunk_problems_are_reported() {
    let net = FakeNet::new();
    let err = plan(&desired("heim"), &Actual::observe(&net).await.unwrap()).unwrap_err();
    assert_eq!(err, PlanError::TrunkMissing("ens19".into()));

    let net = fresh();
    let other = net.insert_link(LinkState {
        index: 0,
        name: "vmbr0".into(),
        kind: LinkKind::Bridge(BRIDGE_OPTIONS),
        link_type: crate::sys::ARPHRD_ETHER,
        alias: None,
        master: None,
        admin_up: true,
        oper_up: true,
        mtu: 1500,
        isolated: None,
        traffic: crate::api::Traffic::default(),
    });
    let trunk = net.link("ens19").unwrap();
    net.update_link(
        trunk.index,
        &LinkUpdate {
            master: Some(Some(other)),
            ..LinkUpdate::default()
        },
    )
    .await
    .unwrap();
    let err = plan(&desired("heim"), &Actual::observe(&net).await.unwrap()).unwrap_err();
    assert_eq!(
        err.to_string(),
        "trunk interface ens19 is already attached to vmbr0; detach it first"
    );
}

#[tokio::test]
async fn teardown_removes_everything_we_created() {
    let net = fresh();
    run(&net, &desired("heim")).await;
    net.take_calls();
    let changes = teardown(&net, |_| {}).await.unwrap();
    assert_eq!(changes.len(), 5, "bridge, three tunnels and the table");
    assert!(changes.contains(&Change::DeleteLearn));
    // The rules of the breakouts in Docker's chain go also without one in
    // place (they go in while one is configured).
    assert!(
        net.take_calls()
            .contains(&"delete_docker_accept".to_string())
    );
    let state = net.state();
    let names: Vec<&str> = state.links.values().map(|l| l.name.as_str()).collect();
    assert_eq!(names, vec!["ens19", "eth0"]);
    let trunk = net.link("ens19").unwrap();
    assert_eq!(trunk.master, None);
    assert!(net.vlans("ens19").is_empty());
    // Nothing left to do.
    assert!(teardown(&net, |_| {}).await.unwrap().is_empty());
    // Also where the links cannot be read.
    net.fail_links();
    net.take_calls();
    assert!(teardown(&net, |_| {}).await.is_err());
    assert_eq!(net.take_calls(), ["delete_docker_accept"]);
}

#[tokio::test]
async fn a_failing_step_does_not_stop_the_teardown() {
    let net = fresh();
    let d = passing_on();
    run(&net, &d).await;
    // The table of the split horizon of 1.1.x.
    net.add_old_split(&d.split);
    net.fail_nft_delete();
    net.take_calls();
    let err = teardown(&net, |_| {}).await.unwrap_err().to_string();
    assert!(
        err.contains("delete nftables table bridge wanderlan: Device or resource busy"),
        "{err}"
    );
    let names: Vec<String> = net.state().links.values().map(|l| l.name.clone()).collect();
    assert_eq!(names, vec!["ens19", "eth0"], "bridge and tunnels are gone");
    let deletes = net
        .take_calls()
        .iter()
        .filter(|c| *c == "delete_table")
        .count();
    assert_eq!(deletes, 2, "the failed step is tried once more");
}

#[tokio::test]
async fn a_table_of_an_older_version_that_stays_does_not_stop_the_rest() {
    let net = fresh();
    let d = passing_on();
    // The table of the split horizon of 1.1.x, which cannot be deleted.
    net.add_old_split(&d.split);
    net.fail_nft_delete();
    let err = reconcile(&net, &d, |_| {})
        .await
        .expect_err("the failed delete is reported")
        .to_string();
    assert!(err.contains("Device or resource busy"), "{err}");
    // The rest is in place: the programs with the split horizon, the VLANs.
    for tunnel in d.tunnels.iter().filter(|t| net.link(&t.name).is_some()) {
        assert!(net.link(&tunnel.name).unwrap().admin_up, "{}", tunnel.name);
    }
    assert!(!net.vlans("ens19").is_empty());
    let deletes = net
        .take_calls()
        .iter()
        .filter(|c| *c == "delete_table")
        .count();
    assert_eq!(deletes, 1, "tried once per reconcile");
}

#[tokio::test]
async fn the_teardown_removes_the_links_without_the_tc_state() {
    let net = fresh();
    run(&net, &desired("heim")).await;
    net.fail_tc_state();
    let err = teardown(&net, |_| {}).await.unwrap_err().to_string();
    assert!(err.contains("list tc filters"), "{err}");
    let names: Vec<String> = net.state().links.values().map(|l| l.name.clone()).collect();
    assert_eq!(names, vec!["ens19", "eth0"]);
}

#[tokio::test]
async fn blocked_tunnel_is_brought_down_and_back_up() {
    let net = fresh();
    run(&net, &desired("heim")).await;
    let runtime = Runtime {
        blocked: BTreeSet::from(["vx-haus2".to_string()]),
        ..Runtime::default()
    };
    let d = derive(&config_from(NETWORK, "heim"), &runtime);
    let changes = run(&net, &d).await;
    assert_eq!(changes.len(), 1);
    assert_eq!(
        changes[0].to_string(),
        "Bringing vx-haus2 down (blocked by the loop guard)"
    );
    assert!(!net.link("vx-haus2").unwrap().admin_up);
    run(&net, &desired("heim")).await;
    assert!(net.link("vx-haus2").unwrap().admin_up);
}

#[tokio::test]
async fn existing_bridge_with_default_vlan_is_corrected() {
    let net = fresh();
    let mut options = BRIDGE_OPTIONS;
    options.default_pvid = 1;
    options.stp = true;
    net.create_bridge("br0", &options).await.unwrap();
    let br = net.link("br0").unwrap();
    net.update_link(
        br.index,
        &LinkUpdate {
            alias: Some(OWNER_ALIAS.into()),
            ..LinkUpdate::default()
        },
    )
    .await
    .unwrap();
    // Attach the trunk while the default PVID is still 1: it gets VLAN 1.
    let trunk = net.link("ens19").unwrap();
    net.update_link(
        trunk.index,
        &LinkUpdate {
            master: Some(Some(br.index)),
            ..LinkUpdate::default()
        },
    )
    .await
    .unwrap();
    assert!(net.vlans("ens19").contains_key(&1));
    net.add_vlans(br.index, true, &[(1, VlanFlags::NATIVE)])
        .await
        .unwrap();

    let changes = run(&net, &desired("heim")).await;
    assert!(
        changes
            .iter()
            .any(|c| matches!(c, Change::SetBridgeOptions { .. }))
    );
    assert!(!net.vlans("ens19").contains_key(&1));
    assert!(net.vlans("br0").is_empty());
    assert_eq!(
        net.link("br0").unwrap().kind,
        LinkKind::Bridge(BRIDGE_OPTIONS)
    );
}

/// A bridge of an older version, without the per-VLAN counters, with the
/// trunk and its VLANs.
async fn old_bridge(net: &FakeNet) {
    run(net, &desired("heim")).await;
    let br = net.link("br0").unwrap();
    let old = BridgeOptions {
        vlan_stats: false,
        ..BRIDGE_OPTIONS
    };
    net.insert_link(LinkState {
        kind: LinkKind::Bridge(old),
        ..br.clone()
    });
    // Move every port over to the old bridge (same name, new index).
    net.delete_link(br.index).await.unwrap();
    let old_br = net.link("br0").unwrap();
    for name in ["ens19", "vx-buero", "vx-haus2"] {
        let link = net.link(name).unwrap();
        net.update_link(
            link.index,
            &LinkUpdate {
                master: Some(Some(old_br.index)),
                ..LinkUpdate::default()
            },
        )
        .await
        .unwrap();
    }
    run(net, &desired_without_counters()).await;
    assert_eq!(
        net.link("br0").unwrap().kind,
        LinkKind::Bridge(old),
        "set up without counters"
    );
    assert_eq!(net.vlans("ens19").len(), 41);
}

fn desired_without_counters() -> Desired {
    let mut d = desired("heim");
    d.bridge_options.vlan_stats = false;
    d
}

#[tokio::test]
async fn a_bridge_without_vlan_counters_is_built_anew_once() {
    let net = fresh();
    old_bridge(&net).await;
    let changes = run(&net, &desired("heim")).await;
    assert!(
        matches!(&changes[..2], [Change::DeleteLink { name, .. }, Change::CreateBridge { name: created, .. }] if name == "br0" && created == "br0"),
        "{changes:?}"
    );
    let br = net.link("br0").unwrap();
    assert_eq!(br.kind, LinkKind::Bridge(BRIDGE_OPTIONS));
    // The ports are back, with their VLANs.
    assert_eq!(net.link("ens19").unwrap().master, Some(br.index));
    assert_eq!(net.link("vx-buero").unwrap().master, Some(br.index));
    assert_eq!(net.link("vx-buero").unwrap().isolated, Some(true));
    assert_eq!(net.vlans("ens19").len(), 41);
    assert!(run(&net, &desired("heim")).await.is_empty(), "only once");
}

/// The network where buero passes VLANs on: VLAN 40 only on heim - buero
/// and buero - haus3 (haus2 does not have it), the split horizon for the
/// other VLANs.
const PASSING_ON: &str = "\n[[tunnel]]\nbetween = [\"heim\", \"haus3\"]\nvlans = \"10-39,41-50\"\n";

/// buero, which passes VLAN 40 on between heim and haus3.
fn passing_on() -> Desired {
    let d = derive(
        &config_from(&format!("{NETWORK}{PASSING_ON}"), "buero"),
        &Runtime::default(),
    );
    assert!(!d.split.is_empty() && d.tunnels.iter().all(|t| !t.isolated));
    d
}

/// The tunnels whose outgoing programs keep the split horizon, with where
/// from (port and its interface index) and the VLANs.
fn split_of(net: &FakeNet, d: &Desired) -> Vec<(String, Vec<SplitFrom>)> {
    d.tunnels
        .iter()
        .filter_map(|t| {
            let split = net.hook(&t.name, Direction::Egress)?.split;
            (!split.is_empty()).then(|| (t.name.clone(), split))
        })
        .collect()
}

/// A change that puts a program with the split horizon in place.
fn sets_split(c: &Change) -> bool {
    matches!(c, Change::SetHook { spec, .. } if !spec.split.is_empty())
}

#[tokio::test]
async fn new_vlans_reach_the_ports_only_after_the_split_horizon_covers_them() {
    let net = fresh();
    let limited = format!("{NETWORK}{PASSING_ON}");
    run(&net, &passing_on()).await;
    // The network gets VLANs 51-60, also on heim - haus3: split horizon.
    let wider = limited
        .replacen("vlans = \"10-50\"", "vlans = \"10-60\"", 1)
        .replace("vlans = \"10-39,41-50\"", "vlans = \"10-39,41-60\"");
    assert_ne!(wider, limited);
    let d = derive(&config_from(&wider, "buero"), &Runtime::default());
    let changes = plan(&d, &Actual::observe(&net).await.unwrap()).unwrap();
    let rules = changes
        .iter()
        .rposition(sets_split)
        .expect("the programs grow");
    let vlans = changes
        .iter()
        .position(|c| matches!(c, Change::AddVlans { port, .. } if port.starts_with("vx-")))
        .expect("the tunnels get the VLANs");
    assert!(rules < vlans, "{changes:#?}");
}

#[tokio::test]
async fn without_nftables_everything_runs() {
    // Nothing of the bridges is in nftables any more: what an older
    // version left there cannot be read, and stays.
    let net = fresh();
    net.without_nft();
    run(&net, &measured("heim", "buero", 1400)).await;
    // Everything is in place: the tunnels are up, and clamp the MSS.
    let buero = net.link("vx-buero").expect("the tunnel exists");
    assert!(buero.admin_up);
    assert_eq!(net.vlans("ens19").len(), 41);
    assert_eq!(
        net.hook("vx-buero", Direction::Egress).and_then(|s| s.mss),
        Some(Mss { v4: 1306, v6: 1286 })
    );
    // The split horizon too: it is in the programs of the tunnels.
    let net = fresh();
    net.without_nft();
    let d = passing_on();
    run(&net, &d).await;
    assert_eq!(split_of(&net, &d).len(), d.tunnels.len(), "{d:?}");
}

#[tokio::test]
async fn a_program_the_kernel_refuses_stops_only_itself() {
    let net = fresh();
    net.refuse_mss_programs();
    let d = measured("heim", "buero", 1400);
    let err = reconcile(&net, &d, |_| {})
        .await
        .expect_err("the refusal is reported");
    assert!(err.to_string().contains("Permission denied"), "{err}");
    // The rest is in place, without the programs of the tunnels.
    assert!(net.link("vx-buero").expect("the tunnel exists").admin_up);
    assert_eq!(net.vlans("ens19").len(), 41);
    assert_eq!(net.hook("vx-buero", Direction::Egress), None);
    // An old filter that splits the packets stays while its replacement is
    // refused.
    net.add_old_frag("vx-buero");
    reconcile(&net, &d, |_| {})
        .await
        .expect_err("refused again");
    assert!(net.tc("vx-buero").old_frag);
    // Tried again with the next reconcile (and refused again).
    net.take_calls();
    reconcile(&net, &d, |_| {})
        .await
        .expect_err("refused again");
    assert!(
        net.take_calls()
            .iter()
            .any(|c| c.starts_with("set_hook") && c.contains("mss=")),
    );
}

#[tokio::test]
async fn a_filter_of_other_software_before_a_program_is_named() {
    // At a lower priority it runs first: what it passes on or drops never
    // reaches the program. It is named, and left alone.
    let net = fresh();
    let d = measured("heim", "buero", 1400);
    run(&net, &d).await;
    net.add_foreign_before("vx-buero", Direction::Egress, "cil_to_netdev (tc pref 1)");
    let actual = Actual::observe(&net).await.unwrap();
    let tc = &actual.tc[&net.link("vx-buero").unwrap().index];
    assert_eq!(
        tc.hooks[&Direction::Egress].before,
        ["cil_to_netdev (tc pref 1)"]
    );
    assert!(tc.hooks[&Direction::Ingress].before.is_empty());
    assert_eq!(
        hooks::run_before(&actual),
        [
            "On vx-buero egress a program of other software runs before wanderlan's (cil_to_netdev (tc pref 1)): frames it passes or drops never reach wanderlan's (no VLAN mapping, split horizon or MSS clamping for them)"
        ]
    );
    assert!(run(&net, &d).await.is_empty(), "nothing to do about it");
}

#[tokio::test]
async fn the_teardown_removes_the_tunnels_before_the_split_horizon() {
    // The programs of the split horizon go with their tunnels; a table of
    // 1.1.x only after them.
    let net = fresh();
    let d = passing_on();
    run(&net, &d).await;
    net.add_old_split(&d.split);
    let changes = plan_teardown(&Actual::observe(&net).await.unwrap());
    let last_tunnel = changes
        .iter()
        .rposition(|c| matches!(c, Change::DeleteLink { name, .. } if name.starts_with("vx-")))
        .expect("tunnels");
    let table = changes
        .iter()
        .position(|c| matches!(c, Change::DeleteNftTable))
        .expect("the table");
    let bridge = changes
        .iter()
        .position(|c| matches!(c, Change::DeleteLink { name, .. } if name == "br0"))
        .expect("the bridge");
    assert!(last_tunnel < table && table < bridge, "{changes:#?}");
}

#[test]
fn the_programs_are_described_as_the_filters_before() {
    let dev = || "ens19".to_string();
    let rules = vec![(130, TcAction::Translate(30)), (30, TcAction::Drop)];
    let vlan = HookSpec {
        vlan: rules,
        ..HookSpec::new(Direction::Ingress)
    };
    let set = |spec: &HookSpec, old: Option<HookName>| {
        Change::SetHook {
            dev: dev(),
            spec: spec.clone(),
            old,
            tcx: false,
        }
        .to_string()
    };
    // One feature: the words of its filter of before.
    assert_eq!(
        set(&vlan, None),
        "On ens19: translate mapped VLAN 130 to source VLAN 30 (incoming); drop incoming frames tagged with VLAN 30 (here source VLAN 30 is reached through a mapped VLAN)"
    );
    let frag = HookSpec {
        frag: Some(1446),
        ..HookSpec::new(Direction::Egress)
    };
    assert_eq!(
        set(&frag, None),
        "On ens19: IPv4 packets larger than 1446 bytes are split by this box"
    );
    // What the new program no longer does is said as before.
    let name = |spec: &HookSpec| crate::sys::hook::parse_name(&spec.name());
    let both = HookSpec {
        frag: Some(1446),
        ..vlan.clone()
    };
    assert_eq!(
        set(&vlan, name(&both)),
        format!(
            "{}; packets larger than the path are fragmented outside again",
            set(&vlan, None)
        )
    );
    let del = |direction, old: Option<HookName>| {
        Change::DelHook {
            dev: dev(),
            direction,
            old,
            tcx: false,
            moved: false,
        }
        .to_string()
    };
    assert_eq!(
        del(Direction::Ingress, name(&vlan)),
        "On ens19: no VLAN rules for incoming frames any more"
    );
    assert_eq!(
        del(Direction::Egress, name(&frag)),
        "On ens19: packets larger than the path are fragmented outside again"
    );
    assert_eq!(
        del(Direction::Ingress, name(&both)),
        "On ens19: no VLAN rules for incoming frames any more; packets larger than the path are fragmented outside again"
    );
    // The MSS of a tunnel.
    let clamp = HookSpec {
        mss: Some(Mss { v4: 1406, v6: 1386 }),
        ..frag.clone()
    };
    assert_eq!(
        set(&clamp, None),
        "On ens19: TCP SYNs clamped to MSS 1406 (IPv4) and 1386 (IPv6); IPv4 packets larger than 1446 bytes are split by this box"
    );
    assert_eq!(
        set(&frag, name(&clamp)),
        format!("{}; TCP SYNs no longer clamped", set(&frag, None))
    );
    assert_eq!(
        del(Direction::Egress, name(&clamp)),
        "On ens19: TCP SYNs no longer clamped; packets larger than the path are fragmented outside again"
    );
    // The split horizon of a tunnel.
    let horizon = HookSpec {
        split: vec![SplitFrom {
            port: "vx-a".into(),
            ifindex: 4,
            vlans: vec![(10, 39), (41, 50)],
        }],
        ..frag.clone()
    };
    assert_eq!(
        set(&horizon, None),
        "On ens19: VLANs 10-39,41-50 from vx-a not passed on here; IPv4 packets larger than 1446 bytes are split by this box"
    );
    assert_eq!(
        set(&frag, name(&horizon)),
        format!(
            "{}; VLANs of the split horizon passed on here again",
            set(&frag, None)
        )
    );
    assert_eq!(
        del(Direction::Egress, name(&horizon)),
        "On ens19: VLANs of the split horizon passed on here again; packets larger than the path are fragmented outside again"
    );
    // The DHCP requests of another trunk port.
    let dhcp = HookSpec {
        dhcp: vec![DhcpFrom {
            port: "ens20".into(),
            ifindex: 3,
            vid: 30,
        }],
        ..frag.clone()
    };
    assert_eq!(
        set(&dhcp, None),
        "On ens19: DHCP broadcasts from ens20 in VLAN 30 ask for broadcast replies; IPv4 packets larger than 1446 bytes are split by this box"
    );
    assert_eq!(
        set(&frag, name(&dhcp)),
        format!(
            "{}; DHCP broadcasts no longer ask for broadcast replies",
            set(&frag, None)
        )
    );
    assert_eq!(
        del(Direction::Egress, name(&dhcp)),
        "On ens19: DHCP broadcasts no longer ask for broadcast replies; packets larger than the path are fragmented outside again"
    );
    // The VLAN filter of an older version, and a name not known.
    let old = crate::sys::hook::parse_filter_name("wl-vlan e1234abcd 30>130");
    assert_eq!(
        del(Direction::Egress, old),
        "On ens19: no VLAN rules for outgoing frames any more"
    );
    assert_eq!(
        del(Direction::Egress, None),
        "On ens19: nothing of wanderlan for outgoing frames any more"
    );
}

#[test]
fn change_descriptions_are_readable() {
    let c = Change::AddVlans {
        port: "ens19".into(),
        vlans: vec![
            (10, VlanFlags::TAGGED),
            (11, VlanFlags::TAGGED),
            (20, VlanFlags::NATIVE),
        ],
    };
    assert_eq!(
        c.to_string(),
        "Adding VLANs 10-11 (tagged), 20 (pvid untagged) to port ens19"
    );
    let c = Change::SetIsolated {
        name: "vx-buero".into(),
        isolated: true,
    };
    assert!(c.to_string().contains("split horizon"));
}

#[tokio::test]
async fn port_changes_are_detected_for_fdb_flush() {
    let net = fresh();
    let changes = run(&net, &desired("heim")).await;
    assert!(ports_changed(&changes));
    let network = NETWORK.replace("vlans = \"10-50\"", "vlans = \"10-40\"");
    let d = derive(&config_from(&network, "heim"), &Runtime::default());
    let changes = run(&net, &d).await;
    assert!(!ports_changed(&changes), "VLAN changes do not move MACs");
    flush_learned(&net, "br0").await.unwrap();
    assert!(net.take_calls().iter().any(|c| c == "flush_fdb br0"));
}

#[test]
fn forwarding_key_reflects_tunnels() {
    use crate::topology::forwarding_key;
    let a = config_from(NETWORK, "heim").network;
    let mut b = a.clone();
    assert_eq!(forwarding_key(&a), forwarding_key(&b));
    b.vlans = crate::config::VlanSet::from_range(10, 20);
    assert_eq!(
        forwarding_key(&a),
        forwarding_key(&b),
        "VLANs do not matter"
    );
    b.sites.pop();
    assert_ne!(forwarding_key(&a), forwarding_key(&b));
}

/// The VLAN rules of a trunk port in a direction, as the fake keeps them.
fn rules(net: &FakeNet, direction: Direction) -> Vec<(u16, TcAction)> {
    net.hook("ens19", direction)
        .map(|spec| spec.vlan)
        .unwrap_or_default()
}

#[tokio::test]
async fn translation_rules_are_in_place_once() {
    let net = fresh();
    let d = desired("haus3");
    run(&net, &d).await;
    assert!(net.tc("ens19").clsact);
    // haus3 also has native = 20: tagged 20 is dropped.
    assert_eq!(
        rules(&net, Direction::Ingress),
        [
            (20, TcAction::Drop),
            (30, TcAction::Drop),
            (130, TcAction::Translate(30))
        ]
    );
    assert_eq!(
        rules(&net, Direction::Egress),
        [(30, TcAction::Translate(130))]
    );
    net.take_calls();
    assert!(run(&net, &d).await.is_empty());
    assert!(net.take_calls().is_empty());
}

#[tokio::test]
async fn what_an_older_version_left_for_the_mappings_goes() {
    // Its flower rules in tc of a mapping.
    let net = fresh();
    net.add_old_rule(
        "ens19",
        TcRule {
            direction: Direction::Ingress,
            vid: 130,
            action: TcAction::Translate(30),
        },
    );
    let changes = run(&net, &desired("haus3")).await;
    // The program first: the flower rule runs before it and ends the
    // classification, so the two never act on one frame.
    let program = changes
        .iter()
        .position(|c| matches!(c, Change::SetHook { dev, .. } if dev == "ens19"))
        .expect("the program");
    let old = changes
        .iter()
        .position(|c| matches!(c, Change::DelTcRule { .. }))
        .expect("the flower rule goes");
    assert!(program < old, "{changes:#?}");
    assert!(net.tc("ens19").old.is_empty());
    assert_eq!(
        rules(&net, Direction::Egress),
        [(30, TcAction::Translate(130))]
    );
    assert!(run(&net, &desired("haus3")).await.is_empty(), "once");
}

#[tokio::test]
async fn without_bpf_there_are_no_mappings_and_no_split_horizon() {
    let net = fresh();
    net.without_bpf();
    let err = reconcile(&net, &desired("haus3"), |_| {})
        .await
        .unwrap_err();
    assert!(err.to_string().contains("BPF"), "{err}");
    // The mapped VLAN never reached the trunk as it is.
    let trunk = net.vlans("ens19");
    assert!(!trunk.contains_key(&130), "{trunk:?}");
    // With a split horizon it is a hard stop: no loops without it.
    let net = fresh();
    run(&net, &desired("buero")).await;
    net.without_bpf();
    let err = reconcile(&net, &passing_on(), |_| {})
        .await
        .expect_err("refused");
    assert!(
        matches!(err, ReconcileError::Plan(PlanError::SplitHorizon(_))),
        "{err}"
    );
    assert!(
        err.to_string()
            .starts_with("the split horizon needs BPF programs (cls_bpf)"),
        "{err}"
    );
    assert!(
        desired("buero")
            .tunnels
            .iter()
            .all(|t| net.link(&t.name).unwrap().isolated == Some(true)),
        "the tunnels stay isolated"
    );
}

#[tokio::test]
async fn removing_the_mapping_removes_rules_and_qdisc() {
    let net = fresh();
    run(&net, &desired("haus3")).await;
    let network = NETWORK.replace("local = 130\nshared = 30\n", "local = 131\nshared = 31\n");
    let d = derive(&config_from(&network, "haus3"), &Runtime::default());
    let changes = run(&net, &d).await;
    let text: Vec<String> = changes.iter().map(ToString::to_string).collect();
    assert!(
        text.iter()
            .any(|t| t.contains("translate mapped VLAN 131 to source VLAN 31 (incoming)")),
        "{text:?}"
    );
    assert_eq!(
        rules(&net, Direction::Ingress),
        [
            (20, TcAction::Drop),
            (31, TcAction::Drop),
            (131, TcAction::Translate(31))
        ]
    );
    assert_eq!(
        rules(&net, Direction::Egress),
        [(31, TcAction::Translate(131))]
    );

    // Only the native mapping left: only its drop rule, no egress rules
    // (the guard against VLAN hopping stays: the trunk carries tagged
    // VLANs beside the untagged one).
    let network = NETWORK.replace("[[map]]\nsite = \"haus3\"\nlocal = 130\nshared = 30\n", "");
    let d = derive(&config_from(&network, "haus3"), &Runtime::default());
    run(&net, &d).await;
    assert_eq!(rules(&net, Direction::Ingress), [(20, TcAction::Drop)]);
    let egress = net.hook("ens19", Direction::Egress).unwrap();
    assert!(egress.vlan.is_empty() && egress.hops, "{egress:?}");
    // No mapping at all: nothing left.
    let network = network.replace(
        "[[map]]\nsite = \"haus3\"\nlocal = \"native\"\nshared = 20\n",
        "",
    );
    let d = derive(&config_from(&network, "haus3"), &Runtime::default());
    run(&net, &d).await;
    assert_eq!(net.tc("ens19"), IfTc::default());
}

#[tokio::test]
async fn a_mapped_vlan_reaches_the_trunk_only_after_its_rules() {
    // haus2 gets VLAN 30, as 130 on its trunk, while it runs: its trunk
    // never takes a frame tagged 30 as it is (where two sites are in one
    // network, that is a loop through the tunnel, if only for a moment).
    let net = fresh();
    let before = NETWORK.replace("vlans = \"20,30\"", "vlans = \"20\"");
    let after = format!("{NETWORK}\n[[map]]\nsite = \"haus2\"\nlocal = 130\nshared = 30\n");
    let derived = |network: &str| derive(&config_from(network, "haus2"), &Runtime::default());
    run(&net, &derived(&before)).await;
    let changes = run(&net, &derived(&after)).await;
    let rules = changes
        .iter()
        .position(|c| matches!(c, Change::SetHook { .. }))
        .expect("the rules");
    let vlan = changes
        .iter()
        .position(|c| matches!(c, Change::AddVlans { port, .. } if port == "ens19"))
        .expect("the VLAN");
    assert!(rules < vlan, "{changes:#?}");
    // It goes again: the VLAN leaves the trunk before its rules.
    let changes = run(&net, &derived(&before)).await;
    let vlan = changes
        .iter()
        .position(|c| matches!(c, Change::DelVlans { port, .. } if port == "ens19"))
        .expect("the VLAN");
    let rules = changes
        .iter()
        .position(|c| matches!(c, Change::DelHook { .. }))
        .expect("the rules");
    assert!(vlan < rules, "{changes:#?}");
}

#[tokio::test]
async fn foreign_filters_are_kept() {
    let net = fresh();
    net.add_foreign_filter("ens19");
    run(&net, &desired("haus3")).await;
    let tc = net.tc("ens19");
    assert_eq!(tc.foreign, 1);
    assert_eq!(tc.hooks.len(), 2);
    teardown(&net, |_| {}).await.unwrap();
    let tc = net.tc("ens19");
    assert!(tc.clsact, "the clsact qdisc is still used by someone else");
    assert!(tc.hooks.is_empty());
    assert_eq!(tc.foreign, 1);
}

#[tokio::test]
async fn only_a_clsact_qdisc_wanderlan_added_goes_with_its_programs() {
    // haus3 maps VLANs on ens19, then no more, then stops: the qdisc
    // wanderlan added for the programs goes with them, an empty one
    // someone else had added stays.
    let unmapped = NETWORK
        .replace(
            "[[map]]\nsite = \"haus3\"\nlocal = \"native\"\nshared = 20\n",
            "",
        )
        .replace("[[map]]\nsite = \"haus3\"\nlocal = 130\nshared = 30\n", "");
    assert!(!unmapped.contains("[[map]]"));
    let unmapped = derive(&config_from(&unmapped, "haus3"), &Runtime::default());
    for foreign in [false, true] {
        let net = fresh();
        if foreign {
            net.add_foreign_clsact("ens19");
        }
        run(&net, &desired("haus3")).await;
        let tc = net.tc("ens19");
        assert!(tc.hooks.len() == 2 && tc.added != foreign, "{tc:?}");
        run(&net, &unmapped).await;
        let tc = net.tc("ens19");
        assert!(tc.hooks.is_empty() && tc.clsact == foreign, "{tc:?}");
        run(&net, &desired("haus3")).await;
        teardown(&net, |_| {}).await.unwrap();
        let tc = net.tc("ens19");
        assert!(tc.hooks.is_empty() && tc.clsact == foreign, "{tc:?}");
    }
}

/// The program of a trunk port in a direction with these rules, in place
/// of the VLAN filter of an older version with the same rules (on its
/// egress the guard against VLAN hopping: it carries tagged VLANs beside
/// the untagged one).
fn trunk_hook(direction: Direction, vlan: &[(u16, TcAction)]) -> Change {
    Change::SetHook {
        dev: "ens19".into(),
        spec: HookSpec {
            vlan: vlan.to_vec(),
            count: true,
            hops: direction == Direction::Egress,
            ..HookSpec::new(direction)
        },
        old: Some(HookName {
            direction,
            hash: crate::sys::vlan::hash(vlan),
            vlan: true,
            split: false,
            dhcp: false,
            mss: None,
            nat: None,
            learn: false,
            breakout: false,
            frag: None,
            whole: false,
        }),
        tcx: false,
    }
}

#[tokio::test]
async fn the_vlan_filters_of_an_older_version_are_replaced_in_place() {
    let net = fresh();
    let ingress = [
        (20, TcAction::Drop),
        (30, TcAction::Drop),
        (130, TcAction::Translate(30)),
    ];
    let egress = [(30, TcAction::Translate(130))];
    net.add_old_vlan("ens19", Direction::Ingress, &ingress);
    net.add_old_vlan("ens19", Direction::Egress, &egress);
    let changes = run(&net, &desired("haus3")).await;
    let tc: Vec<&Change> = changes
        .iter()
        .filter(|c| {
            matches!(
                c,
                Change::AddClsact { dev }
                    | Change::DelClsact { dev }
                    | Change::SetHook { dev, .. }
                    | Change::DelHook { dev, .. } if dev == "ens19"
            )
        })
        .collect();
    assert_eq!(
        tc,
        [
            &trunk_hook(Direction::Ingress, &ingress),
            &trunk_hook(Direction::Egress, &egress)
        ],
        "in place: no qdisc, nothing removed first"
    );
    let calls: Vec<String> = net
        .take_calls()
        .into_iter()
        .filter(|c| {
            (c.contains("hook") || c.contains("clsact")) && c.split(' ').nth(1) == Some("#1")
        })
        .collect();
    assert_eq!(calls.len(), 2, "{calls:?}");
    assert!(
        calls.iter().all(|c| c.starts_with("set_hook #1 wl ")),
        "{calls:?}"
    );
    assert_eq!(rules(&net, Direction::Ingress), ingress);
    assert!(run(&net, &desired("haus3")).await.is_empty(), "once");

    // Without a mapping an old filter just goes; its qdisc, which wanderlan
    // did not add in this boot (an older version did), stays.
    let net = fresh();
    net.add_old_vlan("ens19", Direction::Ingress, &ingress);
    run(&net, &desired("heim")).await;
    assert_eq!(
        net.tc("ens19"),
        IfTc {
            clsact: true,
            ..IfTc::default()
        }
    );
}

#[tokio::test]
async fn the_split_filter_of_an_older_version_goes_after_the_program() {
    let net = fresh();
    let mut d = desired("heim");
    run(&net, &d).await;
    net.add_old_frag("vx-buero");
    d.frag.insert("vx-buero".into(), 1446);
    let changes = run(&net, &d).await;
    let tc: Vec<&Change> = changes
        .iter()
        .filter(|c| c.to_string().starts_with("On ") || c.to_string().contains("clsact"))
        .collect();
    assert_eq!(
        tc,
        [
            &Change::SetHook {
                dev: "vx-buero".into(),
                spec: split(1446),
                old: Some(name_of(&measuring(Direction::Egress))),
                tcx: false,
            },
            &Change::DelOldFrag {
                dev: "vx-buero".into()
            }
        ],
        "the program first: the old filter runs before it and ends the classification"
    );
    let tc = net.tc("vx-buero");
    assert!(!tc.old_frag);
    assert_eq!(
        net.hook("vx-buero", Direction::Egress).and_then(|s| s.frag),
        Some(1446)
    );
    assert!(run(&net, &d).await.is_empty());

    // No longer wanted: the old filter goes; the program measures alone.
    d.frag.clear();
    run(&net, &d).await;
    net.add_old_frag("vx-buero");
    let changes = run(&net, &d).await;
    assert_eq!(
        changes,
        [Change::DelOldFrag {
            dev: "vx-buero".into()
        }]
    );
    let tc = net.tc("vx-buero");
    assert!(tc.clsact && !tc.old_frag && tc.hooks.len() == 2, "{tc:?}");
}

#[tokio::test]
async fn the_counter_of_a_speed_test_a_stopped_daemon_left_goes() {
    // Nothing else of ours on the port (heim maps nothing on its trunk):
    // the qdisc goes with it.
    let net = fresh();
    let d = desired("heim");
    run(&net, &d).await;
    net.add_old_speed("ens19");
    let dev = |name: &str| name.to_string();
    assert_eq!(
        run(&net, &d).await,
        [
            Change::DelOldSpeed { dev: dev("ens19") },
            Change::DelClsact { dev: dev("ens19") }
        ]
    );
    assert_eq!(net.tc("ens19"), IfTc::default());
    // With programs of ours (those of every tunnel): the counter alone.
    net.add_old_speed("vx-buero");
    assert_eq!(
        run(&net, &d).await,
        [Change::DelOldSpeed {
            dev: dev("vx-buero")
        }]
    );
    let tc = net.tc("vx-buero");
    assert!(tc.clsact && tc.hooks.len() == 2 && !tc.old_speed);
    // `wanderland --cleanup`, where the interface stays: both go.
    net.add_old_speed("ens19");
    teardown(&net, |_| {}).await.unwrap();
    assert_eq!(net.tc("ens19"), IfTc::default());
}

#[tokio::test]
async fn the_filters_of_the_switch_check_a_daemon_before_left_go() {
    let net = fresh();
    let d = desired("heim");
    run(&net, &d).await;
    let dev = || "ens19".to_string();
    let del = |filter| Change::DelSwitch { dev: dev(), filter };
    // Nothing else of ours on the port (heim maps nothing on its trunk):
    // the qdisc goes with it.
    net.add_switch("ens19", SwitchFilter::Marker, false);
    assert_eq!(
        run(&net, &d).await,
        [del(SwitchFilter::Marker), Change::DelClsact { dev: dev() }]
    );
    assert_eq!(net.tc("ens19"), IfTc::default());
    // Held by this daemon: left alone, it keeps the qdisc (also for one a
    // daemon before left).
    net.add_switch("ens19", SwitchFilter::Watch, true);
    assert_eq!(run(&net, &d).await, []);
    net.add_switch("ens19", SwitchFilter::Marker, false);
    assert_eq!(run(&net, &d).await, [del(SwitchFilter::Marker)]);
    let tc = net.tc("ens19");
    assert!(tc.clsact && tc.old_switch.is_empty() && tc.foreign == 1);
    assert_eq!(tc.held_switch, [SwitchFilter::Watch].into());
    // The teardown, where the interface stays: all of them go, the qdisc
    // too.
    net.add_switch("ens19", SwitchFilter::Marker, false);
    teardown(&net, |_| {}).await.unwrap();
    assert_eq!(net.tc("ens19"), IfTc::default());
}

#[tokio::test]
async fn a_filter_of_someone_else_in_our_place_is_never_replaced() {
    // The mappings need it: an error, and the mapped VLAN never reaches
    // the trunk as it is.
    let net = fresh();
    net.add_foreign_at_slot("ens19", Direction::Egress);
    let err = reconcile(&net, &desired("haus3"), |_| {})
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            ReconcileError::Plan(PlanError::HookTaken {
                ref dev,
                direction: Direction::Egress,
                ..
            }) if dev == "ens19"
        ),
        "{err}"
    );
    let text = err.to_string();
    assert!(
        text.contains("VLAN mappings on ens19") && text.contains("0xc200"),
        "{text}"
    );
    assert!(!net.vlans("ens19").contains_key(&130));
    assert_eq!(net.tc("ens19").taken.len(), 1, "never touched");

    // Splitting packets is left out (the measuring with it); the filter of
    // an older version that splits them there stays (nothing of ours can).
    use crate::sys::tc::TcOps as _;
    let net = fresh();
    let mut d = desired("heim");
    run(&net, &d).await;
    let index = net.link("vx-buero").unwrap().index;
    net.del_hook(index, Direction::Egress).await.unwrap();
    net.add_foreign_at_slot("vx-buero", Direction::Egress);
    net.add_old_frag("vx-buero");
    d.frag.insert("vx-buero".into(), 1446);
    assert!(run(&net, &d).await.is_empty());
    let tc = net.tc("vx-buero");
    assert!(
        tc.clsact
            && tc.hooks.keys().eq([&Direction::Ingress])
            && tc.taken.len() == 1
            && tc.old_frag,
        "{tc:?}"
    );
    // The tunnel goes with all its filters; nothing is tried on them.
    net.take_calls();
    teardown(&net, |_| {}).await.unwrap();
    assert!(net.link("vx-buero").is_none());
    assert!(
        net.take_calls()
            .iter()
            .all(|c| !c.contains("hook") && !c.contains("clsact") && !c.contains("frag")),
        "only links deleted"
    );
}

#[tokio::test]
async fn the_oldest_flower_rules_from_vlan_512_go_before_the_program() {
    // One priority per VLAN (0xc000 + VLAN): VLAN 512 is in the place of
    // the program (a BPF filter cannot go there while it is), later ones
    // would run after it. Those go first; the earlier ones after it, as
    // the flower rules of other versions.
    let net = fresh();
    let rule = |vid| TcRule {
        direction: Direction::Ingress,
        vid,
        action: TcAction::Translate(30),
    };
    net.add_oldest_rule("ens19", rule(130));
    net.add_oldest_rule("ens19", rule(512));
    let tc = net.tc("ens19");
    assert_eq!((tc.old.len(), tc.old_late.len()), (1, 1));
    let changes = run(&net, &desired("haus3")).await;
    let at = |wanted: &dyn Fn(&Change) -> bool| changes.iter().position(wanted).unwrap();
    let late = at(&|c| matches!(c, Change::DelTcRule { rule, .. } if rule.vid == 512));
    let program =
        at(&|c| matches!(c, Change::SetHook { spec, .. } if spec.direction == Direction::Ingress));
    let early = at(&|c| matches!(c, Change::DelTcRule { rule, .. } if rule.vid == 130));
    assert!(late < program && program < early, "{changes:#?}");
    let tc = net.tc("ens19");
    assert!(tc.old.is_empty() && tc.old_late.is_empty() && tc.hooks.len() == 2);
}

#[tokio::test]
async fn a_restart_finds_the_programs_in_place() {
    // A new daemon knows the programs only by the names of their filters:
    // the hash in them says they are as wanted.
    use crate::sys::tc::TcOps as _;
    let net = fresh();
    let mut d = measured("haus3", "heim", 1400);
    d.frag.insert(d.tunnels[0].name.clone(), 1446);
    run(&net, &d).await;
    assert_eq!(
        net.state().hooks.len(),
        8,
        "both ways on the trunk and on each of the three tunnels"
    );
    // Those that count do so into the map of the daemon before: not
    // loaded anew for that (their counts are not known until they change).
    net.count("ens19", Count::MappedDropIn, 3);
    assert_eq!(net.hook_counts().await.unwrap().len(), 1);
    net.restart();
    assert!(net.hook_counts().await.unwrap().is_empty());
    // Those of the tunnels measure into the maps of the pacer of this
    // daemon: the same programs, loaded anew.
    let changes = run(&net, &d).await;
    assert_eq!(changes.len(), 6, "{changes:#?}");
    assert!(
        changes.iter().all(|c| matches!(c,
            Change::SetHook { dev, spec, old: Some(old), .. }
                if is_tunnel_name(dev) && spec.pacer && old.hash == spec.hash())),
        "{changes:#?}"
    );
    net.take_calls();
    assert!(run(&net, &d).await.is_empty());
    assert!(net.take_calls().is_empty());
    net.count("ens19", Count::MappedDropIn, 3);
    assert!(net.hook_counts().await.unwrap().is_empty());
    // Changed, the program is this daemon's and counts into its map; the
    // counters of an interface go with its last program.
    let tunnel = d.tunnels[0].name.clone();
    d.frag.insert(tunnel.clone(), 1346);
    run(&net, &d).await;
    net.count(&tunnel, Count::Split, 2);
    let index = net.link(&tunnel).unwrap().index;
    assert_eq!(
        net.hook_counts().await.unwrap(),
        [((index, Count::Split), 2)].into()
    );
    for direction in [Direction::Ingress, Direction::Egress] {
        net.del_hook(index, direction).await.unwrap();
    }
    net.tc_state().await.unwrap();
    assert!(net.hook_counts().await.unwrap().is_empty());
}

#[tokio::test]
async fn teardown_removes_translation_rules() {
    let net = fresh();
    run(&net, &desired("haus3")).await;
    teardown(&net, |_| {}).await.unwrap();
    assert_eq!(net.tc("ens19"), IfTc::default());
    assert!(net.link("br0").is_none());
}

#[tokio::test]
async fn teardown_removes_what_older_versions_left_on_the_trunk() {
    let net = fresh();
    run(&net, &desired("heim")).await;
    net.add_old_vlan(
        "ens19",
        Direction::Egress,
        &[(30, TcAction::Translate(130))],
    );
    net.add_old_rule(
        "ens19",
        TcRule {
            direction: Direction::Ingress,
            vid: 130,
            action: TcAction::Translate(30),
        },
    );
    teardown(&net, |_| {}).await.unwrap();
    // (The qdisc an older version added stays.)
    assert_eq!(
        net.tc("ens19"),
        IfTc {
            clsact: true,
            ..IfTc::default()
        }
    );
}

/// A new floor of the guard of the path MTU (the paths measured anew)
/// rewrites its rules alone, not the rest of the tables.
#[tokio::test]
async fn a_new_floor_of_the_path_mtu_rewrites_its_rules_alone() {
    let all = |pmtu: u16| {
        let mut runtime = Runtime::default();
        for peer in ["buero", "haus2", "haus3"] {
            runtime.df_pmtu.insert(peer.into(), pmtu);
        }
        derive(&config_from(NETWORK, "heim"), &runtime)
    };
    // (Only the changes of the tables count here.)
    let tables = |changes: Vec<Change>| -> Vec<Change> {
        changes
            .into_iter()
            .filter(|c| c.to_string().contains("wanderlan)"))
            .collect()
    };
    let net = fresh();
    run(&net, &all(1500)).await;
    // Within 8 bytes: nothing; more: the rules of the floor alone.
    assert!(tables(run(&net, &all(1495)).await).is_empty());
    let changes = tables(run(&net, &all(1400)).await);
    let text: Vec<String> = changes.iter().map(ToString::to_string).collect();
    assert!(
        !changes.iter().any(|c| matches!(c, Change::SetLearn { .. })),
        "the tables are not written anew: {text:#?}"
    );
    assert!(
        matches!(&changes[..], [Change::SetPmtu { .. }]),
        "{text:#?}"
    );
    assert!(
        text[0].contains("path MTU of its ports and to its peers below 1320 bytes"),
        "{text:#?}"
    );
    assert!(tables(run(&net, &all(1400)).await).is_empty());
    // Switched off, what leads to them goes with them: the whole.
    let mut off = config_from(NETWORK, "heim");
    off.local.pmtu_guard = crate::config::PathGuard::Off;
    let changes = tables(run(&net, &derive(&off, &Runtime::default())).await);
    assert!(
        matches!(&changes[..], [Change::SetLearn { table }] if table.shield.pmtu.is_none()),
        "{changes:#?}"
    );
    assert!(!changes[0].to_string().contains("path MTU"));
    assert!(tables(run(&net, &derive(&off, &Runtime::default())).await).is_empty());
}

#[tokio::test]
async fn mss_clamping_follows_measurements() {
    let net = fresh();
    run(&net, &desired("heim")).await;
    assert!(
        net.state().hooks.values().all(|h| h.mss.is_none()),
        "no measurement, no clamping"
    );
    // The tunnels without a measurement take the smallest measured path.
    let d = measured("heim", "buero", 1400);
    let changes = run(&net, &d).await;
    let text: Vec<String> = changes.iter().map(ToString::to_string).collect();
    assert_eq!(
        text.iter()
            .filter(|t| t.contains(": TCP SYNs clamped to MSS 1306 (IPv4) and 1286 (IPv6)"))
            .count(),
        6,
        "both ways on each of the three tunnels: {text:#?}"
    );
    // Nothing in the table bridge wanderlan, nor in the others (the floor of
    // the path MTU follows the search with DF alone).
    assert!(
        changes
            .iter()
            .all(|c| matches!(c, Change::AddClsact { .. } | Change::SetHook { .. })),
        "{text:#?}"
    );
    assert!(!net.state().nft_table);
    for direction in [Direction::Ingress, Direction::Egress] {
        assert_eq!(
            net.hook("vx-haus2", direction).and_then(|s| s.mss),
            Some(Mss { v4: 1306, v6: 1286 })
        );
    }
    assert!(run(&net, &d).await.is_empty());
    teardown(&net, |_| {}).await.unwrap();
    assert!(net.state().hooks.is_empty());
}

/// A box as 1.1.x left it for `d`: the MSS rules in nftables, no program
/// for them.
async fn clamped_in_nftables(d: &Desired) -> FakeNet {
    let net = fresh();
    let mut without = d.clone();
    without.mss.clear();
    run(&net, &without).await;
    net.add_old_nft(&d.mss, &BTreeSet::new(), &BTreeSet::new());
    net
}

#[tokio::test]
async fn the_mss_rules_of_an_older_version_go_after_the_programs() {
    // buero passes VLANs on between heim and haus3: its programs keep the
    // split horizon.
    let limited = format!("{NETWORK}{PASSING_ON}");
    let mut runtime = Runtime::default();
    runtime.pmtu.insert("heim".into(), 1400);
    let d = derive(&config_from(&limited, "buero"), &runtime);
    assert!(!d.split.is_empty() && !d.mss.is_empty());
    let net = clamped_in_nftables(&d).await;
    let changes = run(&net, &d).await;
    let text: Vec<String> = changes.iter().map(ToString::to_string).collect();
    // The programs first: SYNs are clamped all along.
    let programs = changes
        .iter()
        .rposition(|c| matches!(c, Change::SetHook { .. }))
        .expect("the programs");
    let table = changes
        .iter()
        .position(|c| matches!(c, Change::DeleteNftTable))
        .expect("the table goes");
    assert!(programs < table, "{text:#?}");
    let state = net.state();
    assert!(!state.nft_table && state.mss.is_empty());
    assert_eq!(
        split_of(&net, &d).len(),
        d.tunnels.len(),
        "the split horizon stays"
    );
    assert!(run(&net, &d).await.is_empty(), "once");

    // Nothing else in the table: it goes, after the programs too.
    let d = measured("heim", "buero", 1400);
    let net = clamped_in_nftables(&d).await;
    let changes = run(&net, &d).await;
    let programs = changes
        .iter()
        .rposition(|c| matches!(c, Change::SetHook { .. }))
        .expect("the programs");
    let table = changes
        .iter()
        .position(|c| matches!(c, Change::DeleteNftTable))
        .expect("the table goes");
    assert!(programs < table, "{changes:#?}");
    assert!(!net.state().nft_table);
}

#[tokio::test]
async fn the_dhcp_rules_of_an_older_version_go_after_the_programs() {
    // buero maps VLAN 30 to 130 on its trunk, and its DHCP requests from
    // there ask for broadcast replies; it passes VLANs on between heim and
    // haus3 (its programs keep the split horizon). An older version had the
    // DHCP rule in the table.
    let network =
        format!("{NETWORK}{PASSING_ON}\n[[map]]\nsite = \"buero\"\nlocal = 130\nshared = 30\n");
    let cfg = config_from(&network, "buero");
    let runtime = Runtime {
        dhcp_broadcast: BTreeSet::from([("ens19".to_string(), 30)]),
        ..Runtime::default()
    };
    let d = derive(&cfg, &runtime);
    assert!(!d.split.is_empty() && !d.dhcp.is_empty());
    let net = fresh();
    run(&net, &derive(&cfg, &Runtime::default())).await;
    net.add_old_nft(&BTreeSet::new(), &d.dhcp, &BTreeSet::new());
    let changes = run(&net, &d).await;
    let text: Vec<String> = changes.iter().map(ToString::to_string).collect();
    // The programs first: the requests ask for broadcast replies all along.
    let programs = changes
        .iter()
        .rposition(|c| matches!(c, Change::SetHook { spec, .. } if !spec.dhcp.is_empty()))
        .expect("the programs");
    let table = changes
        .iter()
        .position(|c| matches!(c, Change::DeleteNftTable))
        .expect("the table goes");
    assert!(programs < table, "{text:#?}");
    let state = net.state();
    assert!(!state.nft_table && state.dhcp.is_empty());
    assert_eq!(
        split_of(&net, &d).len(),
        d.tunnels.len(),
        "the split horizon stays"
    );
    // Every tunnel of the bridge, on the way out.
    let index = net.link("ens19").unwrap().index;
    for tunnel in &d.tunnels {
        assert_eq!(
            net.hook(&tunnel.name, Direction::Egress).map(|s| s.dhcp),
            Some(vec![DhcpFrom {
                port: "ens19".into(),
                ifindex: index,
                vid: 30,
            }]),
            "{}",
            tunnel.name
        );
    }
    assert!(run(&net, &d).await.is_empty(), "once");
}

#[tokio::test]
async fn the_vlan_rules_of_an_older_version_in_nftables_go_before_the_programs() {
    // haus3 maps VLANs; an older version translated them in nftables. Those
    // rules go first, else a frame would be translated twice.
    let rule = |direction, vid, action| crate::sys::nft::VlanRule {
        port: "ens19".into(),
        rule: TcRule {
            direction,
            vid,
            action,
        },
    };
    let old = BTreeSet::from([
        rule(Direction::Ingress, 130, TcAction::Translate(30)),
        rule(Direction::Egress, 30, TcAction::Translate(130)),
    ]);
    let net = fresh();
    net.add_old_nft(&BTreeSet::new(), &BTreeSet::new(), &old);
    let changes = run(&net, &desired("haus3")).await;
    let table = changes
        .iter()
        .position(|c| matches!(c, Change::DeleteNftTable))
        .expect("the table goes");
    let programs = changes
        .iter()
        .position(|c| matches!(c, Change::AddClsact { .. } | Change::SetHook { .. }))
        .expect("the programs");
    assert!(table < programs, "{changes:#?}");
    assert!(net.nft_vlan().is_empty() && !net.state().nft_table);
    assert_eq!(
        rules(&net, Direction::Egress),
        [(30, TcAction::Translate(130))]
    );
}

fn config_with_local(local: &str) -> Config {
    match load(NETWORK, local).unwrap().loaded {
        Loaded::Configured(cfg) => cfg,
        Loaded::Unconfigured { .. } => panic!("configured"),
    }
}

#[tokio::test]
async fn a_tunnel_with_its_own_trunk_is_a_segment_of_its_own() {
    let net = fresh();
    net.add_physical("ens20");
    let local = "self = \"heim\"\ntrunk = \"ens19\"\n\n[tunnels.haus2]\ntrunk = \"ens20\"\n";
    let d = derive(&config_with_local(local), &Runtime::default());
    assert_eq!(d.bridges().collect::<Vec<_>>(), ["br0", "wl-ens20"]);
    run(&net, &d).await;

    let br0 = net.link("br0").unwrap().index;
    let segment = net.link("wl-ens20").unwrap();
    assert_eq!(segment.alias.as_deref(), Some(OWNER_ALIAS));
    assert_eq!(segment.kind, LinkKind::Bridge(BRIDGE_OPTIONS));
    assert_eq!(net.link("ens20").unwrap().master, Some(segment.index));
    assert_eq!(net.link("vx-haus2").unwrap().master, Some(segment.index));
    assert_eq!(net.link("vx-buero").unwrap().master, Some(br0));
    assert_eq!(net.link("ens19").unwrap().master, Some(br0));
    assert_eq!(
        net.vlans("ens20"),
        net.vlans("ens19"),
        "every trunk carries the same VLANs"
    );
    assert_eq!(
        net.vlans("vx-haus2").keys().copied().collect::<Vec<_>>(),
        vec![20, 30]
    );
    assert!(
        run(&net, &d).await.is_empty(),
        "nothing to do the second time"
    );

    // Back to the default trunk: the segment disappears, the tunnel moves.
    run(&net, &desired("heim")).await;
    assert!(net.link("wl-ens20").is_none());
    assert_eq!(net.link("vx-haus2").unwrap().master, Some(br0));
    assert_eq!(net.link("ens20").unwrap().master, None);
    assert_eq!(
        net.vlans("vx-haus2").keys().copied().collect::<Vec<_>>(),
        vec![20, 30]
    );

    // Teardown removes every bridge of wanderlan.
    run(&net, &d).await;
    teardown(&net, |_| {}).await.unwrap();
    assert!(net.link("br0").is_none() && net.link("wl-ens20").is_none());
    assert_eq!(net.link("ens20").unwrap().master, None);
}

#[tokio::test]
async fn the_bridge_of_the_default_trunk_can_have_another_name() {
    let net = fresh();
    run(&net, &desired("heim")).await;
    let local = "self = \"heim\"\ntrunk = \"ens19\"\nbridge = \"lan0\"\n";
    let d = derive(&config_with_local(local), &Runtime::default());
    assert_eq!(d.bridges().collect::<Vec<_>>(), ["lan0"]);

    // From br0: a new bridge, the old one goes and says why, the ports move.
    let changes: Vec<String> = run(&net, &d)
        .await
        .iter()
        .map(ToString::to_string)
        .collect();
    assert!(
        changes.contains(&"Deleting interface br0 (the bridge of the default trunk is lan0 now; its ports are off a bridge until they are attached there)".to_string()),
        "{changes:#?}"
    );
    assert!(net.link("br0").is_none());
    let lan0 = net.link("lan0").unwrap();
    assert_eq!(lan0.alias.as_deref(), Some(OWNER_ALIAS));
    assert_eq!(lan0.kind, LinkKind::Bridge(BRIDGE_OPTIONS));
    for port in ["ens19", "vx-buero", "vx-haus2", "vx-haus3"] {
        assert_eq!(net.link(port).unwrap().master, Some(lan0.index), "{port}");
    }
    assert_eq!(net.vlans("ens19").len(), 41);
    assert_eq!(
        net.vlans("vx-haus2").keys().copied().collect::<Vec<_>>(),
        vec![20, 30]
    );
    assert!(run(&net, &d).await.is_empty(), "nothing more to do");

    // A br0 of someone else next to it is left alone, also by the teardown.
    net.insert_link(LinkState {
        index: 0,
        name: "br0".into(),
        kind: LinkKind::Bridge(BRIDGE_OPTIONS),
        link_type: crate::sys::ARPHRD_ETHER,
        alias: None,
        master: None,
        admin_up: true,
        oper_up: true,
        mtu: 1500,
        isolated: None,
        traffic: crate::api::Traffic::default(),
    });
    assert!(run(&net, &d).await.is_empty());
    teardown(&net, |_| {}).await.unwrap();
    assert!(net.link("lan0").is_none());
    assert!(net.link("br0").is_some());
    assert_eq!(net.link("ens19").unwrap().master, None);
}

#[tokio::test]
async fn a_trunk_in_a_foreign_bridge_is_refused() {
    let net = fresh();
    let ens20 = net.add_physical("ens20");
    let vmbr = net.insert_link(LinkState {
        index: 0,
        name: "vmbr1".into(),
        kind: LinkKind::Bridge(BRIDGE_OPTIONS),
        link_type: crate::sys::ARPHRD_ETHER,
        alias: None,
        master: None,
        admin_up: true,
        oper_up: true,
        mtu: 1500,
        isolated: None,
        traffic: crate::api::Traffic::default(),
    });
    net.update_link(
        ens20,
        &LinkUpdate {
            master: Some(Some(vmbr)),
            ..LinkUpdate::default()
        },
    )
    .await
    .unwrap();
    let local = "self = \"heim\"\ntrunk = \"ens19\"\n\n[tunnels.haus2]\ntrunk = \"ens20\"\n";
    let d = derive(&config_with_local(local), &Runtime::default());
    let err = plan(&d, &Actual::observe(&net).await.unwrap()).unwrap_err();
    assert!(
        err.to_string()
            .contains("ens20 is already attached to vmbr1"),
        "{err}"
    );
}

#[tokio::test]
async fn the_split_horizon_moves_to_the_programs_before_isolated_goes() {
    let net = fresh();
    run(&net, &desired("buero")).await;
    // VLAN 40 only on heim - buero and buero - haus3 (haus2 does not have
    // it): buero is the only way between heim and haus3. The other VLANs
    // keep the split horizon.
    let d = passing_on();
    let changes = run(&net, &d).await;
    let text: Vec<String> = changes.iter().map(ToString::to_string).collect();
    let rules = changes
        .iter()
        .rposition(sets_split)
        .expect("the programs of the split horizon");
    let unisolate = changes
        .iter()
        .position(|c| {
            matches!(
                c,
                Change::SetIsolated {
                    isolated: false,
                    ..
                }
            )
        })
        .expect("isolated goes");
    assert!(rules < unisolate, "{text:#?}");
    assert!(
        text[rules].contains("not passed on here"),
        "{}",
        text[rules]
    );
    // From each other tunnel of its groups, the VLANs of those groups.
    let index = |name: &str| net.link(name).unwrap().index;
    let from = |name: &str, vlans: &[(u16, u16)]| SplitFrom {
        port: name.into(),
        ifindex: index(name),
        vlans: vlans.to_vec(),
    };
    let both = [(20, 20), (30, 30)];
    assert_eq!(
        split_of(&net, &d),
        [
            (
                "vx-haus2".into(),
                vec![from("vx-haus3", &both), from("vx-heim", &both)]
            ),
            (
                "vx-haus3".into(),
                vec![
                    from("vx-haus2", &both),
                    from("vx-heim", &[(10, 39), (41, 50)])
                ]
            ),
            (
                "vx-heim".into(),
                vec![
                    from("vx-haus2", &both),
                    from("vx-haus3", &[(10, 39), (41, 50)])
                ]
            ),
        ]
    );
    assert!(run(&net, &d).await.is_empty(), "stable");
    // Back: isolated first, then the programs lose the split horizon.
    let back = run(&net, &desired("buero")).await;
    let isolate = back
        .iter()
        .rposition(|c| matches!(c, Change::SetIsolated { isolated: true, .. }))
        .expect("isolated again");
    let gone = back
        .iter()
        .position(|c| matches!(c, Change::DelHook { .. } | Change::SetHook { .. }))
        .expect("the programs go");
    assert!(isolate < gone, "{back:#?}");
    assert!(split_of(&net, &d).is_empty());
}

#[tokio::test]
async fn the_split_horizon_of_1_1_in_nftables_goes_after_the_programs_keep_it() {
    // 1.1.x: the split horizon in the table, the tunnels not isolated, no
    // program.
    let net = fresh();
    run(&net, &desired("buero")).await;
    let d = passing_on();
    for t in &d.tunnels {
        net.set_port_isolated(net.link(&t.name).unwrap().index, false)
            .await
            .unwrap();
    }
    net.add_old_split(&d.split);
    let changes = run(&net, &d).await;
    let rules = changes
        .iter()
        .rposition(sets_split)
        .expect("the programs of the split horizon");
    let table = changes
        .iter()
        .position(|c| matches!(c, Change::DeleteNftTable))
        .expect("the table goes");
    assert!(rules < table, "{changes:#?}");
    assert!(
        !changes
            .iter()
            .any(|c| matches!(c, Change::SetIsolated { .. })),
        "never without the split horizon, never isolated in between: {changes:#?}"
    );
    assert!(!net.state().nft_table);
    assert_eq!(split_of(&net, &d).len(), d.tunnels.len());
}

#[tokio::test]
async fn a_tunnel_of_a_split_group_gets_its_vlans_after_the_programs_know_it() {
    let net = fresh();
    run(&net, &desired("buero")).await;
    // haus3 is not there yet (new, or gone), vx-heim lacks VLAN 20, and
    // buero now passes VLAN 40 on between heim and haus3.
    let d = passing_on();
    let gone = net.link("vx-haus3").unwrap().index;
    net.delete_link(gone).await.unwrap();
    net.del_vlans(net.link("vx-heim").unwrap().index, false, &[20])
        .await
        .unwrap();
    // Until it is there, no tunnel of its groups gets VLANs or loses
    // `isolated`: the programs cannot name it yet.
    let first = plan(&d, &Actual::observe(&net).await.unwrap()).unwrap();
    assert!(
        first
            .iter()
            .any(|c| matches!(c, Change::CreateTunnel { name, .. } if name == "vx-haus3"))
    );
    assert!(
        !first
            .iter()
            .any(|c| matches!(c, Change::AddVlans { .. } | Change::SetIsolated { .. })),
        "{first:#?}"
    );
    // Then the programs, with its interface, before any of it.
    let changes = run(&net, &d).await;
    let index = net.link("vx-haus3").unwrap().index;
    assert_ne!(index, gone);
    let knows = changes
        .iter()
        .rposition(|c| {
            matches!(c, Change::SetHook { dev, spec, .. }
                if dev == "vx-heim" && spec.split.iter().any(|f| f.ifindex == index))
        })
        .expect("vx-heim drops what comes from the new vx-haus3");
    let vlans = changes
        .iter()
        .position(|c| matches!(c, Change::AddVlans { port, .. } if port.starts_with("vx-")))
        .expect("VLANs");
    let unisolate = changes
        .iter()
        .position(|c| {
            matches!(
                c,
                Change::SetIsolated {
                    isolated: false,
                    ..
                }
            )
        })
        .expect("isolated goes");
    assert!(knows < vlans && knows < unisolate, "{changes:#?}");
    assert_eq!(split_of(&net, &d).len(), d.tunnels.len());

    // Built anew (another VNI): the same.
    let mut runtime = Runtime::default();
    let haus3 = d
        .tunnels
        .iter()
        .find(|t| t.name == "vx-haus3")
        .unwrap()
        .peer;
    runtime.vnis.insert(haus3, 4711);
    let anew = derive(
        &config_from(&format!("{NETWORK}{PASSING_ON}"), "buero"),
        &runtime,
    );
    let first = plan(&anew, &Actual::observe(&net).await.unwrap()).unwrap();
    assert!(
        first
            .iter()
            .any(|c| matches!(c, Change::DeleteLink { name, .. } if name == "vx-haus3"))
    );
    let changes = run(&net, &anew).await;
    let index = net.link("vx-haus3").unwrap().index;
    let knows = changes
        .iter()
        .rposition(|c| {
            matches!(c, Change::SetHook { dev, spec, .. }
                if dev == "vx-heim" && spec.split.iter().any(|f| f.ifindex == index))
        })
        .expect("vx-heim drops what comes from the new vx-haus3");
    let vlans = changes
        .iter()
        .position(|c| matches!(c, Change::AddVlans { port, .. } if port == "vx-haus3"))
        .expect("its VLANs");
    assert!(knows < vlans, "{changes:#?}");
    assert_eq!(split_of(&net, &anew).len(), anew.tunnels.len());
}

#[tokio::test]
async fn a_refused_program_of_the_split_horizon_stops_the_round() {
    // Unlike one that only clamps the MSS: without it frames would loop.
    let net = fresh();
    run(&net, &desired("buero")).await;
    net.refuse_split_programs();
    let d = passing_on();
    let err = reconcile(&net, &d, |_| {}).await.expect_err("refused");
    assert!(
        matches!(err, ReconcileError::Sys(_)) && err.to_string().contains("Permission denied"),
        "{err}"
    );
    for t in &d.tunnels {
        assert_eq!(
            net.link(&t.name).unwrap().isolated,
            Some(true),
            "{}",
            t.name
        );
    }
    // A filter of someone else in its place stops it before anything.
    let net = fresh();
    run(&net, &desired("buero")).await;
    net.add_foreign_at_slot("vx-heim", Direction::Egress);
    let err = reconcile(&net, &d, |_| {}).await.expect_err("taken");
    assert!(
        matches!(err, ReconcileError::Plan(PlanError::HookTaken { ref dev, .. }) if dev == "vx-heim"),
        "{err}"
    );
    assert!(
        err.to_string().starts_with(
            "the split horizon on vx-heim needs the BPF program of wanderlan for outgoing frames"
        ),
        "{err}"
    );
}

#[tokio::test]
async fn the_tunnels_go_in_place_without_the_measuring_the_kernel_refuses() {
    // In the same reconcile, every tunnel at once (each with a program of
    // its own: the split horizon); the rest of their programs stays (the
    // MSS clamping, the split horizon), the status says why they measure
    // nothing.
    let net = fresh();
    net.refuse_pacer_programs();
    let mut runtime = Runtime::default();
    runtime.pmtu.insert("heim".into(), 1400);
    let d = derive(
        &config_from(&format!("{NETWORK}{PASSING_ON}"), "buero"),
        &runtime,
    );
    run(&net, &d).await;
    for tunnel in &d.tunnels {
        for direction in [Direction::Ingress, Direction::Egress] {
            let spec = net.hook(&tunnel.name, direction).expect("a program");
            assert!(
                !spec.pacer && spec.mss.is_some(),
                "{}: {spec:?}",
                tunnel.name
            );
        }
    }
    assert_eq!(split_of(&net, &d).len(), d.tunnels.len());
    let notes = crate::datapath::pacer_notes(&d, &Actual::observe(&net).await.unwrap());
    assert_eq!(notes.len(), d.tunnels.len(), "{notes:?}");
    assert!(
        notes.values().all(|n| n
            .ends_with("with the measuring of the pacer (Permission denied); it runs without it")),
        "{notes:?}"
    );
    assert!(run(&net, &d).await.is_empty(), "once");
}

#[tokio::test]
async fn the_programs_go_in_place_without_the_learning_the_kernel_refuses() {
    // In the same reconcile: at a trunk port with VLAN mappings (haus3) or
    // without (heim), and on the tunnels. The rest of a program stays.
    for site in ["heim", "haus3"] {
        let mut d = desired(site);
        d.learn_devices = true;
        let net = fresh();
        net.refuse_learning_programs();
        run(&net, &d).await;
        let tunnels = d.tunnels.iter().map(|t| t.name.as_str());
        for name in ["ens19"].into_iter().chain(tunnels) {
            let hook = net.hook(name, Direction::Ingress);
            assert!(
                hook.as_ref().is_none_or(|h| h.neigh.is_none()),
                "{site} {name}: {hook:?}"
            );
            let maps = site == "haus3" && name == "ens19";
            assert_eq!(
                hook.is_some_and(|h| !h.vlan.is_empty()),
                maps,
                "{site} {name}"
            );
        }
        let notes = crate::datapath::reduced_notes(&d, &Actual::observe(&net).await.unwrap());
        assert_eq!(notes.len(), 1 + d.tunnels.len(), "{notes:?}");
        assert!(run(&net, &d).await.is_empty(), "once");
    }
}

#[tokio::test]
async fn a_refused_program_of_a_tunnel_leaves_its_split_horizon() {
    // Its program also splits packets, limits the broadcasts and gives
    // VLAN 20 its class: refused, it goes in place with the split horizon
    // alone, and only then the ports lose `isolated`. Its shaper has one
    // tin (with four, the DSCP inside would choose).
    let net = fresh();
    run(&net, &desired("buero")).await;
    net.refuse_frag_programs();
    let mut d = passing_on();
    d.frag.insert("vx-heim".into(), 1446);
    let heim = d.tunnels.iter_mut().find(|t| t.name == "vx-heim").unwrap();
    heim.shape = Some(100_000_000);
    heim.priority = vec![(20, crate::config::Priority::Voice)];
    heim.storm = crate::sys::storm::StormLimits::of(
        crate::config::Storm::Limit(50),
        &std::collections::BTreeMap::new(),
    );
    let changes = run(&net, &d).await;
    let hook = net.hook("vx-heim", Direction::Egress).expect("a program");
    assert!(
        !hook.split.is_empty()
            && hook.frag.is_none()
            && hook.prio.is_empty()
            && hook.storm.is_none(),
        "{hook:?}"
    );
    assert_eq!(
        net.root("vx-heim").unwrap().diffserv,
        Some(crate::sys::shape::CAKE_DIFFSERV_BESTEFFORT)
    );
    assert_eq!(split_of(&net, &d).len(), d.tunnels.len());
    let at = |f: &dyn Fn(&Change) -> bool| changes.iter().position(f).expect("applied");
    let program = at(
        &|c| matches!(c, Change::SetHook { dev, spec, .. } if dev == "vx-heim" && !spec.split.is_empty()),
    );
    let unisolated =
        at(&|c| matches!(c, Change::SetIsolated { name, isolated: false } if name == "vx-heim"));
    assert!(program < unisolated, "{changes:#?}");
    let actual = Actual::observe(&net).await.unwrap();
    assert_eq!(
        crate::datapath::reduced_notes(&d, &actual),
        [
            "The program of the tunnel to heim (vx-heim) was refused by the kernel; only its split horizon is loaded (no MSS clamping, splitting or DHCP rewrite on it; no classes of the VLANs, its shaper has one tin; no limit of the broadcasts)"
        ]
    );
    assert!(run(&net, &d).await.is_empty(), "stable");
}

fn config_with(local: &str) -> Config {
    match load(NETWORK, local).unwrap().loaded {
        Loaded::Configured(cfg) => cfg,
        Loaded::Unconfigured { .. } => panic!("configured"),
    }
}

#[tokio::test]
async fn several_trunk_ports_join_the_bridge_and_leave_it_again() {
    let net = fresh();
    net.add_physical("ens20");
    let two = derive(
        &config_with("self = \"heim\"\ntrunk = [\"ens19\", \"ens20\"]\n"),
        &Runtime::default(),
    );
    let specs: Vec<(&str, &str, bool)> = two
        .trunks
        .iter()
        .map(|t| (t.name.as_str(), t.bridge.as_str(), t.required))
        .collect();
    assert_eq!(specs, [("ens19", "br0", true), ("ens20", "br0", false)]);
    run(&net, &two).await;
    let br = net.link("br0").unwrap().index;
    assert_eq!(net.link("ens20").unwrap().master, Some(br));
    assert_eq!(net.vlans("ens20"), net.vlans("ens19"), "the same VLANs");
    // Back to one port: ens20 leaves the bridge.
    let changes = run(&net, &desired("heim")).await;
    assert!(
        changes
            .iter()
            .any(|c| matches!(c, Change::Detach { name } if name == "ens20")),
        "{changes:?}"
    );
    assert_eq!(net.link("ens20").unwrap().master, None);
    assert!(run(&net, &desired("heim")).await.is_empty(), "stable");
}

#[tokio::test]
async fn a_missing_further_port_is_left_out_the_main_port_is_not() {
    let net = fresh();
    let d = derive(
        &config_with("self = \"heim\"\ntrunk = [\"ens19\", \"usb0\"]\n"),
        &Runtime::default(),
    );
    run(&net, &d).await;
    assert!(net.link("br0").is_some(), "the site runs without usb0");
    let main_missing = derive(
        &config_with("self = \"heim\"\ntrunk = [\"usb0\", \"ens19\"]\n"),
        &Runtime::default(),
    );
    assert!(reconcile(&net, &main_missing, |_| {}).await.is_err());
}

#[tokio::test]
async fn a_blocked_trunk_port_goes_down() {
    let net = fresh();
    net.add_physical("ens20");
    let cfg = config_with("self = \"heim\"\ntrunk = [\"ens19\", \"ens20\"]\n");
    run(&net, &derive(&cfg, &Runtime::default())).await;
    let mut runtime = Runtime::default();
    runtime.blocked.insert("ens20".into());
    run(&net, &derive(&cfg, &runtime)).await;
    assert!(!net.link("ens20").unwrap().admin_up);
    assert!(net.link("ens19").unwrap().admin_up, "never the main port");
    // Up again when wanderlan stops: nothing else would bring it up.
    teardown(&net, |_| {}).await.unwrap();
    let ens20 = net.link("ens20").unwrap();
    assert!(ens20.admin_up && ens20.master.is_none());
}

#[test]
fn a_tunnel_with_several_ports_has_a_segment_of_its_own() {
    let d = derive(
        &config_with(
            "self = \"heim\"\ntrunk = \"ens19\"\n\n[tunnels.buero]\ntrunk = [\"ens21\", \"ens22\"]\n",
        ),
        &Runtime::default(),
    );
    let specs: Vec<(&str, &str)> = d
        .trunks
        .iter()
        .map(|t| (t.name.as_str(), t.bridge.as_str()))
        .collect();
    assert_eq!(
        specs,
        [
            ("ens19", "br0"),
            ("ens21", "wl-ens21"),
            ("ens22", "wl-ens21")
        ]
    );
    let buero = d.tunnels.iter().find(|t| t.peer_name == "buero").unwrap();
    assert_eq!(buero.bridge, "wl-ens21");
}

/// The test network with haus3 as a client of heim.
fn with_client() -> String {
    NETWORK.replacen(
        "address = \"10.8.0.12\"",
        "address = \"10.8.0.12\"\nuplink = \"heim\"",
        1,
    )
}

#[tokio::test]
async fn a_client_behind_nat_is_reached_where_its_packets_come_from() {
    use crate::identity::PeerIdentity;
    let network = with_client();
    let vni = 0x01_0203;

    // The client: a VXLAN tunnel to its server from a fixed source port.
    let mut runtime = Runtime::default();
    runtime.vnis.insert("heim".into(), vni);
    runtime
        .identity
        .insert("heim".into(), PeerIdentity::Confirmed);
    let client = derive(&config_from(&network, "haus3"), &runtime);
    assert!(client.learn.rules.is_empty(), "a client learns nothing");
    let net = fresh();
    let changes = run(&net, &client).await;
    // Its program holds the tunnel to its port before the tunnel comes up.
    let at = |want: &dyn Fn(&Change) -> bool| changes.iter().position(want).unwrap();
    let held = at(
        &|c| matches!(c, Change::SetHook { dev, spec, .. } if dev == "vx-heim" && spec.nat == Some(51822)),
    );
    let up = at(&|c| matches!(c, Change::SetUp { name, up: true, .. } if name == "vx-heim"));
    assert!(held < up, "{changes:#?}");
    let LinkKind::Vxlan(p) = net.link("vx-heim").unwrap().kind else {
        panic!("a VXLAN tunnel");
    };
    assert_eq!(
        p,
        VxlanParams {
            vni,
            port: 51822,
            source_port: Some(51822),
            local: None,
        }
    );
    let index = net.link("vx-heim").unwrap().index;
    assert_eq!(
        net.state()
            .remotes
            .get(&index)
            .map(ToString::to_string)
            .as_deref(),
        Some("10.8.0.1:51822")
    );
    assert!(run(&net, &client).await.is_empty(), "nothing more to do");

    // The server: no remote and down until the client's packets showed
    // where it is.
    let mut runtime = Runtime::default();
    runtime.vnis.insert("haus3".into(), vni);
    runtime
        .identity
        .insert("haus3".into(), PeerIdentity::Confirmed);
    let server = derive(&config_from(&network, "heim"), &runtime);
    let tunnel = server
        .tunnels
        .iter()
        .find(|t| t.peer_name == "haus3")
        .unwrap();
    assert!(!tunnel.enabled);
    assert!(
        tunnel
            .down_reason
            .as_deref()
            .is_some_and(|r| r.contains("waiting for client \"haus3\" to connect")),
        "{:?}",
        tunnel.down_reason
    );
    assert_eq!(server.learn.rules.len(), 1);
    let net = fresh();
    let eth0 = net.link("eth0").unwrap().index;
    let up = LinkUpdate {
        up: Some(true),
        ..LinkUpdate::default()
    };
    net.update_link(eth0, &up).await.unwrap();
    net.add_ipv4("eth0");
    run(&net, &server).await;
    // Its uplink learns where the client is, by the VNI of its tunnel.
    let learn = net.hook("eth0", Direction::Ingress).and_then(|h| h.learn);
    assert_eq!(learn.map(|l| l.ports), Some([(51822, [vni].into())].into()));
    let table = net.state().learn.unwrap().table;
    assert!(table.notrack.is_empty(), "nothing to track");
    assert_eq!(table.shield.plain, [51822].into());
    let index = net.link("vx-haus3").unwrap().index;
    assert!(!net.state().remotes.contains_key(&index));

    // Learned: the remote is set in place and the tunnel comes up.
    let endpoint: std::net::SocketAddr = "203.0.113.7:40001".parse().unwrap();
    runtime.endpoints.insert("haus3".into(), endpoint);
    let learned = derive(&config_from(&network, "heim"), &runtime);
    let changes: Vec<String> = run(&net, &learned)
        .await
        .iter()
        .map(ToString::to_string)
        .collect();
    assert!(
        changes
            .iter()
            .any(|c| c == "Tunnel vx-haus3 sends to 203.0.113.7:40001"),
        "{changes:?}"
    );
    let link = net.link("vx-haus3").unwrap();
    assert_eq!(link.index, index);
    assert!(link.admin_up);
    assert_eq!(net.state().remotes.get(&index), Some(&endpoint));
    assert!(run(&net, &learned).await.is_empty(), "nothing more to do");

    // Reached directly (the test): built anew with a source port per flow,
    // to where it was reached.
    let mut reached = runtime.clone();
    reached
        .direct
        .insert("haus3".into(), std::net::Ipv4Addr::new(10, 8, 0, 12).into());
    let direct = derive(&config_from(&network, "heim"), &reached);
    run(&net, &direct).await;
    let LinkKind::Vxlan(p) = net.link("vx-haus3").unwrap().kind else {
        panic!("a VXLAN tunnel");
    };
    assert_eq!(p.source_port, None);
    let index = net.link("vx-haus3").unwrap().index;
    assert_eq!(
        net.state()
            .remotes
            .get(&index)
            .map(ToString::to_string)
            .as_deref(),
        Some("10.8.0.12:51822")
    );
    // Nothing to learn: the program of the uplink carries the ECN of the
    // tunnel packets only.
    let eth0 = net.hook("eth0", Direction::Ingress).unwrap();
    assert!(eth0.learn.is_none() && eth0.ecn.is_some(), "{eth0:?}");

    // The teardown removes the program of the uplink too.
    run(&net, &learned).await;
    assert!(net.hook("eth0", Direction::Ingress).is_some());
    teardown(&net, |_| {}).await.unwrap();
    assert_eq!(net.tc("eth0"), IfTc::default());
}

/// The key of buero's WireGuard device ([`encrypted`]).
const BUERO: crate::sys::WgKey = [2; 32];

/// heim, with its tunnel to the server buero encrypted.
fn encrypted(network: &str) -> Desired {
    let mut cfg = config_from(network, "heim");
    cfg.network
        .set_tunnel_encrypted("heim".into(), "buero".into(), true);
    let mut runtime = Runtime {
        wg_private: Some(WgSecret::from_bytes([1; 32])),
        ..Runtime::default()
    };
    runtime.wg_keys.insert("buero".into(), BUERO);
    runtime
        .wg_psks
        .insert("buero".into(), WgSecret::from_bytes([3; 32]));
    derive(&cfg, &runtime)
}

/// heim at `control`, its tunnel to its client nat1 encrypted, with `lanes`
/// lanes.
fn at_port(control: u16, lanes: u8) -> Desired {
    use crate::lanes::LaneOffer;
    let network = format!(
        "[network]\nvlans = \"10-50\"\n\n[site.heim]\naddress = \"10.8.0.1\"\ncontrol_port = {control}\n\n[site.nat1]\naddress = \"10.8.0.30\"\nserver = \"heim\"\n"
    );
    let mut cfg = config_from(&network, "heim");
    cfg.network
        .set_tunnel_encrypted("heim".into(), "nat1".into(), true);
    let mut runtime = Runtime {
        wg_private: Some(WgSecret::from_bytes([1; 32])),
        ..Runtime::default()
    };
    runtime.wg_keys.insert("nat1".into(), [2; 32]);
    runtime
        .wg_psks
        .insert("nat1".into(), WgSecret::from_bytes([3; 32]));
    runtime
        .lane_offers
        .insert("nat1".into(), LaneOffer::new(Some(lanes), 4));
    runtime
        .peer_lanes
        .insert("nat1".into(), LaneOffer::new(None, 4));
    derive(&cfg, &runtime)
}

/// The UDP port of each device of the tunnels of a site (by name), all of
/// them up.
fn udp_ports(net: &FakeNet) -> BTreeMap<String, u16> {
    let state = net.state();
    state
        .links
        .iter()
        .filter_map(|(index, link)| {
            let port = match (&link.kind, state.wireguard.get(index)) {
                (LinkKind::Vxlan(params), _) => params.port,
                (_, Some((device, _))) => device.listen_port,
                _ => return None,
            };
            assert!(link.admin_up, "{} is down", link.name);
            Some((link.name.clone(), port))
        })
        .collect()
}

/// A site moves its control port, and its tunnel, WireGuard, lane and inner
/// VXLAN ports go along: up or down, near or far, also where each takes the
/// port of the next one. (The network's WireGuard device got its port
/// before the lanes left theirs: the kernel refused it.)
#[tokio::test]
async fn the_ports_of_a_site_move_whatever_its_devices_take_from_each_other() {
    for lanes in 1..=4u8 {
        for to in (51811..=51831u16).filter(|to| *to != 51821) {
            let what = format!("{lanes} lanes, from 51821 to {to}");
            let net = fresh();
            run(&net, &at_port(51821, lanes)).await;
            let before = net.link("wlgx").unwrap().index;
            for control in [to, 51821] {
                let d = at_port(control, lanes);
                let changes = reconcile(&net, &d, |_| {}).await;
                assert!(changes.is_ok(), "{what}: {changes:?}");
                let mut want: BTreeMap<String, u16> = (1..lanes)
                    .map(|lane| (format!("wlgx{lane}"), control + 3 + u16::from(lane)))
                    .collect();
                want.insert("wlgx".into(), control + 2);
                want.insert("vx-nat1".into(), control + 3);
                assert_eq!(udp_ports(&net), want, "{what}");
                assert!(run(&net, &d).await.is_empty(), "{what}");
            }
            // The device stayed, with its sessions.
            assert_eq!(net.link("wlgx").unwrap().index, before);
        }
    }
}

/// Devices that take the ports of each other all around (two networks of a
/// box that swap theirs): one steps aside for a moment.
#[tokio::test]
async fn devices_swap_their_ports_in_a_ring() {
    let net = fresh();
    let mut d = at_port(51821, 4);
    run(&net, &d).await;
    // wlgx → wlgx1 → wlgx2 → wlgx, and wlgx3 as it is.
    let spec = &mut d.wireguard[0];
    let base = spec.listen_port;
    spec.listen_port = spec.lanes[0].listen_port;
    spec.lanes[0].listen_port = spec.lanes[1].listen_port;
    spec.lanes[1].listen_port = base;
    let changes = run(&net, &d).await;
    let ports: Vec<(&str, u16)> = changes
        .iter()
        .filter_map(|c| match c {
            Change::SetWireguard { name, port, .. } => Some((name.as_str(), *port)),
            _ => None,
        })
        .collect();
    assert_eq!(
        ports,
        [
            ("wlgx", 0),
            ("wlgx2", 51823),
            ("wlgx1", 51826),
            ("wlgx", 51825)
        ]
    );
    let have = udp_ports(&net);
    let at = |name: &str| have[name];
    assert_eq!(
        (at("wlgx"), at("wlgx1"), at("wlgx2"), at("wlgx3")),
        (51825, 51826, 51823, 51827)
    );
    assert!(run(&net, &d).await.is_empty());

    // A port another program has stays taken: that is an error, and no
    // device waits for it.
    net.take_udp_port(52000);
    d.wireguard[0].listen_port = 52000;
    assert!(reconcile(&net, &d, |_| {}).await.is_err());
    assert_eq!(udp_ports(&net)["wlgx"], 51825);
}

/// The route to a peer whose tunnel packets are split between the boxes
/// has the MTU of the path until the programs that cut them instead are in
/// place, and again before they go; while one is put in place anew it
/// stays as it is.
#[tokio::test]
async fn the_route_loses_its_mtu_once_the_programs_cut() {
    let net = fresh();
    let mut d = at_port(51821, 4);
    let inner = d.wireguard[0].peers[0].set.inner;
    d.wireguard[0].route_mtu.insert(inner, 1440);
    run(&net, &d).await;
    let spec = &d.wireguard[0];
    let link = net.link(&spec.name).unwrap();
    let mut device = net.state().wireguard[&link.index].0.clone();
    assert_eq!(device.routes.get(&inner), Some(&Some(1440)));
    let mut route = |have: Option<u16>, how: Option<Bundling>| {
        device.routes.insert(inner, have);
        let how = how.map(|h| (inner, h)).into_iter().collect();
        let changes = wireguard_changes(spec, &link, &device, &how);
        changes.iter().find_map(|c| match c {
            Change::AddInnerRoute { address, mtu, .. } if *address == inner => Some(*mtu),
            _ => None,
        })
    };
    let (with, without) = (Some(1440), None);
    // Nothing to do, and the two ways of the change.
    assert_eq!(route(with, None), None);
    assert_eq!(route(without, None), Some(with));
    assert_eq!(route(with, Some(Bundling::Coming)), None);
    assert_eq!(route(with, Some(Bundling::Runs)), Some(without));
    assert_eq!(route(without, Some(Bundling::Runs)), None);
    assert_eq!(route(without, Some(Bundling::Coming)), None);
}

/// A server whose packets come from another port than its own (a NAT in
/// front of it): WireGuard sends there, and the reconcile leaves it so as
/// long as the session lives, also where the kernel moves it with every
/// packet. It sets the endpoint at once where that is wanted elsewhere,
/// where this process did not set it yet, and where the session died.
#[tokio::test]
async fn a_peer_that_roams_stays_where_it_is_while_its_session_lives() {
    use std::time::{Instant, SystemTime};
    let own: SocketAddr = "10.8.0.2:51823".parse().unwrap();
    let roamed: SocketAddr = "10.8.0.2:40001".parse().unwrap();
    let net = fresh();
    let d = encrypted(NETWORK);
    let endpoint = || {
        let devices = net.state().wireguard;
        let (device, _) = devices.values().next().unwrap();
        device.peer(&BUERO).unwrap().endpoint
    };
    run(&net, &d).await;
    assert_eq!(endpoint(), Some(own));

    // Under traffic every look finds it moved: nothing to do.
    net.wg_roam(BUERO, Some(roamed));
    assert!(run(&net, &d).await.is_empty());
    assert_eq!(endpoint(), Some(roamed));
    // Also with a wall clock that was set ahead of its handshakes since.
    net.wg_roam(BUERO, None);
    let long = 2 * WG_SESSION;
    net.change_wg_peer(&BUERO, |p| p.handshake = Some(SystemTime::now() - long));
    assert!(run(&net, &d).await.is_empty());
    // Set long ago, the session renewed since.
    net.change_wg_peer(&BUERO, |p| {
        p.handshake = Some(SystemTime::now());
        p.endpoint_set = Some(EndpointSet {
            at: own,
            since: Instant::now().checked_sub(long).unwrap(),
            before: None,
        });
    });
    assert!(run(&net, &d).await.is_empty());
    assert_eq!(endpoint(), Some(roamed));

    // Dead: back to where it is wanted, once.
    net.change_wg_peer(&BUERO, |p| p.handshake = Some(SystemTime::now() - long));
    let changes = run(&net, &d).await;
    assert!(
        matches!(changes.as_slice(), [Change::SetWgPeers { upsert, .. }] if upsert.len() == 1),
        "{changes:#?}"
    );
    assert_eq!(endpoint(), Some(own));
    assert!(run(&net, &d).await.is_empty());

    // Another address in the configuration counts at once, in a live
    // session too, and settles under traffic.
    net.wg_roam(BUERO, Some(roamed));
    assert!(run(&net, &d).await.is_empty());
    let moved = encrypted(&NETWORK.replacen("10.8.0.2", "10.8.0.22", 1));
    let changes = run(&net, &moved).await;
    assert!(
        changes
            .iter()
            .any(|c| matches!(c, Change::SetWgPeers { upsert, .. }
                if upsert[0].set.endpoint == Some("10.8.0.22:51823".parse().unwrap()))),
        "{changes:#?}"
    );
    assert!(run(&net, &moved).await.is_empty());

    // A process that starts does not know where it was set to: once.
    net.change_wg_peer(&BUERO, |p| p.endpoint_set = None);
    assert_eq!(run(&net, &moved).await.len(), 1);
    assert!(run(&net, &moved).await.is_empty());
    // One without an endpoint gets it.
    net.wg_roam(BUERO, None);
    net.change_wg_peer(&BUERO, |p| p.endpoint = None);
    assert_eq!(run(&net, &moved).await.len(), 1);
    assert_eq!(endpoint(), Some("10.8.0.22:51823".parse().unwrap()));
}

/// A server that moves says so a moment before its WireGuard device does:
/// a packet it still sends from the old place draws the peer back there,
/// where nothing is a moment later. It is set once more then; a peer whose
/// packets come from there for good stays.
#[tokio::test]
async fn a_peer_drawn_back_to_where_it_was_is_set_once_more() {
    let old: SocketAddr = "10.8.0.2:51823".parse().unwrap();
    let new: SocketAddr = "10.8.0.22:51823".parse().unwrap();
    let net = fresh();
    let endpoint = || {
        let devices = net.state().wireguard;
        let (device, _) = devices.values().next().unwrap();
        device.peer(&BUERO).unwrap().endpoint
    };
    run(&net, &encrypted(NETWORK)).await;
    assert_eq!(endpoint(), Some(old));
    let moved = encrypted(&NETWORK.replacen("10.8.0.2", "10.8.0.22", 1));
    net.wg_roam(BUERO, Some(old));
    run(&net, &moved).await;
    // The server still sends from there.
    assert!(run(&net, &moved).await.is_empty());
    assert_eq!(endpoint(), Some(old));
    let later = || {
        net.change_wg_peer(&BUERO, |p| {
            let set = p.endpoint_set.as_mut().unwrap();
            set.since = set.since.checked_sub(WG_MOVING).unwrap();
        });
    };
    later();
    // It moved.
    net.wg_roam(BUERO, None);
    let changes = run(&net, &moved).await;
    assert!(
        matches!(changes.as_slice(), [Change::SetWgPeers { upsert, .. }] if upsert.len() == 1),
        "{changes:#?}"
    );
    assert_eq!(endpoint(), Some(new));

    // Its packets come from there all the same (a NAT in front of it):
    // left so, under traffic the kernel would move it with every packet.
    net.wg_roam(BUERO, Some(old));
    later();
    assert!(run(&net, &moved).await.is_empty());
    assert_eq!(endpoint(), Some(old));
}

/// heim with haus3 as its client behind NAT (`runtime`), and a box whose
/// uplink eth0 is up, with an address.
async fn server_with_client(runtime: &Runtime) -> (FakeNet, Desired) {
    let server = derive(&config_from(&with_client(), "heim"), runtime);
    assert_eq!(server.learn.rules.len(), 1);
    let net = fresh();
    let eth0 = net.link("eth0").unwrap().index;
    let up = LinkUpdate {
        up: Some(true),
        ..LinkUpdate::default()
    };
    net.update_link(eth0, &up).await.unwrap();
    net.add_ipv4("eth0");
    (net, server)
}

#[tokio::test]
async fn the_rules_of_an_older_version_go_once_the_programs_do_it() {
    use crate::sys::tc::TcOps as _;
    // As 1.1.x left it: the tunnel there, learning and the source port in
    // the table ip wanderlan (with the exceptions of connection tracking).
    let tracked = Runtime {
        conntrack: true,
        ..Runtime::default()
    };
    let (net, server) = server_with_client(&tracked).await;
    run(&net, &server).await;
    for (name, direction) in [
        ("eth0", Direction::Ingress),
        ("vx-haus3", Direction::Egress),
    ] {
        let index = net.link(name).unwrap().index;
        net.del_hook(index, direction).await.unwrap();
    }
    net.add_old_learn(&server.learn);
    let changes = run(&net, &server).await;
    let at = |want: &dyn Fn(&Change) -> bool| changes.iter().position(want).unwrap();
    let learns = at(
        &|c| matches!(c, Change::SetHook { dev, spec, .. } if dev == "eth0" && spec.learn.is_some()),
    );
    let held = at(
        &|c| matches!(c, Change::SetHook { dev, spec, .. } if dev == "vx-haus3" && spec.nat.is_some()),
    );
    let table = at(&|c| matches!(c, Change::SetLearn { .. }));
    assert!(learns < table && held < table, "{changes:#?}");
    // Only the exceptions are left.
    let left = net.state().learn.unwrap();
    assert!(left.holds(&server.learn), "{left:?}");
    assert_eq!(left.table.notrack, [51822].into());
    assert!(run(&net, &server).await.is_empty());
    // Nothing to track: only the shield is left, also of what 1.1.x left.
    let (net, server) = server_with_client(&Runtime::default()).await;
    run(&net, &server).await;
    net.add_old_learn(&server.learn);
    assert_eq!(
        run(&net, &server).await,
        [Change::SetLearn {
            table: server.learn.exceptions()
        }]
    );
    assert!(server.learn.exceptions().notrack.is_empty());
}

#[tokio::test]
async fn a_restart_loads_the_programs_that_learn_anew() {
    // A new daemon has a new map: the programs that learn into that of the
    // daemon before are replaced; the others stay.
    let (net, server) = server_with_client(&Runtime::default()).await;
    run(&net, &server).await;
    assert!(
        net.hook("vx-haus3", Direction::Egress)
            .is_some_and(|h| h.nat.is_some())
    );
    net.restart();
    let changes = run(&net, &server).await;
    // (Those of the tunnels too: they measure into the maps of the pacer.)
    let learns = |c: &Change| matches!(c, Change::SetHook { dev, spec, old: Some(_), .. } if dev == "eth0" && spec.learn.is_some());
    let measures = |c: &Change| matches!(c, Change::SetHook { dev, spec, old: Some(_), .. } if is_tunnel_name(dev) && spec.pacer);
    assert!(
        changes.iter().filter(|c| learns(c)).count() == 1
            && changes.iter().all(|c| learns(c) || measures(c)),
        "{changes:#?}"
    );
    assert!(run(&net, &server).await.is_empty());
    // One that limits the broadcasts too: its drops count into the map of
    // the daemon, which warns of them.
    let mut limited = server.clone();
    limited.tunnels[0].storm = crate::sys::storm::StormLimits::of(
        crate::config::Storm::Limit(50),
        &std::collections::BTreeMap::new(),
    );
    run(&net, &limited).await;
    net.restart();
    let changes = run(&net, &limited).await;
    let tunnel = &limited.tunnels[0].name;
    let anew = |c: &Change| matches!(c, Change::SetHook { dev, spec, old: Some(_), .. } if dev == tunnel && spec.storm.is_some());
    assert!(
        changes.iter().any(anew) && changes.iter().all(|c| learns(c) || measures(c)),
        "the learning on eth0 and the tunnels: {changes:#?}"
    );
    assert!(run(&net, &limited).await.is_empty());
    // The cleanup of another process removes the qdisc of the uplink too.
    net.restart();
    teardown(&net, |_| {}).await.unwrap();
    assert_eq!(net.tc("eth0"), IfTc::default());
}

#[tokio::test]
async fn a_classic_ingress_qdisc_keeps_the_programs_off() {
    // On an uplink: no learning there, the rest runs.
    let (net, server) = server_with_client(&Runtime::default()).await;
    net.add_ingress_qdisc("eth0");
    run(&net, &server).await;
    let eth0 = net.tc("eth0");
    assert!(
        eth0.ingress_qdisc && !eth0.clsact && eth0.hooks.is_empty(),
        "{eth0:?}"
    );
    assert!(net.link("vx-haus3").is_some(), "the rest is there");
    assert!(run(&net, &server).await.is_empty());
    // On a trunk port with VLAN mappings: an error that says why.
    let net = fresh();
    net.add_ingress_qdisc("ens19");
    let err = reconcile(&net, &desired("haus3"), |_| {})
        .await
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("but a classic ingress qdisc is on it (no clsact qdisc can be added)"),
        "{err}"
    );
}

#[tokio::test]
async fn an_uplink_that_goes_away_meanwhile_stops_nothing() {
    let (net, server) = server_with_client(&Runtime::default()).await;
    net.vanish_at_clsact("eth0");
    run(&net, &server).await;
    assert!(net.link("eth0").is_none());
    assert!(net.link("vx-haus3").is_some(), "the rest is there");
    assert!(run(&net, &server).await.is_empty());
}

#[tokio::test]
async fn a_filter_of_someone_else_on_an_uplink_is_left_alone() {
    let (net, server) = server_with_client(&Runtime::default()).await;
    net.add_foreign_at_slot("eth0", Direction::Ingress);
    run(&net, &server).await;
    assert!(net.hook("eth0", Direction::Ingress).is_none());
    assert!(net.tc("eth0").taken.contains(&Direction::Ingress));
    assert!(net.link("vx-haus3").is_some(), "the rest is there");
    assert!(run(&net, &server).await.is_empty());
    teardown(&net, |_| {}).await.unwrap();
    assert!(net.tc("eth0").clsact, "the qdisc of the other filter stays");
}

/// The example network with haus2 a client of heim (only clients break
/// out) and the given breakouts.
fn with_breakout(breakout: &str) -> String {
    NETWORK.replace(
        "vlans = \"20,30\"               # haus2 only takes part in VLANs 20 and 30",
        &format!("vlans = \"20,30\"\nuplink = \"heim\"\nbreakout = {breakout}"),
    )
}

/// haus2 breaks out VLAN 20 by its default route and VLAN 30 out of eth1.
fn breakout_runtime() -> Runtime {
    use crate::sys::breakout::{Uplink, Uplinks};
    let uplink = |last: u8| Uplink {
        up: true,
        v4: vec![Ipv4Addr::new(192, 0, 2, last)],
        default4: Some(Some(Ipv4Addr::new(192, 0, 2, 1))),
        ..Uplink::default()
    };
    Runtime {
        sysctl_writable: true,
        uplinks: Uplinks {
            by_name: [("eth0".into(), uplink(2)), ("eth1".into(), uplink(3))].into(),
            auto4: Some("eth0".into()),
            auto6: None,
        },
        ..Runtime::default()
    }
}

/// The VLANs the program of the trunk port of haus2 sends to a router.
fn diverted(net: &FakeNet) -> Vec<u16> {
    net.hook("ens19", Direction::Ingress)
        .map(|h| h.breakout.divert.iter().map(|d| d.vlan.vid).collect())
        .unwrap_or_default()
}

/// The VLANs a change puts the program of the trunk port of haus2 in place
/// for (`None`: another change).
fn diverts(change: &Change) -> Option<Vec<u16>> {
    match change {
        Change::SetHook { dev, spec, .. }
            if dev == "ens19" && spec.direction == Direction::Ingress =>
        {
            Some(spec.breakout.divert.iter().map(|d| d.vlan.vid).collect())
        }
        Change::DelHook {
            dev,
            direction: Direction::Ingress,
            ..
        } if dev == "ens19" => Some(Vec::new()),
        _ => None,
    }
}

/// Reconciles and returns the changes in the order they were made.
async fn logged(net: &FakeNet, d: &Desired) -> Vec<Change> {
    let mut log = Vec::new();
    reconcile(net, d, |c| log.push(c.clone()))
        .await
        .expect("reconcile");
    log
}

#[tokio::test]
async fn a_breakout_gets_frames_only_once_its_router_can_route_them() {
    let net = fresh();
    let runtime = breakout_runtime();
    let d = derive(
        &config_from(&with_breakout("{ 20 = {} }"), "haus2"),
        &runtime,
    );
    let log = logged(&net, &d).await;
    assert_eq!(diverted(&net), [20]);
    let set = log
        .iter()
        .position(|c| matches!(c, Change::SetBreakout { specs } if specs.len() == 1))
        .unwrap();
    let divert = log
        .iter()
        .position(|c| diverts(c) == Some(vec![20]))
        .unwrap();
    assert!(set < divert, "the router in place first: {log:?}");
    // Nothing for the router enters the tunnel, nothing of it either; its
    // port gets only what is for it, from the trunk port.
    let index = |name: &str| net.link(name).unwrap().index;
    let tunnel = net.hook("vx-heim", Direction::Egress).unwrap().breakout;
    assert_eq!(tunnel.router_macs, [crate::breakout::mac(0, 20)]);
    assert_eq!(tunnel.from_ports, [index("wlbp20")]);
    let to_port = net
        .hook("wlbp20", Direction::Egress)
        .unwrap()
        .breakout
        .to_port;
    assert_eq!(to_port.map(|t| t.trunks), Some(vec![index("ens19")]));

    // A second VLAN: its router in place first, then its frames; those of
    // VLAN 20 go to its router all along.
    let d = derive(
        &config_from(&with_breakout("{ 20 = {}, 30 = {} }"), "haus2"),
        &runtime,
    );
    let log = logged(&net, &d).await;
    assert_eq!(diverted(&net), [20, 30]);
    let set = log
        .iter()
        .position(|c| matches!(c, Change::SetBreakout { specs } if specs.len() == 2))
        .unwrap();
    let divert = log
        .iter()
        .position(|c| diverts(c) == Some(vec![20, 30]))
        .unwrap();
    assert!(set < divert, "{log:?}");
    assert!(
        log.iter().filter_map(diverts).all(|v| v.contains(&20)),
        "{log:?}"
    );
    assert!(run(&net, &d).await.is_empty(), "nothing left to do");
}

/// What comes to a box beside a breakout that stands (the veths of the lane
/// relay after a start, those of a container, IPv6 at the uplink, a port
/// forward) takes the frames of its devices to the tunnel in no round.
#[tokio::test]
async fn a_breakout_that_stands_keeps_its_frames_whatever_comes_beside_it() {
    use crate::sys::breakout::Uplink;
    let net = fresh();
    let mut runtime = breakout_runtime();
    let cfg = config_from(&with_breakout("{ 20 = {}, 30 = {} }"), "haus2");
    run(&net, &derive(&cfg, &runtime)).await;
    assert_eq!(diverted(&net), [20, 30]);
    let stands = |log: &[Change]| log.iter().filter_map(diverts).all(|v| v == [20, 30]);
    // IPv6 comes to the uplink: the breakout has more to put in place, and
    // the frames of IPv4 go on.
    let eth0 = runtime.uplinks.by_name.get_mut("eth0").unwrap();
    eth0.v6 = vec!["2001:db8::2".parse().unwrap()];
    eth0.default6 = Some(Some("fe80::1".parse().unwrap()));
    runtime.uplinks.auto6 = Some("eth0".into());
    let d = derive(&cfg, &runtime);
    assert!(d.breakout[0].v6.is_ok());
    let log = logged(&net, &d).await;
    let set = |log: &[Change]| log.iter().any(|c| matches!(c, Change::SetBreakout { .. }));
    assert!(set(&log) && stands(&log), "{log:?}");
    assert!(run(&net, &d).await.is_empty(), "nothing left to do");
    // Interfaces that take router advertisements, as the kernel makes them.
    let came = |runtime: &mut Runtime, dev: &str| {
        let path = format!("ipv6/conf/{dev}/accept_ra");
        runtime.uplinks.by_name.insert(
            dev.into(),
            Uplink {
                up: true,
                admin_up: true,
                ..Uplink::default()
            },
        );
        net.set_sysctl(&path, "1");
        // (What the daemon reads: not those it leaves alone.)
        if crate::desired::breakout_sysctl_paths([], &runtime.uplinks).contains(&path) {
            runtime.sysctls.insert(path, "1".into());
        }
    };
    // The veths of the lane relay and its like are its own.
    for dev in ["wlr0", "wlr63", "wlsum", "wlsumb", "wlrest", "wlrestb"] {
        came(&mut runtime, dev);
    }
    assert!(run(&net, &derive(&cfg, &runtime)).await.is_empty());
    // One of a container gets its accept_ra beside the breakout.
    came(&mut runtime, "veth1a2b3c");
    let log = logged(&net, &derive(&cfg, &runtime)).await;
    assert!(set(&log) && stands(&log), "{log:?}");
    assert_eq!(
        net.sysctl("ipv6/conf/veth1a2b3c/accept_ra").as_deref(),
        Some("2")
    );
    // A port forward with NAT reflection.
    use crate::forward::{Forward, PortRange, Proto};
    let mut d = derive(&cfg, &runtime);
    d.breakout[0].forwards = vec![Forward::new(
        20,
        Proto::Tcp,
        PortRange::single(443),
        "10.20.0.5".parse().unwrap(),
    )];
    let log = logged(&net, &d).await;
    assert!(set(&log) && stands(&log), "{log:?}");
}

#[tokio::test]
async fn a_breakout_that_goes_gets_no_frames_before_its_router_goes() {
    let net = fresh();
    let runtime = breakout_runtime();
    let both = derive(
        &config_from(&with_breakout("{ 20 = {}, 30 = {} }"), "haus2"),
        &runtime,
    );
    run(&net, &both).await;
    assert_eq!(diverted(&net), [20, 30]);
    let mac30 = crate::breakout::mac(0, 30);
    let d = derive(
        &config_from(&with_breakout("{ 20 = {} }"), "haus2"),
        &runtime,
    );
    let log = logged(&net, &d).await;
    let at = |what: &dyn Fn(&Change) -> bool| log.iter().position(what).unwrap();
    // The trunk port stops sending frames there, then its routes go, then
    // its pair; the tunnel drops frames for it until its port is gone.
    let retreat = at(&|c| diverts(c) == Some(vec![20]));
    let set = at(&|c| matches!(c, Change::SetBreakout { specs } if specs.len() == 1));
    let pair = at(&|c| matches!(c, Change::DeleteLink { name, .. } if name == "wlbo30"));
    assert!(retreat < set && set < pair, "{log:?}");
    assert!(
        !log[..pair]
            .iter()
            .any(|c| matches!(c, Change::SetHook { dev, spec, .. }
            if dev == "vx-heim" && !spec.breakout.router_macs.contains(&mac30))),
        "{log:?}"
    );
    assert_eq!(diverted(&net), [20]);
    assert!(net.link("wlbp30").is_none());
    assert_eq!(net.state().breakout, {
        let mut want = crate::sys::breakout::wanted(&d.breakout);
        want.sysctls = net.state().breakout.sysctls;
        want.changed = net.state().breakout.changed;
        want
    });
    assert!(run(&net, &d).await.is_empty(), "nothing left to do");
}

/// Reconciles, expecting an error: the changes made, in their order.
async fn failing(net: &FakeNet, d: &Desired) -> Vec<Change> {
    let mut log = Vec::new();
    let result = reconcile(net, d, |c| log.push(c.clone())).await;
    assert!(result.is_err(), "{log:?}");
    log
}

#[tokio::test]
async fn a_refused_program_of_a_new_breakout_keeps_its_router_from_being_set_up() {
    let net = fresh();
    let runtime = breakout_runtime();
    let one = derive(
        &config_from(&with_breakout("{ 20 = {} }"), "haus2"),
        &runtime,
    );
    run(&net, &one).await;
    let before = net.state().breakout;
    // What may reach the router of VLAN 30 cannot be put on its port.
    net.refuse_breakout_programs_on("wlbp30");
    let two = derive(
        &config_from(&with_breakout("{ 20 = {}, 30 = {} }"), "haus2"),
        &runtime,
    );
    // Its pair comes, the rest of it never: not in the round of the failure
    // (the next reconcile tries the program again before it), nor after.
    for _ in 0..2 {
        let log = failing(&net, &two).await;
        assert!(
            !log.iter().any(|c| matches!(c, Change::SetBreakout { .. })),
            "{log:?}"
        );
    }
    assert!(net.link("wlbo30").is_some());
    assert_eq!(diverted(&net), [20]);
    assert_eq!(net.state().breakout.nft, before.nft);
    assert!(!net.state().breakout.holds(&two.breakout[1], false));
}

#[tokio::test]
async fn a_refused_retreat_keeps_the_router_that_still_gets_frames() {
    let net = fresh();
    let runtime = breakout_runtime();
    let both = derive(
        &config_from(&with_breakout("{ 20 = {}, 30 = {} }"), "haus2"),
        &runtime,
    );
    run(&net, &both).await;
    // The program of the trunk port that would stop sending frames to the
    // router of VLAN 30 is refused: that router keeps all it routes with.
    net.refuse_breakout_programs_on("ens19");
    let one = derive(
        &config_from(&with_breakout("{ 20 = {} }"), "haus2"),
        &runtime,
    );
    let log = failing(&net, &one).await;
    assert!(
        log.iter().any(|c| diverts(c) == Some(vec![20])),
        "the retreat was tried: {log:?}"
    );
    assert!(
        !log.iter()
            .any(|c| matches!(c, Change::SetBreakout { .. } | Change::DeleteLink { .. })),
        "{log:?}"
    );
    assert_eq!(diverted(&net), [20, 30]);
    assert!(net.link("wlbp30").is_some());
    assert!(net.state().breakout.holds(&both.breakout[1], false));
}

#[tokio::test]
async fn the_breakout_of_1_1_x_goes_over_to_the_programs() {
    use crate::sys::tc::TcOps as _;
    let net = fresh();
    let d = derive(
        &config_from(&with_breakout("{ 20 = {} }"), "haus2"),
        &breakout_runtime(),
    );
    run(&net, &d).await;
    // As 1.1.x left it: no programs of the breakout, its table of the
    // bridge sent the frames to the router.
    for (name, direction) in [
        ("ens19", Direction::Ingress),
        ("ens19", Direction::Egress),
        ("vx-heim", Direction::Egress),
        ("wlbp20", Direction::Egress),
    ] {
        let index = net.link(name).unwrap().index;
        net.del_hook(index, direction).await.unwrap();
    }
    net.add_old_breakout(&d.breakout);
    assert_eq!(diverted(&net), Vec::<u16>::new());
    let log = logged(&net, &d).await;
    // The router is there: the program sends it the frames at once, before
    // the table of 1.1.x goes (with the new table, in one step).
    let divert = log
        .iter()
        .position(|c| diverts(c) == Some(vec![20]))
        .unwrap();
    let set = log
        .iter()
        .position(|c| matches!(c, Change::SetBreakout { .. }))
        .unwrap();
    assert!(divert < set, "{log:?}");
    let state = net.state().breakout;
    assert!(!state.old_bridge);
    assert_eq!(state.nft, crate::sys::breakout::wanted(&d.breakout).nft);
    assert!(net.hook("vx-heim", Direction::Egress).is_some());
    assert!(run(&net, &d).await.is_empty(), "nothing left to do");
}

#[tokio::test]
async fn a_breakout_builds_its_pair_and_goes_again() {
    let network = with_breakout("{ 20 = {}, 30 = { uplink = \"eth1\" } }");
    let net = fresh();
    net.add_physical("eth1");
    net.set_sysctl("ipv4/conf/eth1/forwarding", "0");
    let runtime = breakout_runtime();
    let d = derive(&config_from(&network, "haus2"), &runtime);
    assert_eq!(d.breakout.len(), 2);
    assert!(d.breakout[0].v6.is_err(), "no IPv6 uplink");
    // A server breaks out nothing: its devices have their gateway there.
    let server = network.replace("uplink = \"heim\"\n", "");
    assert!(
        derive(&config_from(&server, "haus2"), &runtime)
            .breakout
            .is_empty()
    );
    run(&net, &d).await;

    let br = net.link("br0").unwrap();
    let port = net.link("wlbp20").unwrap();
    assert_eq!(port.master, Some(br.index));
    assert_eq!(port.alias.as_deref(), Some(OWNER_ALIAS));
    assert_eq!(net.vlans("wlbp20"), [(20, VlanFlags::NATIVE)].into());
    assert!(net.link("wlbo20").unwrap().admin_up);
    let state = net.state().breakout;
    assert!(state.nft.is_some());
    // Two ways back (each from its uplink and from the box itself), one
    // way out of eth1.
    assert_eq!(state.rules.len(), 5, "{:?}", state.rules);
    assert_eq!(
        net.sysctl("ipv4/conf/eth1/forwarding").as_deref(),
        Some("1")
    );
    assert_eq!(
        net.sysctl("ipv4/conf/wlbo20/forwarding").as_deref(),
        Some("1")
    );
    assert!(run(&net, &d).await.is_empty(), "nothing left to do");

    // No breakout any more: no frame goes to a router, then the rest goes
    // (the pairs last), eth1 is as before.
    let plain = derive(&config_from(NETWORK, "haus2"), &runtime);
    let changes = run(&net, &plain).await;
    let at = |what: &dyn Fn(&Change) -> bool| changes.iter().position(what).unwrap();
    let diverts_gone = at(
        &|c| matches!(c, Change::DelHook { dev, direction: Direction::Ingress, .. } if dev == "ens19"),
    );
    let set = at(&|c| matches!(c, Change::SetBreakout { specs } if specs.is_empty()));
    let pair = at(&|c| matches!(c, Change::DeleteLink { name, .. } if name.starts_with("wlbo")));
    assert!(diverts_gone < set && set < pair, "{changes:?}");
    assert!(net.link("wlbo20").is_none() && net.link("wlbp30").is_none());
    assert!(net.state().breakout.is_empty());
    assert_eq!(
        net.sysctl("ipv4/conf/eth1/forwarding").as_deref(),
        Some("0")
    );

    // The teardown takes it all, the routers first (the trunk port still
    // sends frames to them until its program goes, after the tunnels), then
    // what they routed with; before all, the rules in Docker's chain.
    run(&net, &d).await;
    net.take_calls();
    teardown(&net, |_| {}).await.unwrap();
    let calls = net.take_calls();
    assert_eq!(calls[0], "delete_docker_accept");
    let first: Vec<&str> = calls.iter().skip(1).take(3).map(String::as_str).collect();
    assert_eq!(
        first,
        [
            "delete_link wlbo20",
            "delete_link wlbo30",
            "delete_breakout"
        ],
        "{calls:?}"
    );
    assert!(net.state().links.values().all(|l| !is_owned(l)));
    assert_eq!(
        net.sysctl("ipv4/conf/eth1/forwarding").as_deref(),
        Some("0")
    );
}

#[test]
fn an_uplink_the_rules_cannot_name_never_gets_into_them() {
    use crate::sys::breakout::{Egress, nft_script};
    // VLAN 20 out of `dev`, VLAN 30 by the default route; and the box has
    // an interface with that name. (No configuration gets one with other
    // characters than letters, digits and . - _ @ any more: set here behind
    // that check, which this does not rely on.)
    let with = |dev: &str| {
        let network = with_breakout("{ 20 = { uplink = 'eth1' }, 30 = {} }");
        let mut cfg = config_from(&network, "haus2");
        let mut uplinks = cfg
            .network
            .sites
            .iter_mut()
            .filter_map(|s| s.breakout.get_mut(&20));
        uplinks.next().unwrap().uplink = Some(dev.into());
        assert!(uplinks.next().is_none());
        let mut runtime = breakout_runtime();
        let line = runtime.uplinks.by_name["eth1"].clone();
        runtime.uplinks.by_name.insert(dev.into(), line);
        (cfg, runtime)
    };
    let dev = |egress: &Result<Egress, String>| -> Result<String, String> {
        egress
            .as_ref()
            .map(|e| e.dev().into())
            .map_err(Clone::clone)
    };
    // The name would end before its time, or stand for more interfaces.
    for name in ["wan\"#", "\"", "wan\\\"", "wan*", "wan\\*"] {
        let (cfg, mut runtime) = with(name);
        let d = derive(&cfg, &runtime);
        let why = dev(&d.breakout[0].v4).unwrap_err();
        assert!(why.contains("cannot name the uplink"), "{why}");
        // The other breakout of the box runs.
        assert_eq!(dev(&d.breakout[1].v4).as_deref(), Ok("eth0"));
        let script = nft_script(&d.breakout, false);
        assert!(!script.contains(&format!("\"{name}\"")), "{script}");
        // Nobody set it: the interface of the default route.
        runtime.uplinks.auto4 = Some(name.into());
        let d = derive(&cfg, &runtime);
        assert!(d.breakout.iter().all(|b| b.v4.is_err()), "{name}");
    }
    // Between the quotation marks every other character is only itself.
    for name in [
        "eth0.100", "büro+1", "-wan", "a*b", "wan;{", "$wan#", "wan\\",
    ] {
        let (cfg, runtime) = with(name);
        let d = derive(&cfg, &runtime);
        assert_eq!(dev(&d.breakout[0].v4).as_deref(), Ok(name));
        assert!(nft_script(&d.breakout, false).contains(&format!("oifname != \"{name}\" drop")));
    }
    // One that is only in the configuration was no rule before either.
    let (cfg, _) = with("wan\"#");
    let why = dev(&derive(&cfg, &breakout_runtime()).breakout[0].v4).unwrap_err();
    assert!(why.ends_with("does not exist"), "{why}");
}

#[test]
fn ipv6_forwarding_leaves_every_interface_its_router_advertisements() {
    let network = with_breakout("{ 20 = {} }");
    let mut runtime = breakout_runtime();
    // eth0 is the IPv6 uplink; wlan0 takes router advertisements too.
    let eth0 = runtime.uplinks.by_name.get_mut("eth0").unwrap();
    eth0.v6 = vec!["2001:db8::2".parse().unwrap()];
    eth0.default6 = Some(Some("fe80::1".parse().unwrap()));
    runtime.uplinks.auto6 = Some("eth0".into());
    for name in ["wlan0", "lo", "wl-ens20", "wlbo30"] {
        runtime.uplinks.by_name.insert(
            name.into(),
            crate::sys::breakout::Uplink {
                up: true,
                admin_up: true,
                ..Default::default()
            },
        );
    }
    // A container's interface, still down.
    runtime
        .uplinks
        .by_name
        .insert("veth1".into(), crate::sys::breakout::Uplink::default());
    // One set up whose carrier is still to come (a cable plugged in
    // later): its 2 is to be there before the carrier, when the kernel
    // asks for router advertisements.
    runtime.uplinks.by_name.insert(
        "usb0".into(),
        crate::sys::breakout::Uplink {
            admin_up: true,
            ..Default::default()
        },
    );
    let paths = crate::desired::breakout_sysctl_paths(["eth0"], &runtime.uplinks);
    let read = |dev: &str| paths.contains(&format!("ipv6/conf/{dev}/accept_ra"));
    assert!(
        read("wlan0") && read("eth0") && read("default") && read("usb0"),
        "{paths:?}"
    );
    assert!(
        !read("lo") && !read("wl-ens20") && !read("wlbo30") && !read("veth1"),
        "{paths:?}"
    );
    // What the daemon read: every one takes them (1); IPv6 forwarding off.
    runtime.sysctls = ["eth0", "wlan0", "ens19", "wlbo30", "default"]
        .iter()
        .map(|dev| (format!("ipv6/conf/{dev}/accept_ra"), "1".to_string()))
        .chain([("ipv6/conf/all/forwarding".to_string(), "0".to_string())])
        .collect();
    let cfg = config_from(&network, "haus2");
    let d = derive(&cfg, &runtime);
    let sysctls = &d.breakout[0].sysctls;
    let ra = |dev: &str| {
        sysctls
            .get(&format!("ipv6/conf/{dev}/accept_ra"))
            .map(String::as_str)
    };
    assert_eq!(
        (ra("eth0"), ra("wlan0")),
        (Some("2"), Some("2")),
        "{sysctls:?}"
    );
    // Not the trunk port, another router, the default of new interfaces.
    assert_eq!(ra("ens19"), None, "{sysctls:?}");
    assert_eq!(ra("wlbo30"), None, "{sysctls:?}");
    assert_eq!(ra("default"), None, "{sysctls:?}");
    // Where IPv6 forwarding was on before, 1 meant none: as it is.
    runtime
        .sysctls
        .insert("ipv6/conf/all/forwarding".into(), "1".into());
    let d = derive(&cfg, &runtime);
    assert_eq!(
        d.breakout[0]
            .sysctls
            .get("ipv6/conf/wlan0/accept_ra")
            .map(String::as_str),
        None
    );
}

#[test]
fn a_breakout_keeps_its_names_whatever_the_trunks_of_other_tunnels() {
    // haus2 breaks out through the tunnel to its server heim, on a trunk
    // of its own (ens21); haus3, its client, gets one that sorts before.
    let network = with_breakout("{ 20 = {} }").replace(
        "# uplink = \"heim\"             # would make haus3 a client of heim",
        "uplink = \"haus2\"",
    );
    let names = |local: &str| {
        let cfg = match load(&network, local).unwrap().loaded {
            Loaded::Configured(cfg) => cfg,
            Loaded::Unconfigured { .. } => panic!("configured"),
        };
        let d = derive(&cfg, &breakout_runtime());
        let b = &d.breakout[0];
        (b.router.clone(), b.id, b.mac)
    };
    let alone = names("self = \"haus2\"\ntrunk = \"ens19\"\n\n[tunnels.heim]\ntrunk = \"ens21\"\n");
    assert_eq!(alone.0, "wlbo20s1");
    let with_client = names(
        "self = \"haus2\"\ntrunk = \"ens19\"\n\n[tunnels.heim]\ntrunk = \"ens21\"\n[tunnels.haus3]\ntrunk = \"ens20\"\n",
    );
    assert_eq!(with_client, alone);
}

#[tokio::test]
async fn without_writable_sysctls_a_family_breaks_out_only_if_forwarding_is_on() {
    let network = with_breakout("{ 20 = {} }");
    let mut runtime = breakout_runtime();
    runtime.sysctl_writable = false;
    let cfg = config_from(&network, "haus2");
    let off = derive(&cfg, &runtime);
    assert!(
        off.breakout[0]
            .v4
            .as_ref()
            .is_err_and(|why| why.contains("net.ipv4.conf.eth0.forwarding")),
        "{:?}",
        off.breakout[0].v4
    );
    runtime.sysctls = [
        ("ipv4/conf/eth0/forwarding".to_string(), "1".to_string()),
        ("ipv4/conf/default/forwarding".to_string(), "1".to_string()),
    ]
    .into();
    let on = derive(&cfg, &runtime);
    assert!(on.breakout[0].v4.is_ok());
    // Strict source checks would drop what the devices send.
    let mut strict = runtime.clone();
    strict
        .sysctls
        .insert("ipv4/conf/all/rp_filter".into(), "1".into());
    assert!(
        derive(&cfg, &strict).breakout[0]
            .v4
            .as_ref()
            .is_err_and(|why| why.contains("rp_filter"))
    );
    // Nothing optional is set where nothing can be written.
    assert_eq!(
        on.breakout[0].sysctls.len(),
        2,
        "{:?}",
        on.breakout[0].sysctls
    );
}

/// Docker loads `br_netfilter` while a breakout runs: from the next
/// reconcile on the frames of its router have their tag before the bridge
/// sees them, without another change; without it that goes again.
#[tokio::test]
async fn the_tag_of_a_router_follows_the_bridge_netfilter() {
    let net = fresh();
    let d = derive(
        &config_from(&with_breakout("{ 20 = {} }"), "haus2"),
        &breakout_runtime(),
    );
    logged(&net, &d).await;
    let tag = || {
        net.hook("wlbp20", Direction::Ingress)
            .and_then(|h| h.breakout.tag)
    };
    assert_eq!(tag(), None);
    for (on, want) in [(true, Some(20)), (false, None)] {
        net.set_bridge_netfilter(on);
        let log = logged(&net, &d).await;
        assert_eq!(tag(), want);
        assert!(
            log.iter().all(|c| matches!(
                c,
                Change::SetHook { dev, .. } | Change::DelHook { dev, .. } if dev == "wlbp20"
            )),
            "{log:?}"
        );
        assert!(logged(&net, &d).await.is_empty(), "nothing left to do");
    }
}

/// The same for the frames of the box itself in a VLAN, without any
/// breakout: at the port of its box interface, once that is there.
#[tokio::test]
async fn the_tag_of_a_box_interface_follows_the_bridge_netfilter() {
    let net = fresh();
    let local = "self = \"heim\"\ntrunk = \"ens19\"\n[interfaces.20]\n";
    let Loaded::Configured(config) = load(NETWORK, local).unwrap().loaded else {
        panic!("configured")
    };
    let d = derive(&config, &Runtime::default());
    let port = d.boxes.interfaces[0].port.clone();
    let tag = || {
        net.hook(&port, Direction::Ingress)
            .and_then(|h| h.breakout.tag)
    };
    net.set_bridge_netfilter(true);
    logged(&net, &d).await;
    assert_eq!(tag(), None, "the interface is not there yet");
    let bridge = net.link(&d.boxes.interfaces[0].bridge).unwrap().index;
    net.insert_link(LinkState {
        name: port.clone(),
        alias: Some(OWNER_ALIAS.into()),
        master: Some(bridge),
        ..net.link("ens19").unwrap()
    });
    for (on, want) in [(true, Some(20)), (false, None), (true, Some(20))] {
        net.set_bridge_netfilter(on);
        let log = logged(&net, &d).await;
        assert_eq!(tag(), want);
        assert!(
            log.iter().all(|c| matches!(
                c,
                Change::AddClsact { dev }
                    | Change::DelClsact { dev }
                    | Change::SetHook { dev, .. }
                    | Change::DelHook { dev, .. } if *dev == port
            )),
            "{log:?}"
        );
        assert!(logged(&net, &d).await.is_empty(), "nothing left to do");
    }
}

/// And for the fragments of the devices without a VLAN tag, without any
/// breakout or box interface: at the trunk port with an untagged VLAN.
#[tokio::test]
async fn the_tag_of_untagged_fragments_follows_the_bridge_netfilter() {
    let net = fresh();
    let local = "self = \"haus3\"\ntrunk = \"ens19\"\n";
    let Loaded::Configured(config) = load(NETWORK, local).unwrap().loaded else {
        panic!("configured")
    };
    let d = derive(&config, &Runtime::default());
    logged(&net, &d).await;
    let tag = || {
        net.hook("ens19", Direction::Ingress)
            .and_then(|h| h.tag_fragments)
    };
    assert_eq!(tag(), None);
    for (on, want) in [(true, Some(20)), (false, None)] {
        net.set_bridge_netfilter(on);
        let log = logged(&net, &d).await;
        assert_eq!(tag(), want);
        assert!(
            log.iter()
                .all(|c| matches!(c, Change::SetHook { dev, .. } if dev == "ens19")),
            "{log:?}"
        );
        assert!(logged(&net, &d).await.is_empty(), "nothing left to do");
    }
}

/// The answers of a strict breakout come in with its mark: the source
/// checks of the uplink and the router go by it, or the VLAN stays in the
/// tunnel.
#[tokio::test]
async fn a_strict_breakout_checks_sources_by_mark() {
    let keys = ["eth0", "wlbo20"].map(|dev| format!("ipv4/conf/{dev}/src_valid_mark"));
    let fast = config_from(&with_breakout("{ 20 = {} }"), "haus2");
    let strict = config_from(
        &with_breakout(
            "{ 20 = { check = \"firewall\", check_mode = \"strict\", check_gateway = \"10.20.0.1\" } }",
        ),
        "haus2",
    );
    let mut runtime = breakout_runtime();
    let paths = crate::desired::breakout_sysctl_paths(["eth0"], &runtime.uplinks);
    assert!(paths.contains(&keys[0]), "{paths:?}");
    let set = |cfg: &Config, runtime: &Runtime| {
        let b = &derive(cfg, runtime).breakout[0];
        assert!(b.v4.is_ok(), "{:?}", b.v4);
        keys.clone().map(|key| b.sysctls.get(&key).cloned())
    };
    let one = Some("1".to_string());
    assert_eq!(set(&fast, &runtime), [None, None]);
    assert_eq!(set(&strict, &runtime), [one.clone(), one]);
    // Nothing can be written: only what is there already serves.
    runtime.sysctl_writable = false;
    runtime.sysctls = [
        ("ipv4/conf/eth0/forwarding".to_string(), "1".to_string()),
        ("ipv4/conf/default/forwarding".to_string(), "1".to_string()),
    ]
    .into();
    assert_eq!(set(&strict, &runtime), [None, None]);
    runtime
        .sysctls
        .insert("ipv4/conf/all/rp_filter".into(), "2".into());
    assert_eq!(set(&fast, &runtime), [None, None]);
    let with = |devs: &[&str]| {
        let mut runtime = runtime.clone();
        for dev in devs {
            runtime
                .sysctls
                .insert(format!("ipv4/conf/{dev}/src_valid_mark"), "1".into());
        }
        runtime
    };
    for devs in [&[][..], &["eth0"], &["default"]] {
        let kept = derive(&strict, &with(devs));
        assert!(
            kept.breakout[0]
                .v4
                .as_ref()
                .is_err_and(|why| why.contains("net.ipv4.conf.eth0.src_valid_mark")),
            "{devs:?}: {:?}",
            kept.breakout[0].v4
        );
    }
    for devs in [&["all"][..], &["eth0", "default"]] {
        assert_eq!(set(&strict, &with(devs)), [None, None], "{devs:?}");
    }
}

/// The desired state of heim with every tunnel shaped to `rate` (bit/s),
/// and a program on the egress of vx-buero (it splits packets).
fn shaped(rate: Option<u64>) -> Desired {
    let mut d = desired("heim");
    for t in &mut d.tunnels {
        t.shape = rate;
    }
    d.frag.insert("vx-buero".into(), 1446);
    d
}

/// The rate (bytes/s) of wanderlan's cake on a link.
fn cake(net: &FakeNet, name: &str) -> Option<u64> {
    net.root(name)
        .filter(|r| r.owner() == crate::sys::shape::Owner::Cake)
        .and_then(|r| r.rate)
}

#[tokio::test]
async fn the_tunnels_get_a_shaper_and_lose_it_again() {
    let net = fresh();
    let mut d = shaped(Some(100_000_000));
    run(&net, &d).await;
    for t in &d.tunnels {
        assert_eq!(cake(&net, &t.name), Some(12_500_000), "{}", t.name);
    }
    let program = net.hook("vx-buero", Direction::Egress);
    assert!(program.is_some());
    assert!(run(&net, &d).await.is_empty(), "in place: nothing to do");
    // Another rate: changed in place; the program and its qdisc stay.
    d.tunnels
        .iter_mut()
        .find(|t| t.name == "vx-buero")
        .unwrap()
        .shape = Some(200_000_000);
    assert_eq!(
        run(&net, &d).await,
        vec![Change::SetShaper {
            dev: "vx-buero".into(),
            rate: 200_000_000,
            diffserv4: false,
            overhead: 54,
        }]
    );
    assert_eq!(cake(&net, "vx-buero"), Some(25_000_000));
    assert_eq!(net.hook("vx-buero", Direction::Egress), program);
    // The overhead of its family, also where it went missing (put in place
    // while the links could not be read).
    assert_eq!(net.root("vx-buero").unwrap().overhead, Some(54));
    net.set_root_overhead("vx-buero", 0);
    assert_eq!(
        run(&net, &d).await,
        vec![Change::SetShaper {
            dev: "vx-buero".into(),
            rate: 200_000_000,
            diffserv4: false,
            overhead: 54,
        }]
    );
    assert_eq!(net.root("vx-buero").unwrap().overhead, Some(54));
    // VLANs with a class: four tins (changed in place) and the priority of
    // every frame in the program; without, one tin again.
    fn vx(d: &mut Desired) -> &mut crate::desired::TunnelSpec {
        d.tunnels.iter_mut().find(|t| t.name == "vx-buero").unwrap()
    }
    vx(&mut d).priority = vec![(20, crate::config::Priority::Voice)];
    let changes = run(&net, &d).await;
    assert!(
        changes.contains(&Change::SetShaper {
            dev: "vx-buero".into(),
            rate: 200_000_000,
            diffserv4: true,
            overhead: 54,
        }),
        "{changes:?}"
    );
    assert_eq!(
        net.root("vx-buero").unwrap().diffserv,
        Some(crate::sys::shape::CAKE_DIFFSERV_DIFFSERV4)
    );
    let with_classes = net.hook("vx-buero", Direction::Egress).unwrap();
    assert_eq!(with_classes.prio, [(20, crate::config::Priority::Voice)]);
    assert!(run(&net, &d).await.is_empty(), "in place: nothing to do");
    vx(&mut d).priority.clear();
    run(&net, &d).await;
    assert_eq!(
        net.root("vx-buero").unwrap().diffserv,
        Some(crate::sys::shape::CAKE_DIFFSERV_BESTEFFORT)
    );
    assert_eq!(net.hook("vx-buero", Direction::Egress), program);
    // Off: the shapers go, the program and its qdisc stay.
    let changes = run(&net, &shaped(None)).await;
    assert_eq!(
        changes,
        d.tunnels
            .iter()
            .map(|t| Change::DelShaper {
                dev: t.name.clone()
            })
            .collect::<Vec<_>>()
    );
    assert!(net.state().roots.is_empty());
    assert!(net.tc("vx-buero").clsact);
    assert_eq!(net.hook("vx-buero", Direction::Egress), program);
    // A tunnel that goes takes its shaper along.
    run(&net, &d).await;
    assert!(teardown(&net, |_| {}).await.is_ok());
    assert!(net.state().roots.is_empty());
}

#[tokio::test]
async fn a_root_qdisc_of_someone_else_is_left_alone() {
    let net = fresh();
    run(&net, &shaped(None)).await;
    net.add_foreign_root("vx-buero", "fq_codel", 0x1_0000);
    // A cake of someone else is someone else's too (another handle).
    net.add_foreign_root("vx-haus2", "cake", 0x8001_0000);
    let d = shaped(Some(100_000_000));
    let changes = run(&net, &d).await;
    assert_eq!(
        changes,
        vec![Change::SetShaper {
            dev: "vx-haus3".into(),
            rate: 100_000_000,
            diffserv4: false,
            overhead: 54,
        }]
    );
    assert_eq!(net.root("vx-buero").unwrap().kind, "fq_codel");
    assert_eq!(net.root("vx-haus2").unwrap().handle, 0x8001_0000);
    let actual = Actual::observe(&net).await.unwrap();
    let left = shape::left_out(&d, &actual);
    assert_eq!(left.len(), 2, "{left:?}");
    assert!(
        left[0].starts_with("vx-buero: a root qdisc of someone else is on it (fq_codel 1:)"),
        "{left:?}"
    );
    // Off: only ours goes.
    assert_eq!(
        run(&net, &shaped(None)).await,
        vec![Change::DelShaper {
            dev: "vx-haus3".into()
        }]
    );
    assert_eq!(net.root("vx-buero").unwrap().kind, "fq_codel");
    assert_eq!(net.root("vx-haus2").unwrap().handle, 0x8001_0000);
}

#[tokio::test]
async fn without_cake_the_tunnels_run_unshaped() {
    let net = fresh();
    net.without_cake();
    let d = shaped(Some(100_000_000));
    // Tried, then left out: no error.
    run(&net, &d).await;
    assert!(net.state().roots.is_empty());
    assert!(net.link("vx-buero").unwrap().admin_up);
    net.take_calls();
    assert!(run(&net, &d).await.is_empty());
    assert!(net.take_calls().is_empty(), "not tried again");
    let left = shape::left_out(&d, &Actual::observe(&net).await.unwrap());
    assert_eq!(
        left,
        ["The tunnels are not shaped: no cake (the setting shape has no effect)"]
    );
    assert!(
        Change::SetShaper {
            dev: "vx-buero".into(),
            rate: 1_500_000_000,
            diffserv4: false,
            overhead: 54,
        }
        .to_string()
        .contains("Shaping vx-buero to 1.5gbit")
    );
}

/// The root qdisc of a tunnel, wanted against the one there: one of
/// someone else stays; one of wanderlan's takes the place of the other in
/// one change (none is removed first) or is changed in place; one whose
/// module the kernel lacks is not put in place, and the other of
/// wanderlan's goes as where none is wanted.
#[test]
fn the_root_qdisc_of_a_tunnel_is_decided_by_its_owner() {
    use crate::sys::shape::{
        CAKE_DIFFSERV_BESTEFFORT, CAKE_HANDLE, FQ_HANDLE, FqOptions, QdiscCounts, RootQdisc,
        ShapeState,
    };
    use shape::{Root, root_change};
    let root = |kind: &str, handle, rate, fq| RootQdisc {
        kind: kind.into(),
        handle,
        rate,
        overhead: Some(54),
        diffserv: rate.map(|_| CAKE_DIFFSERV_BESTEFFORT),
        fq,
        counts: QdiscCounts::default(),
    };
    // The cake there shapes to 100 Mbit/s, the fq there has `paced`.
    let (rate, faster) = (100_000_000, 200_000_000);
    let paced = FqOptions::default();
    let more = FqOptions {
        flow_limit: 3_000,
        ..paced
    };
    let cake = root("cake", CAKE_HANDLE, Some(12_500_000), None);
    let fq = root("fq", FQ_HANDLE, None, Some(paced));
    let foreign = root("fq", 0x1_0000, None, Some(paced));
    let shaped = |rate| Root::Cake {
        rate,
        diffserv4: false,
        overhead: 54,
    };
    let set_shaper = |rate| {
        Some(Change::SetShaper {
            dev: "vx-a".into(),
            rate,
            diffserv4: false,
            overhead: 54,
        })
    };
    let set_fq = |options| {
        Some(Change::SetFq {
            dev: "vx-a".into(),
            options,
        })
    };
    let del_shaper = Some(Change::DelShaper { dev: "vx-a".into() });
    let del_fq = Some(Change::DelFq { dev: "vx-a".into() });
    let all = ShapeState::default();
    let no_cake = ShapeState {
        unavailable: Some("no cake".into()),
        ..ShapeState::default()
    };
    let no_fq = ShapeState {
        fq_unavailable: Some("no fq".into()),
        ..ShapeState::default()
    };
    let cases = [
        (Root::Default, None, &all, None),
        (Root::Default, Some(&cake), &all, del_shaper.clone()),
        (Root::Default, Some(&fq), &all, del_fq.clone()),
        (Root::Default, Some(&foreign), &all, None),
        (shaped(rate), None, &all, set_shaper(rate)),
        (shaped(rate), Some(&cake), &all, None),
        (shaped(faster), Some(&cake), &all, set_shaper(faster)),
        (shaped(rate), Some(&fq), &all, set_shaper(rate)),
        (shaped(rate), Some(&foreign), &all, None),
        (shaped(rate), None, &no_cake, None),
        (shaped(rate), Some(&fq), &no_cake, del_fq.clone()),
        (shaped(faster), Some(&cake), &no_fq, set_shaper(faster)),
        (Root::Fq(paced), None, &all, set_fq(paced)),
        (Root::Fq(paced), Some(&fq), &all, None),
        (Root::Fq(more), Some(&fq), &all, set_fq(more)),
        (Root::Fq(paced), Some(&cake), &all, set_fq(paced)),
        (Root::Fq(paced), Some(&foreign), &all, None),
        (Root::Fq(paced), None, &no_fq, None),
        (Root::Fq(paced), Some(&cake), &no_fq, del_shaper.clone()),
    ];
    for (want, have, state, change) in cases {
        assert_eq!(
            root_change("vx-a", want, have, state),
            change,
            "{want:?} on {have:?} ({state:?})"
        );
    }
}

#[tokio::test]
async fn the_shaper_takes_the_place_of_wanderlans_fq_and_both_go_without_shape() {
    use crate::sys::shape::{FqOptions, ShapeOps as _};
    let net = fresh();
    run(&net, &shaped(None)).await;
    let index = net.link("vx-buero").unwrap().index;
    net.set_fq(index, FqOptions::default()).await.unwrap();
    let d = shaped(Some(100_000_000));
    let changes = run(&net, &d).await;
    assert!(
        changes.contains(&Change::SetShaper {
            dev: "vx-buero".into(),
            rate: 100_000_000,
            diffserv4: false,
            overhead: 54,
        }) && !changes.iter().any(|c| matches!(c, Change::DelFq { .. })),
        "in one step: {changes:?}"
    );
    assert_eq!(cake(&net, "vx-buero"), Some(12_500_000));
    assert!(shape::left_out(&d, &Actual::observe(&net).await.unwrap()).is_empty());
    net.set_fq(index, FqOptions::default()).await.unwrap();
    let changes = run(&net, &shaped(None)).await;
    assert!(
        changes.contains(&Change::DelFq {
            dev: "vx-buero".into()
        }),
        "{changes:?}"
    );
    assert!(net.state().roots.is_empty());
}

// --- TCX ----------------------------------------------------------------------

/// The changes of the programs and their qdiscs on `dev`.
fn tc_on<'a>(changes: &'a [Change], dev: &str) -> Vec<&'a Change> {
    changes.iter().filter(|c| tc_dev(c) == Some(dev)).collect()
}

/// Putting the program of `direction` on `dev` on a TCX link (`tcx`) or a
/// filter.
fn sets(c: &Change, dev: &str, direction: Direction, tcx: bool) -> bool {
    matches!(c, Change::SetHook { dev: d, spec, tcx: t, .. }
        if d == dev && spec.direction == direction && *t == tcx)
}

/// Its program of `direction` leaving the way `tcx` for the other one.
fn leaves(c: &Change, dev: &str, direction: Direction, tcx: bool) -> bool {
    matches!(c, Change::DelHook { dev: d, direction: r, tcx: t, moved: true, .. }
        if d == dev && *r == direction && *t == tcx)
}

#[tokio::test]
async fn on_tcx_the_programs_need_no_qdisc_and_stay_over_a_restart() {
    let net = fresh();
    net.set_tcx(true);
    let d = measured("haus3", "heim", 1400);
    run(&net, &d).await;
    let trunk = net.tc("ens19");
    assert!(!trunk.clsact && trunk.hooks.is_empty(), "{trunk:?}");
    assert_eq!(trunk.tcx.len(), 2);
    assert_eq!(
        net.tcx_hook("ens19", Direction::Ingress).map(|s| s.vlan),
        Some(vec![
            (20, TcAction::Drop),
            (30, TcAction::Drop),
            (130, TcAction::Translate(30))
        ])
    );
    let tunnel = net.tc("vx-heim");
    assert!(!tunnel.clsact && tunnel.tcx.len() == 2, "{tunnel:?}");
    assert!(net.state().hooks.is_empty(), "no filter anywhere");
    net.take_calls();
    assert!(run(&net, &d).await.is_empty());
    assert!(net.take_calls().is_empty());
    // A new daemon finds them by their pins (the names of what they do
    // too): those of the trunk stay; those of the tunnels measure into the
    // maps of the pacer of this daemon, loaded anew on their links.
    net.restart();
    let changes = run(&net, &d).await;
    assert_eq!(changes.len(), 2 * d.tunnels.len(), "{changes:#?}");
    assert!(
        changes.iter().all(|c| matches!(c,
            Change::SetHook { dev, spec, tcx: true, .. } if is_tunnel_name(dev) && spec.pacer)),
        "{changes:#?}"
    );
    // The teardown takes them away (those of the tunnels with them).
    teardown(&net, |_| {}).await.unwrap();
    assert_eq!(net.tc("ens19"), IfTc::default());
    assert!(net.state().tcx_hooks.is_empty());
}

#[tokio::test]
async fn a_program_moves_to_tcx_at_once_unless_vlans_are_translated() {
    let net = fresh();
    let d = measured("haus3", "heim", 1400);
    run(&net, &d).await;
    assert!(net.tc("vx-heim").clsact && net.tc("ens19").clsact);
    net.set_tcx(true);
    let changes = run(&net, &d).await;
    // The tunnel (no VLAN rules, every block does the same again): the
    // program on TCX first, then its filter goes, then the qdisc.
    let tunnel = tc_on(&changes, "vx-heim");
    for direction in [Direction::Ingress, Direction::Egress] {
        let set = tunnel
            .iter()
            .position(|c| sets(c, "vx-heim", direction, true));
        let leave = tunnel
            .iter()
            .position(|c| leaves(c, "vx-heim", direction, false));
        assert!(
            set.is_some() && leave.is_some() && set < leave,
            "{tunnel:#?}"
        );
    }
    assert!(
        matches!(tunnel.last(), Some(Change::DelClsact { .. })),
        "{tunnel:#?}"
    );
    // The trunk (VLAN rules both ways: translated twice a frame would land
    // elsewhere): the filter first, right before the program on TCX.
    let trunk = tc_on(&changes, "ens19");
    for direction in [Direction::Ingress, Direction::Egress] {
        let leave = trunk
            .iter()
            .position(|c| leaves(c, "ens19", direction, false))
            .expect("leaves");
        assert!(
            sets(trunk[leave + 1], "ens19", direction, true),
            "{trunk:#?}"
        );
    }
    assert!(
        trunk[0].to_string()
            == "On ens19: the BPF program for incoming frames moves from its filter of cls_bpf to a TCX link",
        "{}",
        trunk[0]
    );
    assert!(
        trunk[1].to_string().starts_with("On ens19 (TCX): "),
        "{}",
        trunk[1]
    );
    for dev in ["ens19", "vx-heim"] {
        let tc = net.tc(dev);
        assert!(
            !tc.clsact && tc.hooks.is_empty() && tc.tcx.len() == 2,
            "{dev}: {tc:?}"
        );
    }
    assert!(run(&net, &d).await.is_empty(), "once");

    // Back (a downgrade, or TCX off): the same rules the other way round.
    net.set_tcx(false);
    let changes = run(&net, &d).await;
    let tunnel = tc_on(&changes, "vx-heim");
    assert!(
        matches!(tunnel.first(), Some(Change::AddClsact { .. })),
        "{tunnel:#?}"
    );
    let set = tunnel
        .iter()
        .position(|c| sets(c, "vx-heim", Direction::Egress, false));
    let leave = tunnel
        .iter()
        .position(|c| leaves(c, "vx-heim", Direction::Egress, true));
    assert!(set.is_some() && set < leave, "{tunnel:#?}");
    let trunk = tc_on(&changes, "ens19");
    assert!(
        matches!(trunk.first(), Some(Change::AddClsact { .. })),
        "{trunk:#?}"
    );
    let leave = trunk
        .iter()
        .position(|c| leaves(c, "ens19", Direction::Ingress, true))
        .expect("leaves");
    assert!(
        sets(trunk[leave + 1], "ens19", Direction::Ingress, false),
        "{trunk:#?}"
    );
    for dev in ["ens19", "vx-heim"] {
        let tc = net.tc(dev);
        assert!(
            tc.clsact && tc.hooks.len() == 2 && tc.tcx.is_empty(),
            "{dev}: {tc:?}"
        );
    }
    assert!(run(&net, &d).await.is_empty(), "once");
}

#[tokio::test]
async fn the_old_program_goes_first_where_one_may_translate_vlans() {
    // From TCX links to filters: the tunnel wants no VLAN rules, the
    // trunk does.
    let net = fresh();
    net.set_tcx(true);
    let d = measured("haus3", "heim", 1400);
    run(&net, &d).await;
    net.set_tcx(false);
    let mut actual = Actual::observe(&net).await.unwrap();
    // The programs of the tunnel known only by their hash (the names of
    // the daemon before that put them there are gone): they may translate.
    let tunnel = net.link("vx-heim").unwrap().index;
    for (direction, hook) in &mut actual.tc.get_mut(&tunnel).unwrap().tcx {
        hook.name = crate::sys::hook::short_name(*direction, hook.hash.unwrap());
    }
    // One on the trunk that translates none: the new one does.
    let trunk = net.link("ens19").unwrap().index;
    let old = HookSpec {
        mss: Some(Mss { v4: 1406, v6: 1386 }),
        ..HookSpec::new(Direction::Egress)
    };
    actual.tc.get_mut(&trunk).unwrap().tcx.insert(
        Direction::Egress,
        crate::sys::tc::HookState {
            hash: Some(old.hash()),
            name: old.name(),
            own: true,
            before: Vec::new(),
        },
    );
    let changes = plan(&d, &actual).unwrap();
    for (dev, direction) in [
        ("vx-heim", Direction::Ingress),
        ("vx-heim", Direction::Egress),
        ("ens19", Direction::Egress),
    ] {
        let on = tc_on(&changes, dev);
        let leave = on
            .iter()
            .position(|c| leaves(c, dev, direction, true))
            .unwrap_or_else(|| panic!("{on:#?}"));
        assert!(sets(on[leave + 1], dev, direction, false), "{on:#?}");
    }
}

#[tokio::test]
async fn a_move_loads_the_new_program_before_the_old_one_goes() {
    // From filters to TCX links: the trunk translates VLANs, its old
    // programs go first.
    let d = measured("haus3", "heim", 1400);
    let net = fresh();
    run(&net, &d).await;
    net.set_tcx(true);
    net.take_calls();
    run(&net, &d).await;
    let calls = net.take_calls();
    let trunk = net.link("ens19").unwrap().index;
    let name = net.tcx_hook("ens19", Direction::Ingress).unwrap().name();
    let at = |call: String| {
        calls
            .iter()
            .position(|c| *c == call)
            .unwrap_or_else(|| panic!("{call}: {calls:#?}"))
    };
    let load = at(format!("load_hook {name}"));
    let del = at(format!("del_hook #{trunk} ingress"));
    let set = at(format!("set_tcx_hook #{trunk} {name}"));
    assert!(load < del && set == del + 1, "{calls:#?}");

    // Where it cannot be loaded, the old one stays.
    let net = fresh();
    run(&net, &d).await;
    net.set_tcx(true);
    net.refuse_vlan_programs();
    net.take_calls();
    assert!(reconcile(&net, &d, |_| {}).await.is_err());
    let calls = net.take_calls();
    let trunk = net.link("ens19").unwrap().index;
    assert!(
        calls.iter().any(|c| c.starts_with("load_hook ")),
        "{calls:#?}"
    );
    assert!(
        !calls
            .iter()
            .any(|c| c.starts_with(&format!("del_hook #{trunk} "))),
        "{calls:#?}"
    );
    let tc = net.tc("ens19");
    assert!(tc.hooks.len() == 2 && tc.tcx.is_empty(), "{tc:?}");
}

#[tokio::test]
async fn a_refused_move_keeps_the_qdisc_of_the_old_program() {
    // From filters to TCX links: the kernel refuses the new program of a
    // tunnel (it clamps the MSS). The old one stays, and so does its qdisc,
    // which would take it along.
    let d = measured("heim", "buero", 1400);
    let net = fresh();
    run(&net, &d).await;
    let before = net.tc("vx-buero");
    assert!(before.clsact && !before.hooks.is_empty(), "{before:?}");
    net.set_tcx(true);
    net.refuse_mss_programs();
    assert!(reconcile(&net, &d, |_| {}).await.is_err());
    let after = net.tc("vx-buero");
    assert!(after.clsact, "{after:?}");
    assert_eq!(after.hooks.len(), before.hooks.len(), "{after:?}");
}

#[tokio::test]
async fn a_tcx_link_that_fails_puts_the_programs_on_filters() {
    let net = fresh();
    net.set_tcx(true);
    net.fail_tcx();
    let d = desired("haus3");
    run(&net, &d).await;
    let trunk = net.tc("ens19");
    assert!(
        trunk.clsact && trunk.hooks.len() == 2 && trunk.tcx.is_empty(),
        "{trunk:?}"
    );
    assert!(run(&net, &d).await.is_empty());
}

#[tokio::test]
async fn on_tcx_no_place_of_tc_is_taken() {
    // A classic ingress qdisc or a filter of someone else in the place of
    // ours keeps nothing off a TCX link.
    let net = fresh();
    net.set_tcx(true);
    net.add_ingress_qdisc("ens19");
    run(&net, &desired("haus3")).await;
    let trunk = net.tc("ens19");
    assert!(trunk.ingress_qdisc && trunk.tcx.len() == 2, "{trunk:?}");
    let net = fresh();
    net.set_tcx(true);
    net.add_foreign_at_slot("ens19", Direction::Ingress);
    run(&net, &desired("haus3")).await;
    let trunk = net.tc("ens19");
    assert_eq!(trunk.tcx.len(), 2, "{trunk:?}");
    assert!(trunk.clsact, "the qdisc of someone else stays");
}

#[tokio::test]
async fn on_tcx_the_flower_rules_of_an_older_version_go_first() {
    // They run after a TCX program (before a filter of ours): gone before
    // it, as their VLAN rules would else translate a frame again.
    let net = fresh();
    net.set_tcx(true);
    net.add_old_rule(
        "ens19",
        TcRule {
            direction: Direction::Ingress,
            vid: 130,
            action: TcAction::Translate(30),
        },
    );
    let changes = run(&net, &desired("haus3")).await;
    let trunk = tc_on(&changes, "ens19");
    let old = trunk
        .iter()
        .position(|c| matches!(c, Change::DelTcRule { .. }))
        .expect("the flower rule goes");
    let program = trunk
        .iter()
        .position(|c| sets(c, "ens19", Direction::Ingress, true))
        .expect("the program");
    assert!(old < program, "{trunk:#?}");
    // (The qdisc the older version added stays, empty.)
    let tc = net.tc("ens19");
    assert!(
        tc.old.is_empty() && tc.clsact && tc.nothing_ours(),
        "{tc:?}"
    );
}
