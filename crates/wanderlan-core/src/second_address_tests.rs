//! A server with an address of each family, and its clients of both: what
//! the configuration, the views, the merge, the join and the tunnels make of
//! it.

use std::collections::BTreeSet;
use std::net::IpAddr;

use crate::api::SiteRules;
use crate::config::{
    Changes, Config, ConntrackSkip, Diagnostic, Loaded, Local, Network, Site, VlanSet, fingerprint,
    load, parse_network, render_network, validate,
};
use crate::desired::{Runtime, derive, keyed};
use crate::identity::SiteId;
use crate::join::{JoinError, Joiner, add_site};
use crate::merge3::merge3;
use crate::policy::check_edit;
use crate::view::{merge, view_for};

fn id(n: u8) -> SiteId {
    SiteId::from_bytes([n; 32])
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn site(name: &str, n: u8, address: &str, uplink: Option<u8>) -> Site {
    Site {
        id: id(n),
        changes: Changes::Both,
        uplink: uplink.map(id),
        ..Site::new(name, ip(address))
    }
}

/// hq and dc are servers over IPv4, hq with an IPv6 address too; lab is a
/// client of hq over IPv4, shop one over IPv6.
fn network() -> Network {
    let mut network = Network::new(VlanSet::from_range(10, 50));
    network.revision = 7;
    network.sites = vec![
        Site {
            second_address: Some(ip("2001:db8::1")),
            changes: Changes::default(),
            ..site("hq", 1, "10.8.0.1", None)
        },
        Site {
            changes: Changes::default(),
            ..site("dc", 2, "10.8.0.2", None)
        },
        site("lab", 3, "10.8.0.3", Some(1)),
        site("shop", 4, "2001:db8:5::4", Some(1)),
    ];
    for site in &mut network.sites {
        site.online = true;
    }
    network
}

fn config_of(network: Network, me: u8) -> Config {
    Config {
        network,
        local: Local {
            self_id: Some(id(me)),
            trunk: vec!["ens19".into()],
            skip_conntrack: ConntrackSkip::All,
            ..Local::default()
        },
    }
}

fn errors(network: &Network) -> Vec<String> {
    validate(network, None)
        .into_iter()
        .filter(Diagnostic::is_error)
        .map(|d| d.message)
        .collect()
}

#[test]
fn a_network_with_clients_of_both_families_is_valid_and_reads_back() {
    let network = network();
    assert_eq!(errors(&network), Vec::<String>::new());
    let text = render_network(&network);
    assert!(
        text.contains("address = \"10.8.0.1\"\nsecond_address = \"2001:db8::1\"\n"),
        "{text}"
    );
    assert_eq!(text.matches("second_address").count(), 1, "{text}");
    let local = "self = \"hq\"\ntrunk = \"ens19\"\n";
    let Loaded::Configured(cfg) = load(&text, local).unwrap().loaded else {
        panic!("configured");
    };
    assert_eq!(cfg.network, network);
    assert_eq!(fingerprint(&cfg.network), fingerprint(&network));
    let broken = text.replace("\"2001:db8::1\"", "\"router\"");
    let Err(found) = parse_network(&broken) else {
        panic!("not an address");
    };
    assert!(
        found.iter().any(|d| d
            .message
            .contains("second_address \"router\" is not an IP address")),
        "{found:?}"
    );
}

#[test]
fn a_second_address_has_the_other_family_and_is_the_sites_own() {
    let with = |address: &str| {
        let mut network = network();
        network.sites[0].second_address = Some(ip(address));
        errors(&network).join("\n")
    };
    assert!(with("10.8.0.9").contains("a site has one address of each family at most"));
    assert!(with("fe80::1").contains("link-local"));
    assert!(with("::1").contains("is not a usable unicast address"));
    // dc has it as its second one too.
    let mut twice = network();
    twice.sites[1].second_address = Some(ip("2001:db8::1"));
    let found = errors(&twice).join("\n");
    assert!(
        found.contains("site \"dc\": address 2001:db8::1 is already used by site \"hq\""),
        "{found}"
    );
    // Taken away: the tunnel of the client over IPv6 has no other end.
    let mut without = network();
    without.sites[0].second_address = None;
    let found = errors(&without);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].contains("site \"shop\" has an IPv6 address (2001:db8:5::4) and its server \"hq\" none (10.8.0.1)"),
        "{found:?}"
    );
    // The servers reach each other at their first address only.
    let mut mixed = network();
    mixed.sites[1].address = ip("2001:db8::2");
    let found = errors(&mixed);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].contains("the servers of a network reach each other over one"),
        "{found:?}"
    );
}

/// The view of a client is what a version before the second address reads:
/// its server at one address, that of the client's own family.
#[test]
fn a_client_sees_its_server_at_the_address_of_its_own_family() {
    let network = network();
    let server = |client: u8| view_for(&network, id(client)).site(id(1)).cloned().unwrap();
    assert_eq!(server(3).address, ip("10.8.0.1"));
    assert_eq!(server(4).address, ip("2001:db8::1"));
    for client in [3, 4] {
        let view = view_for(&network, id(client));
        assert!(!render_network(&view).contains("second_address"));
        assert_eq!(errors(&view), Vec::<String>::new());
        // What it sends back changes nothing of its server.
        let mut changed = view.clone();
        changed.revision += 1;
        changed.site_mut(id(client)).unwrap().vlans = Some(VlanSet::from_range(10, 20));
        let merged = merge(&network, &changed, id(client)).unwrap().network;
        let hq = merged.site(id(1)).unwrap();
        assert_eq!(hq.address, ip("10.8.0.1"));
        assert_eq!(hq.second_address, Some(ip("2001:db8::1")));
        assert_ne!(merged.site(id(client)), network.site(id(client)));
    }
    // The other servers see both.
    let dc = view_for(&network, id(2));
    assert_eq!(dc.site(id(1)), network.site(id(1)));
}

/// The two tunnels of the server to its clients leave from the address of
/// their family, and what counts per family is set for both.
#[test]
fn the_tunnels_of_a_server_run_over_the_family_of_each_client() {
    let mut network = network();
    for site in &mut network.sites {
        site.encrypted = false;
    }
    network.encrypted.clear();
    let cfg = config_of(network.clone(), 1);
    let runtime = Runtime {
        conntrack: true,
        ..Runtime::default()
    };
    let d = derive(&cfg, &keyed(&cfg, &runtime));
    assert!(d.unbuilt.is_empty(), "{:?}", d.unbuilt);
    let local = |n: u8| {
        let tunnel = d.tunnels.iter().find(|t| t.peer == id(n)).unwrap();
        tunnel.params.local
    };
    assert_eq!(local(4), Some(ip("2001:db8::1")));
    assert!(local(3).is_none_or(|a| a == ip("10.8.0.1")));
    assert!(local(2).is_none_or(|a| a == ip("10.8.0.1")));
    assert_eq!(d.learn.notrack, [51822].into());
    assert_eq!(d.learn.notrack6, [51822].into());
    assert_eq!(d.learn.shield.plain, [51822].into());
    assert_eq!(d.learn.shield.plain6, [51822].into());
    // The client's end, from its view.
    let shop = config_of(view_for(&network, id(4)), 4);
    let d = derive(&shop, &keyed(&shop, &runtime));
    assert_eq!(d.tunnels.len(), 1);
    assert_eq!(d.tunnels[0].remote.unwrap().ip(), ip("2001:db8::1"));
    assert_eq!(d.tunnels[0].params.local, Some(ip("2001:db8:5::4")));
    // Without the client over IPv6 no tunnel is left to keep there, and
    // without the second address no rule of IPv6.
    network.sites.pop();
    let cfg = config_of(network.clone(), 1);
    let d = derive(&cfg, &keyed(&cfg, &runtime));
    assert!(d.learn.shield.plain6.is_empty());
    network.sites[0].second_address = None;
    let cfg = config_of(network, 1);
    let d = derive(&cfg, &keyed(&cfg, &runtime));
    assert_eq!(d.learn.notrack, [51822].into());
    assert!(d.learn.notrack6.is_empty() && d.learn.notrack_out6.is_empty());
    assert!(d.learn.shield.plain6.is_empty() && d.learn.shield.pmtu6.is_none());
}

#[test]
fn a_second_address_is_changed_apart_from_the_first() {
    let base = network();
    let mut ours = base.clone();
    ours.sites[0].address = ip("10.8.0.9");
    let mut theirs = base.clone();
    theirs.revision += 1;
    theirs.sites[0].second_address = Some(ip("2001:db8::9"));
    let merged = merge3(&base, &ours, &theirs);
    assert!(merged.conflicts.is_empty(), "{:?}", merged.conflicts);
    let hq = &merged.network.sites[0];
    assert_eq!(
        (hq.address, hq.second_address),
        (ip("10.8.0.9"), Some(ip("2001:db8::9")))
    );
}

/// The second address of a site is for itself and for its server to change.
#[test]
fn a_site_and_its_server_change_its_second_address() {
    let mut old = network();
    // A client of lab, over IPv6: lab needs an address there.
    old.sites.push(site("far", 5, "2001:db8:7::5", Some(3)));
    old.sites[2].second_address = Some(ip("2001:db8:3::3"));
    assert_eq!(errors(&old), Vec::<String>::new());
    let mut new = old.clone();
    new.sites[2].second_address = Some(ip("2001:db8:3::4"));
    for editor in [1, 2, 3] {
        let may = check_edit(&old, &new, id(editor));
        // (dc is not the server of lab.)
        assert_eq!(may.is_ok(), editor != 2, "{editor}: {may:?}");
    }
    assert!(check_edit(&old, &new, id(4)).is_err(), "shop has no say");
}

fn admit(
    network: &Network,
    inviter: u8,
    joiner: Joiner<'_>,
) -> Result<crate::join::Admission, JoinError> {
    add_site(
        network,
        id(inviter),
        joiner,
        &BTreeSet::new(),
        &SiteRules::default(),
    )
}

fn joiner<'a>(name: &'a str, n: u8, from: &str, reached: Option<&str>) -> Joiner<'a> {
    Joiner {
        name,
        name_is_default: false,
        address: ip(from),
        reached: reached.map(ip),
        id: id(n),
    }
}

/// The first box that joins over the other family gives the inviting site
/// its second address; the next ones use that, wherever they came in.
#[test]
fn a_join_over_the_other_family_gives_the_server_its_second_address() {
    let mut network = network();
    network.sites.pop();
    network.sites[0].second_address = None;
    let first = admit(
        &network,
        1,
        joiner("shop", 4, "2001:db8:5::4", Some("2001:db8::1")),
    )
    .unwrap();
    let hq = first.network.site(id(1)).unwrap();
    assert_eq!(
        (hq.address, hq.second_address),
        (ip("10.8.0.1"), Some(ip("2001:db8::1")))
    );
    assert_eq!(first.network.site(id(3)), network.site(id(3)));
    let next = admit(
        &first.network,
        1,
        joiner("cafe", 5, "2001:db8:6::5", Some("2001:db8::99")),
    )
    .unwrap();
    let hq = next.network.site(id(1)).unwrap();
    assert_eq!(hq.second_address, Some(ip("2001:db8::1")));
    // Over its own family it gets none.
    let v4 = admit(&network, 1, joiner("cafe", 5, "10.8.0.5", Some("10.8.0.1"))).unwrap();
    assert_eq!(v4.network.site(id(1)), network.site(id(1)));
    // One this site may not have: refused, by the family.
    let Err(JoinError::Invalid(why)) = admit(&network, 1, joiner("cafe", 5, "2001:db8::5", None))
    else {
        panic!("no address of that family");
    };
    assert!(why.contains("has the family of its address"), "{why}");
    // Nobody joins with the second address of a site.
    assert!(matches!(
        admit(&first.network, 1, joiner("cafe", 5, "2001:db8::1", None)),
        Err(JoinError::AddressTaken { .. })
    ));
}

/// A client joins again over the other family: its tunnel runs there from
/// then on, and only there.
#[test]
fn a_client_that_joins_again_over_the_other_family_changes_its_tunnel() {
    let network = network();
    let moved = admit(&network, 1, joiner("lab", 3, "2001:db8:3::3", None)).unwrap();
    assert!(!moved.added && moved.changed);
    let lab = moved.network.site(id(3)).unwrap();
    assert_eq!(
        (lab.address, lab.second_address),
        (ip("2001:db8:3::3"), None)
    );
    let view = view_for(&moved.network, id(3));
    assert_eq!(view.site(id(1)).unwrap().address, ip("2001:db8::1"));
    // One with clients of its own over the old family keeps the address they
    // reach it at.
    let mut below = network.clone();
    below.sites.push(site("far", 5, "10.8.0.5", Some(3)));
    let moved = admit(&below, 1, joiner("lab", 3, "2001:db8:3::3", None)).unwrap();
    let lab = moved.network.site(id(3)).unwrap();
    assert_eq!(
        (lab.address, lab.second_address),
        (ip("2001:db8:3::3"), Some(ip("10.8.0.3")))
    );
    assert_eq!(errors(&moved.network), Vec::<String>::new());
    let far = view_for(&moved.network, id(5));
    assert_eq!(far.site(id(3)).unwrap().address, ip("10.8.0.3"));
}

/// A client whose box was reset moves to the other family with an invitation
/// that names it; without the name, or while it still runs, the box is
/// another site.
#[test]
fn an_invitation_with_its_name_moves_a_reset_client_to_the_other_family() {
    let network = network();
    let named = SiteRules {
        name: Some("lab".into()),
        ..SiteRules::default()
    };
    let join = |alive: &[u8], rules: &SiteRules, from: &str| {
        let alive: BTreeSet<SiteId> = alive.iter().map(|n| id(*n)).collect();
        add_site(&network, id(1), joiner("lab", 9, from, None), &alive, rules).unwrap()
    };
    let moved = join(&[], &named, "2001:db8:3::3");
    assert_eq!((moved.added, moved.took_over), (false, Some(id(3))));
    let lab = moved.network.site(id(9)).unwrap();
    assert_eq!(
        (lab.address, lab.uplink),
        (ip("2001:db8:3::3"), Some(id(1)))
    );
    assert_eq!(moved.network.sites.len(), network.sites.len());
    for other in [
        join(&[3], &named, "2001:db8:3::3"),
        join(&[], &SiteRules::default(), "2001:db8:3::3"),
        // From another address of its own family: as before.
        join(&[], &named, "10.8.0.99"),
    ] {
        assert!(other.added);
        assert_eq!(other.network.site(id(3)), network.site(id(3)));
    }
}

/// A client of another server moves to one it reaches over the other family,
/// and a server that becomes a client keeps both.
#[test]
fn a_change_of_the_server_or_the_role_keeps_every_tunnel_in_one_family() {
    let mut network = network();
    network.sites.push(site("cafe", 5, "10.8.0.5", Some(2)));
    let moved = admit(&network, 1, joiner("cafe", 5, "2001:db8:6::5", None)).unwrap();
    let cafe = moved.network.site(id(5)).unwrap();
    assert_eq!(
        (cafe.uplink, cafe.address),
        (Some(id(1)), ip("2001:db8:6::5"))
    );
    assert_eq!(errors(&moved.network), Vec::<String>::new());
    // hq with its clients of both families, a client of dc now.
    let mut role = network.clone();
    role.make_client(id(1), id(2), true);
    assert_eq!(errors(&role), Vec::<String>::new());
    let cfg = config_of(view_for(&role, id(1)), 1);
    let me = cfg.self_site().unwrap();
    let toward = |n: u8| me.address_toward(cfg.network.site(id(n)).unwrap());
    assert_eq!(toward(2), ip("10.8.0.1"));
    assert_eq!(toward(3), ip("10.8.0.1"));
    assert_eq!(toward(4), ip("2001:db8::1"));
}

/// Where a box reaches its server besides (`tunnel-address`) has the family
/// of its own tunnel.
#[test]
fn a_tunnel_address_has_the_family_of_the_tunnel() {
    let network = network();
    // A network by hand where the client knows both addresses of its server.
    let mut cfg = config_of(network, 4);
    let hq = cfg.network.site(id(1)).cloned().unwrap();
    assert_eq!(cfg.reach(&hq), ip("2001:db8::1"));
    cfg.local
        .set_tunnel_address(id(1), Some(ip("2001:db8:99::1")));
    assert_eq!(cfg.reach(&hq), ip("2001:db8:99::1"));
    cfg.local.set_tunnel_address(id(1), Some(ip("203.0.113.1")));
    assert_eq!(cfg.reach(&hq), ip("2001:db8::1"), "of another family");
    cfg.local.self_id = Some(id(3));
    assert_eq!(cfg.reach(&hq), ip("203.0.113.1"));
}

#[test]
fn a_site_moved_to_the_other_family_keeps_what_its_clients_need() {
    let mut network = network();
    network.sites.remove(1);
    network.set_address(id(1), ip("2001:db8::7"));
    let hq = network.site(id(1)).unwrap();
    assert_eq!(
        (hq.address, hq.second_address),
        (ip("2001:db8::7"), Some(ip("10.8.0.1")))
    );
    // No client over IPv4: nothing kept.
    network.sites.retain(|s| s.id != id(3));
    network.set_address(id(1), ip("10.8.0.1"));
    network.sites.retain(|s| s.id != id(4));
    network.set_address(id(1), ip("2001:db8::7"));
    assert_eq!(network.site(id(1)).unwrap().second_address, None);
    // Within its family the second one stays.
    network.sites[0].second_address = Some(ip("10.8.0.1"));
    network.set_address(id(1), ip("2001:db8::8"));
    let hq = network.site(id(1)).unwrap();
    assert_eq!(hq.second_address, Some(ip("10.8.0.1")));
}
