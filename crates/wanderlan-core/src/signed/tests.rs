use std::net::Ipv4Addr;

use super::*;
use crate::config::{Changes, VlanSet};

const RANDOM: [u8; RANDOM_LEN] = [3; RANDOM_LEN];

fn key(n: u8) -> Identity {
    Identity::from_secret([n; 32])
}

fn id(n: u8) -> SiteId {
    key(n).id()
}

/// The key of a site of these tests.
fn key_of(site: SiteId) -> Identity {
    (1..=9).map(key).find(|k| k.id() == site).unwrap()
}

/// Servers a (1), b (2) and d (4); c (3) a client of a that only a
/// changes.
fn network() -> Network {
    let site = |name: &str, n: u8, up: Option<u8>| Site {
        id: id(n),
        uplink: up.map(id),
        changes: Changes::Server,
        ..Site::new(name, Ipv4Addr::new(10, 0, 0, n))
    };
    let mut network = Network::new(VlanSet::from_range(10, 50));
    network.revision = 10;
    network.sites = vec![
        site("a", 1, None),
        site("b", 2, None),
        site("c", 3, Some(1)),
        site("d", 4, None),
    ];
    network.set_tunnel_limit(id(1), id(2), Some(VlanSet::from_range(10, 20)));
    network
}

/// Every unit of `network` signed by a site that may sign it: names and
/// ports by the site itself, the rest by a.
fn signed(network: &Network, seq: u64) -> Records {
    let mut records = Records::default();
    for unit in units(network) {
        let signer = match unit {
            Unit::Name(site) | Unit::Ports(site) => site,
            _ => id(1),
        };
        records.insert(Record::sign(&key_of(signer), unit, seq, network, &RANDOM));
    }
    records
}

fn sign(network: &Network, unit: Unit, seq: u64, by: u8) -> Record {
    Record::sign(&key(by), unit, seq, network, &RANDOM)
}

/// `network` as `me` checks it after `old` with `stored`.
fn change<'a>(
    old: &'a Network,
    new: &'a Network,
    received: &'a Records,
    stored: &'a Records,
    me: u8,
) -> Change<'a> {
    Change {
        old,
        new,
        received,
        stored,
        me: id(me),
        takeback: false,
        relayed: false,
    }
}

#[test]
fn records_read_back_and_sign_their_unit_only() {
    let network = network();
    let records = signed(&network, 10);
    assert_eq!(
        records.len(),
        1 + 4 * 5 + 1,
        "the network, 5 per site, a limit"
    );
    let text = format!(
        "# wanderlan: base {}\n{}[network]\nrevision = 10\n",
        "a".repeat(64),
        records.render("# wanderlan: ")
    );
    assert_eq!(Records::parse(&text), records);
    assert!(records.iter().all(|r| r.verifies(&network)));
    assert!(records.missing(&network, id(4)).is_empty());
    // Every unit reads back from its text.
    for unit in units(&network)
        .into_iter()
        .chain([Unit::Identity(id(1), id(2))])
    {
        assert_eq!(Unit::parse(&unit.to_string()), Some(unit), "{unit}");
    }
    assert_eq!(Unit::parse("limit x y"), None);
    assert_eq!(
        Unit::parse(&format!("limit {} {}", id(1).max(id(2)), id(1).min(id(2)))),
        None,
        "the smaller identity first"
    );
    // A change of c's tunnel: only its record no longer holds.
    let mut changed = network.clone();
    changed.site_mut(id(3)).unwrap().online = false;
    assert_eq!(records.missing(&changed, id(4)), vec![Unit::Tunnel(id(3))]);
    // A record with another number or signer does not hold.
    let mut moved = records.get(&Unit::Name(id(2))).unwrap().clone();
    moved.seq += 1;
    assert!(!moved.verifies(&network));
    moved.seq -= 1;
    moved.signer = id(1);
    assert!(!moved.verifies(&network));
    // Malformed lines are left out.
    let line = records.get(&Unit::Network).unwrap().line();
    assert!(Record::parse_line(&line.replace(' ', "  ")).is_none());
    assert!(Record::parse_line(&format!("{line} x")).is_none());
}

#[test]
fn the_units_a_change_touches() {
    let old = network();
    let mut new = old.clone();
    new.vlans = VlanSet::from_range(10, 60);
    new.rename_site(id(2), "b2");
    new.sites.retain(|s| s.id != id(3));
    assert_eq!(
        changes(&old, &new, &[]),
        vec![Unit::Network, Unit::Site(id(3)), Unit::Name(id(2))],
        "the parts of the removed site go with its tombstone"
    );
    // A new identity: the identity change, nothing else.
    let mut rekeyed = old.clone();
    rekeyed.rekey(id(3), id(9));
    assert_eq!(
        changes(&old, &rekeyed, &[(id(3), id(9))]),
        vec![Unit::Identity(id(3), id(9))]
    );
    // Removing the site with a limit removes the limit with it.
    let mut gone = old.clone();
    gone.sites.retain(|s| s.id != id(2));
    gone.set_tunnel_limit(id(1), id(2), None);
    assert_eq!(changes(&old, &gone, &[]), vec![Unit::Site(id(2))]);
}

/// The check a site makes before it takes over a network
/// (`wanderland`'s sync, before `sync::accept`): a server that sends
/// another server's client with a key of its own is refused, its server
/// may do so.
#[test]
fn a_forged_replace_that_rekeys_the_client_of_another_server_is_refused() {
    let old = network();
    let stored = signed(&old, 10);
    // b gives c a key of its own and signs that (and c's parts anew).
    let mut new = old.clone();
    new.revision = 11;
    new.rekey(id(3), id(9));
    let mut received = stored.clone();
    received.insert(sign(&new, Unit::Identity(id(3), id(9)), 11, 2));
    for unit in Unit::of_site(id(9)) {
        received.insert(sign(&new, unit, 11, 2));
    }
    let found = check(&change(&old, &new, &received, &stored, 4));
    assert!(
        found
            .problems
            .contains(&"\"b\" may not give site \"c\" another identity".to_string()),
        "{:?}",
        found.problems
    );
    // Without a signature at all: refused too.
    let found = check(&change(&old, &new, &stored, &stored, 4));
    assert_eq!(
        found.problems,
        ["site \"c\" has another identity without a signature"]
    );
    // Its server a (c joined again through it): taken.
    let mut received = stored.clone();
    received.insert(sign(&new, Unit::Identity(id(3), id(9)), 11, 1));
    let found = check(&change(&old, &new, &received, &stored, 4));
    assert!(found.problems.is_empty(), "{:?}", found.problems);
    assert!(found.signed.contains(&Unit::Identity(id(3), id(9))));
}

#[test]
fn only_a_site_that_may_change_a_unit_signs_it() {
    let old = network();
    let stored = signed(&old, 10);
    let mut new = old.clone();
    new.revision = 11;
    new.site_mut(id(3)).unwrap().online = false;
    // b is not c's server.
    let mut received = stored.clone();
    received.insert(sign(&new, Unit::Tunnel(id(3)), 11, 2));
    let found = check(&change(&old, &new, &received, &stored, 4));
    assert_eq!(
        found.problems,
        [
            "\"b\" may not change the VLANs, mappings, breakouts, port forwards and online state of site \"c\""
        ]
    );
    // Not signed at all.
    let found = check(&change(&old, &new, &stored, &stored, 4));
    assert_eq!(
        found.problems,
        [
            "the VLANs, mappings, breakouts, port forwards and online state of site \"c\" changed without a signature"
        ]
    );
    // a, its server, may; the hop it came through does not count.
    received.insert(sign(&new, Unit::Tunnel(id(3)), 11, 1));
    let found = check(&change(&old, &new, &received, &stored, 4));
    assert!(found.problems.is_empty(), "{:?}", found.problems);
    // Back to the state before, with its old signature: a replay.
    let mut after = stored.clone();
    after.insert(sign(&new, Unit::Tunnel(id(3)), 11, 1));
    let mut back = old.clone();
    back.revision = 12;
    let found = check(&change(&new, &back, &stored, &after, 4));
    assert_eq!(
        found.problems,
        [
            "the VLANs, mappings, breakouts, port forwards and online state of site \"c\" goes back to an older signed state (number 10, here 11)"
        ]
    );
    // Its ports only c itself, also a server not those of another.
    let mut ports = old.clone();
    ports.revision = 11;
    ports.site_mut(id(3)).unwrap().ports.control = Some(52000);
    let mut received = stored.clone();
    received.insert(sign(&ports, Unit::Ports(id(3)), 11, 1));
    assert_eq!(
        check(&change(&old, &ports, &received, &stored, 4))
            .problems
            .len(),
        1
    );
    received.insert(sign(&ports, Unit::Ports(id(3)), 11, 3));
    assert!(
        check(&change(&old, &ports, &received, &stored, 4))
            .problems
            .is_empty()
    );
    // A server changes another server and the network's VLANs.
    let mut servers = old.clone();
    servers.revision = 11;
    servers.vlans = VlanSet::from_range(10, 40);
    servers.site_mut(id(4)).unwrap().online = false;
    let mut received = stored.clone();
    received.insert(sign(&servers, Unit::Network, 11, 2));
    received.insert(sign(&servers, Unit::Tunnel(id(4)), 11, 2));
    assert!(
        check(&change(&old, &servers, &received, &stored, 1))
            .problems
            .is_empty()
    );
    // The other settings of [network] nobody.
    servers.mss = Some(1300);
    received.insert(sign(&servers, Unit::Network, 11, 2));
    assert_eq!(
        check(&change(&old, &servers, &received, &stored, 1))
            .problems
            .len(),
        1
    );
}

#[test]
fn a_client_checks_its_view_and_takes_back_its_own_change() {
    let full = network();
    let stored_full = signed(&full, 10);
    let view = crate::view::view_for(&full, id(3));
    let stored = stored_full.for_view(&view, id(3));
    assert!(
        stored.missing(&view, id(3)).is_empty(),
        "its part is signed"
    );
    // c renames itself; its server refuses and sends its view back.
    let mut renamed = view.clone();
    renamed.revision = 11;
    renamed.rename_site(id(3), "c2");
    let mut mine = stored.clone();
    mine.insert(sign(&renamed, Unit::Name(id(3)), 11, 3));
    let mut back = view.clone();
    back.revision = 12;
    let from_uplink = Change {
        takeback: true,
        ..change(&renamed, &back, &stored, &mine, 3)
    };
    assert!(check(&from_uplink).problems.is_empty());
    let found = check(&Change {
        takeback: false,
        ..from_uplink
    });
    assert_eq!(found.problems.len(), 1, "{:?}", found.problems);
    // A server it does not see changes the VLANs of the network: taken on
    // trust (its uplink has the last word); a part of its own not.
    let mut changed = full.clone();
    changed.revision = 11;
    changed.vlans = VlanSet::from_range(10, 30);
    let now = crate::view::view_for(&changed, id(3));
    let mut received = stored.clone();
    received.insert(sign(&now, Unit::Network, 11, 2));
    let found = check(&change(&view, &now, &received, &stored, 3));
    assert!(found.problems.is_empty(), "{:?}", found.problems);
    let mut ports = now.clone();
    ports.site_mut(id(3)).unwrap().ports.control = Some(52000);
    received.insert(sign(&ports, Unit::Ports(id(3)), 11, 2));
    let found = check(&change(&view, &ports, &received, &stored, 3));
    assert_eq!(found.problems.len(), 1, "{:?}", found.problems);
    // A server made a client: the sites it no longer sees are not gone.
    let mut server = full.clone();
    server.site_mut(id(3)).unwrap().uplink = None;
    let stored = signed(&server, 10);
    let mut client = server.clone();
    client.revision = 11;
    client.site_mut(id(3)).unwrap().uplink = Some(id(1));
    let mut received = signed(&client, 10);
    received.insert(sign(&client, Unit::Site(id(3)), 11, 2));
    received.insert(sign(&client, Unit::Tunnel(id(3)), 11, 2));
    let view = crate::view::view_for(&client, id(3));
    let found = check(&change(
        &server,
        &view,
        &received.for_view(&view, id(3)),
        &stored,
        3,
    ));
    assert!(found.problems.is_empty(), "{:?}", found.problems);
    assert!(
        !checked(&view, id(3), &Unit::Tunnel(id(1))),
        "its uplink's own"
    );
}

#[test]
fn records_are_taken_from_sites_that_may_sign_them() {
    let network = network();
    let mut have = signed(&network, 10);
    let may = |r: &Record| policy::authorized(&network, &network, &r.unit, r.signer);
    // b signs the ports of c: only c may.
    let mut got = Records::default();
    got.insert(sign(&network, Unit::Ports(id(3)), 10, 2));
    assert!(!have.take(&got, &network, may));
    // c anew: a higher number wins, an older one not.
    got.insert(sign(&network, Unit::Ports(id(3)), 10, 3));
    assert!(!have.take(&got, &network, may), "the same");
    got.insert(sign(&network, Unit::Ports(id(3)), 11, 3));
    assert!(have.take(&got, &network, may));
    assert_eq!(have.seq(&Unit::Ports(id(3))), 11);
    got.insert(sign(&network, Unit::Ports(id(3)), 9, 3));
    assert!(!have.take(&got, &network, may));
    // One that does not sign the unit as it is never.
    let mut other = network.clone();
    other.site_mut(id(3)).unwrap().ports.tunnel = Some(51900);
    got.insert(sign(&other, Unit::Ports(id(3)), 12, 3));
    assert!(!have.take(&got, &network, may));
}

#[test]
fn the_history_of_removed_sites_stays_bounded() {
    let old = network();
    let mut records = signed(&old, 10);
    let mut new = old.clone();
    new.revision = 11;
    new.sites.retain(|s| s.id != id(3));
    records.insert(sign(&new, Unit::Site(id(3)), 11, 1));
    records.insert(sign(&new, Unit::Identity(id(5), id(6)), 11, 1));
    records.settle(&new);
    assert!(records.get(&Unit::Site(id(3))).is_some(), "the tombstone");
    assert!(records.get(&Unit::Name(id(3))).is_none());
    assert!(records.get(&Unit::Identity(id(5), id(6))).is_some());
    assert!(records.missing(&new, id(1)).is_empty());
    // Another server gets them; a client only those its own sites signed.
    let view = crate::view::view_for(&new, id(2));
    assert!(
        records
            .for_view(&view, id(2))
            .get(&Unit::Site(id(3)))
            .is_some()
    );
    let mut client = new.clone();
    client.site_mut(id(2)).unwrap().uplink = Some(id(4));
    let view = crate::view::view_for(&client, id(2));
    assert!(
        records
            .for_view(&view, id(2))
            .get(&Unit::Site(id(3)))
            .is_none()
    );
}
