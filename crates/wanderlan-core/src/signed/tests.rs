use std::net::Ipv4Addr;

use super::*;
use crate::config::{Changes, VlanSet};
use crate::signed;

mod named;

const RANDOM: [u8; RANDOM_LEN] = [3; RANDOM_LEN];
/// Nothing added by a change of the checking site.
static NONE: BTreeSet<Unit> = BTreeSet::new();
/// No record a change of the checking site replaced.
static NO_RECORDS: Records = Records(BTreeMap::new());
/// Nothing a change of the checking site changed.
static NO_CHANGES: BTreeMap<Unit, u64> = BTreeMap::new();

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
        takeback: Takeback::None,
        relayed: false,
        added: &NONE,
        changed: &NO_CHANGES,
        before: &NO_RECORDS,
        names: None,
        pruned: 0,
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
    // Its port forwards are part of it, each field (also a name).
    let forward = crate::config::Forward::new(
        10,
        crate::config::ForwardProto::Tcp,
        crate::config::PortRange::single(443),
        "10.10.0.5".parse().unwrap(),
    );
    let mut forwarded = network.clone();
    forwarded.site_mut(id(3)).unwrap().forward.push(forward);
    assert_eq!(
        records.missing(&forwarded, id(4)),
        vec![Unit::Tunnel(id(3))]
    );
    let mut named = forwarded.clone();
    named.site_mut(id(3)).unwrap().forward[0].name = Some("nas".into());
    let tunnel = Unit::Tunnel(id(3));
    assert_ne!(content(&named, &tunnel), content(&forwarded, &tunnel));
    let mut copied = network.clone();
    copy_unit(&named, &mut copied, &tunnel);
    assert_eq!(content(&copied, &tunnel), content(&named, &tunnel));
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
fn a_plain_tunnel_keeps_its_content_and_its_signatures() {
    let network = network();
    let tunnel = Unit::Tunnel(id(3));
    // As versions without encryption sign it.
    assert_eq!(
        content(&network, &tunnel).unwrap(),
        "vlans=- online=true changes=server breakout= forward= maps="
    );
    let record = sign(&network, tunnel, 10, 1);
    let mut encrypted = network.clone();
    encrypted.set_tunnel_encrypted(id(1), id(3), true);
    assert!(
        content(&encrypted, &tunnel)
            .unwrap()
            .ends_with(" maps= encrypted=1")
    );
    assert!(!record.verifies(&encrypted), "part of the tunnel");
    let mut copied = network.clone();
    copy_unit(&encrypted, &mut copied, &tunnel);
    assert!(copied.site(id(3)).unwrap().encrypted);
    copied.set_tunnel_encrypted(id(3), id(1), false);
    assert!(record.verifies(&copied));
}

/// The encryption of a tunnel between servers is a unit of its own: the
/// records of the network stay, every server signs it.
#[test]
fn every_server_signs_the_encryption_of_a_tunnel_between_servers() {
    let old = network();
    let stored = signed(&old, 10);
    let pair = Unit::Encrypted(crate::config::site_pair(id(1), id(4)));
    assert_eq!(Unit::parse(&pair.to_string()), Some(pair));
    assert_eq!(content(&old, &pair), None);
    let mut new = old.clone();
    new.revision = 11;
    new.set_tunnel_encrypted(id(4), id(1), true);
    assert_eq!(content(&new, &pair).as_deref(), Some("on"));
    assert_eq!(changes(&old, &new, &[]), vec![pair]);
    assert!(stored.missing(&new, id(2)) == vec![pair], "the rest holds");
    // b, a server, switches the tunnel of a and d; c, a client, may not.
    let mut received = stored.clone();
    received.insert(sign(&new, pair, 11, 3));
    let found = check(&change(&old, &new, &received, &stored, 2));
    assert_eq!(found.problems.len(), 1, "{:?}", found.problems);
    received.insert(sign(&new, pair, 11, 4));
    let found = check(&change(&old, &new, &received, &stored, 2));
    assert!(found.problems.is_empty(), "{:?}", found.problems);
    // Off again: a tombstone of the pair, kept as history.
    let mut after = stored.clone();
    after.insert(sign(&new, pair, 11, 4));
    let mut off = new.clone();
    off.revision = 12;
    off.set_tunnel_encrypted(id(1), id(4), false);
    let mut received = after.clone();
    received.insert(sign(&off, pair, 12, 2));
    assert!(
        check(&change(&new, &off, &received, &after, 1))
            .problems
            .is_empty()
    );
    let tombstone = received.get(&pair).unwrap();
    assert!(tombstone.is_tombstone(&off) && tombstone.verifies(&off));
    let mut kept = received.clone();
    kept.settle(&off);
    assert!(kept.get(&pair).is_some());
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
    // Its server a (c joined again through it, the new key consents):
    // taken.
    let mut received = stored.clone();
    let mut record = sign(&new, Unit::Identity(id(3), id(9)), 11, 1);
    received.insert(record.clone());
    assert_eq!(
        check(&change(&old, &new, &received, &stored, 4)).problems,
        ["\"a\" gives site \"c\" another identity without the consent of the new key"]
    );
    record.proof = Some(key(9).sign(&[&takeover_message(id(3), id(9))], &RANDOM));
    received.insert(record);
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
        takeback: Takeback::All,
        ..change(&renamed, &back, &stored, &mine, 3)
    };
    assert!(check(&from_uplink).problems.is_empty());
    let found = check(&Change {
        takeback: Takeback::None,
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

/// What a client takes on trust is its uplink's word: not a change that a
/// client below it passes on, and never other settings of `[network]` than
/// its VLANs (nobody changes those, also by the rights in a new network).
#[test]
fn a_client_takes_on_trust_only_what_its_uplink_gives() {
    // x (5), a client of c.
    let mut full = network();
    full.sites.push(Site {
        id: id(5),
        uplink: Some(id(3)),
        ..Site::new("x", Ipv4Addr::new(10, 0, 0, 5))
    });
    let view = crate::view::view_for(&full, id(3));
    let stored = signed(&full, 10).for_view(&view, id(3));
    // The VLANs of the network, signed by a key no site has.
    let mut vlans = view.clone();
    vlans.revision = 11;
    vlans.vlans = VlanSet::from_range(10, 30);
    let mut received = stored.clone();
    received.insert(sign(&vlans, Unit::Network, 11, 9));
    let from_uplink = change(&view, &vlans, &received, &stored, 3);
    assert!(check(&from_uplink).problems.is_empty());
    let passed_on = Change {
        relayed: true,
        ..from_uplink
    };
    let found = check(&passed_on);
    assert_eq!(found.problems.len(), 1, "{:?}", found.problems);
    assert!(
        found.problems[0].ends_with("may not change the VLANs and settings of the network"),
        "{:?}",
        found.problems
    );
    assert!(!found.signed.contains(&Unit::Network));
    // Its MSS, signed by b (a server it does not see), from its uplink.
    let mut mss = view.clone();
    mss.revision = 11;
    mss.mss = Some(1300);
    let mut received = stored.clone();
    received.insert(sign(&mss, Unit::Network, 11, 2));
    let found = check(&change(&view, &mss, &received, &stored, 3));
    assert_eq!(found.problems.len(), 1, "{:?}", found.problems);
    // A server without a valid record of its own (a file put back by hand)
    // judges by the rights in the new network: the settings too, but not
    // from a client that passes on a change.
    let mut settings = network();
    settings.revision = 11;
    settings.mss = Some(1300);
    let mut received = Records::default();
    received.insert(sign(&settings, Unit::Network, 11, 2));
    let plain = network();
    let put_back = change(&plain, &settings, &received, &NO_RECORDS, 4);
    assert!(check(&put_back).problems.is_empty());
    let found = check(&Change {
        relayed: true,
        ..put_back
    });
    assert_eq!(found.problems.len(), 1, "{:?}", found.problems);
    let mut vlans = network();
    vlans.revision = 11;
    vlans.vlans = VlanSet::from_range(10, 30);
    received.insert(sign(&vlans, Unit::Network, 11, 2));
    let found = check(&change(&network(), &vlans, &received, &NO_RECORDS, 4));
    assert!(found.problems.is_empty(), "{:?}", found.problems);
}

#[test]
fn records_are_taken_from_sites_that_may_sign_them() {
    let mut network = network();
    network.revision = 12;
    let mut have = signed(&network, 10);
    let may = |r: &Record| policy::authorized(&network, &network, &r.unit, r.signer);
    // b signs the ports of c: only c may.
    let mut got = Records::default();
    got.insert(sign(&network, Unit::Ports(id(3)), 10, 2));
    assert!(!have.take(&got, &network, &Names::default(), 10, may));
    // c anew: a higher number wins, an older one not.
    got.insert(sign(&network, Unit::Ports(id(3)), 10, 3));
    assert!(
        !have.take(&got, &network, &Names::default(), 10, may),
        "the same"
    );
    got.insert(sign(&network, Unit::Ports(id(3)), 11, 3));
    assert!(have.take(&got, &network, &Names::default(), 11, may));
    assert_eq!(have.seq(&Unit::Ports(id(3))), 11);
    got.insert(sign(&network, Unit::Ports(id(3)), 9, 3));
    assert!(!have.take(&got, &network, &Names::default(), 10, may));
    // One that does not sign the unit as it is never.
    let mut other = network.clone();
    other.site_mut(id(3)).unwrap().ports.tunnel = Some(51900);
    got.insert(sign(&other, Unit::Ports(id(3)), 12, 3));
    assert!(!have.take(&got, &network, &Names::default(), 12, may));
}

/// The rights take a key that no site has for a server (it is on no
/// client's way up). Its record fills a part without a valid one at most (a
/// server removed since signed it): a valid record gives way only to one of
/// its own signer or of a site of the network, also one learned late. And
/// such a key changes no part.
#[test]
fn a_key_that_no_site_has_replaces_no_valid_record() {
    let mut network = network();
    network.revision = 12;
    let have = signed(&network, 10);
    fn may(n: &Network) -> impl Fn(&Record) -> bool + '_ {
        move |r| policy::authorized(n, n, &r.unit, r.signer)
    }
    let names = Names::default();
    // The parts of d, a server, signed anew by such a key.
    let parts = [
        Unit::Site(id(4)),
        Unit::Tunnel(id(4)),
        Unit::OwnVlans(id(4)),
    ];
    let mut got = Records::default();
    for unit in parts {
        got.insert(sign(&network, unit, 11, 9));
    }
    assert!(got.iter().all(may(&network)), "the rights of a server");
    let mut kept = have.clone();
    assert!(!kept.take(&got, &network, &names, 12, may(&network)));
    assert_eq!(kept, have);
    // Where d's tunnel has no record: filled; its signer signs it anew.
    let tunnel = Unit::Tunnel(id(4));
    let mut gap = have.clone();
    gap.0.remove(&tunnel);
    assert!(gap.take(&got, &network, &names, 12, may(&network)));
    assert_eq!(gap.get(&tunnel).map(|r| r.signer), Some(id(9)));
    let mut again = Records::default();
    again.insert(sign(&network, tunnel, 12, 9));
    assert!(gap.take(&again, &network, &names, 12, may(&network)));
    assert_eq!(gap.seq(&tunnel), 12);
    // Once the server (9) is a site here, it signs anew as any other.
    let mut grown = network.clone();
    grown.sites.push(Site {
        id: id(9),
        ..Site::new("u", Ipv4Addr::new(10, 0, 0, 9))
    });
    let mut kept = have.clone();
    assert!(kept.take(&got, &grown, &names, 12, may(&grown)));
    assert_eq!(kept.get(&tunnel).map(|r| r.signer), Some(id(9)));
    // A change of d's tunnel it signed: refused.
    let mut offline = network.clone();
    offline.revision = 13;
    offline.site_mut(id(4)).unwrap().online = false;
    let mut received = have.clone();
    received.insert(sign(&offline, tunnel, 13, 9));
    let found = check(&change(&network, &offline, &received, &have, 1));
    assert_eq!(found.problems.len(), 1, "{:?}", found.problems);
    assert!(!found.signed.contains(&tunnel));
}

/// A record numbered after the revision it comes with would hold a unit
/// for good (every later change numbers below it); a tombstone of a key no
/// site has would push real ones out of the history.
#[test]
fn a_record_numbered_too_high_or_a_foreign_tombstone_is_not_taken() {
    let network = network();
    let mut have = signed(&network, 10);
    let may = |r: &Record| policy::authorized(&network, &network, &r.unit, r.signer);
    let mut got = Records::default();
    got.insert(sign(&network, Unit::Ports(id(3)), u64::MAX, 3));
    assert!(
        !have.take(&got, &network, &Names::default(), u64::MAX, may),
        "above our revision"
    );
    let mut got = Records::default();
    got.insert(sign(&network, Unit::Ports(id(3)), 10, 3));
    got.insert(sign(&network, Unit::Ports(id(3)), 11, 3));
    assert!(
        !have.take(&got, &network, &Names::default(), 10, may),
        "above the one it came with"
    );
    // A tombstone of a site that is not there, by a key no site has: not
    // history. By a site of the network (numbered within): taken.
    let mut got = Records::default();
    got.insert(sign(&network, Unit::Site(id(8)), 10, 9));
    assert!(!have.take(&got, &network, &Names::default(), 10, may));
    got.insert(sign(&network, Unit::Site(id(8)), u64::MAX, 2));
    assert!(!have.take(&got, &network, &Names::default(), u64::MAX, may));
    got.insert(sign(&network, Unit::Site(id(8)), 10, 2));
    assert!(have.take(&got, &network, &Names::default(), 10, may));
    // A change signed for a later revision is refused, and nothing numbered
    // above the network stays.
    let mut new = network.clone();
    new.site_mut(id(3)).unwrap().ports.control = Some(52000);
    let mut received = have.clone();
    received.insert(sign(&new, Unit::Ports(id(3)), u64::MAX, 3));
    let found = check(&change(&network, &new, &received, &have, 4));
    assert_eq!(found.problems.len(), 1, "{:?}", found.problems);
    have.insert(sign(&new, Unit::Ports(id(3)), u64::MAX, 3));
    have.settle(&new);
    assert!(have.get(&Unit::Ports(id(3))).is_none());
}

/// A server whose own change was lost (or a client taking its uplink's
/// network) lets what it signed go back to an older signed state, but
/// takes no unsigned change of it.
#[test]
fn a_forged_takeback_is_refused() {
    let old = network();
    let stored = signed(&old, 10);
    // a's own change (its ports), c's tunnel by a: newer records here.
    let mut mine = old.clone();
    mine.revision = 11;
    mine.site_mut(id(1)).unwrap().ports.control = Some(52000);
    let mut ours = stored.clone();
    ours.insert(sign(&mine, Unit::Ports(id(1)), 11, 1));
    // The newer network of another server sets a's ports back to their
    // signed state: taken, also older.
    let mut back = old.clone();
    back.revision = 12;
    let found = check(&Change {
        takeback: Takeback::All,
        ..change(&mine, &back, &stored, &ours, 1)
    });
    assert!(found.problems.is_empty(), "{:?}", found.problems);
    // Ports of a and the tunnel of c (a's client) it made up, unsigned:
    // refused, also on a takeback.
    let mut forged = back.clone();
    forged.site_mut(id(1)).unwrap().ports.control = Some(52999);
    forged.site_mut(id(3)).unwrap().online = false;
    let found = check(&Change {
        takeback: Takeback::All,
        ..change(&mine, &forged, &stored, &ours, 1)
    });
    assert_eq!(found.problems.len(), 2, "{:?}", found.problems);
    assert!(
        found
            .problems
            .iter()
            .all(|p| p.ends_with("without a signature"))
    );
    // A site a added itself goes again without a tombstone only where its
    // change added it.
    let mut added = mine.clone();
    added.sites.push(Site {
        id: id(7),
        uplink: Some(id(1)),
        ..Site::new("g", Ipv4Addr::new(10, 0, 0, 7))
    });
    let mut with_g = ours.clone();
    for unit in Unit::of_site(id(7)) {
        with_g.insert(sign(&added, unit, 11, 1));
    }
    let own: BTreeSet<Unit> = [Unit::Site(id(7))].into();
    let gone = Change {
        takeback: Takeback::All,
        added: &own,
        ..change(&added, &back, &stored, &with_g, 1)
    };
    assert!(
        check(&gone).problems.is_empty(),
        "{:?}",
        check(&gone).problems
    );
    let not_own = Change {
        added: &NONE,
        ..gone
    };
    assert_eq!(check(&not_own).problems.len(), 1);
}

/// A box that joins takes other ports at once (another network of its box
/// has them): its own change, numbered with the revision it makes, which
/// its server takes; set back by its server, it takes the state of the join
/// it had (signed by its server as the inviting site).
#[test]
fn a_site_that_joins_moves_its_ports_and_both_ends_agree() {
    let old = network();
    let stored = signed(&old, 10);
    // a admits x as its client and signs all of it.
    let mut joined = old.clone();
    joined.revision = 11;
    joined.sites.push(Site {
        id: id(5),
        uplink: Some(id(1)),
        changes: Changes::Server,
        ..Site::new("x", Ipv4Addr::new(10, 0, 0, 5))
    });
    let mut at_a = stored.clone();
    for unit in Unit::of_site(id(5)) {
        at_a.insert(sign(&joined, unit, 11, 1));
    }
    let found = check(&change(&old, &joined, &at_a, &stored, 2));
    assert!(found.problems.is_empty(), "{:?}", found.problems);
    // x moves its ports, its revision on.
    let view = crate::view::view_for(&joined, id(5));
    let move_ports = |n: &Network| {
        let mut n = n.clone();
        n.revision = 12;
        n.site_mut(id(5)).unwrap().ports.control = Some(51831);
        n
    };
    let (moved, moved_full) = (move_ports(&view), move_ports(&joined));
    let mut at_x = at_a.for_view(&view, id(5));
    at_x.insert(sign(&moved, Unit::Ports(id(5)), 12, 5));
    // a takes it over from x.
    let pushed = Change {
        relayed: true,
        ..change(&joined, &moved_full, &at_x, &at_a, 1)
    };
    let found = check(&pushed);
    assert!(found.problems.is_empty(), "{:?}", found.problems);
    // Numbered 0 (as a part never signed), it would go back: refused.
    let mut zero = at_x.clone();
    zero.insert(sign(&moved, Unit::Ports(id(5)), 0, 5));
    assert_eq!(
        check(&Change {
            received: &zero,
            ..pushed
        })
        .problems
        .len(),
        1
    );
    // a sets it back to the join: x takes the state it had before its
    // change, and a's signature for nothing else of its own.
    let mut kept = Records::default();
    kept.insert(at_a.get(&Unit::Ports(id(5))).unwrap().clone());
    let mut back = view.clone();
    back.revision = 13;
    let from_a = at_a.for_view(&view, id(5));
    let takeback = Change {
        takeback: Takeback::All,
        before: &kept,
        ..change(&moved, &back, &from_a, &at_x, 5)
    };
    let found = check(&takeback);
    assert!(found.problems.is_empty(), "{:?}", found.problems);
    let found = check(&Change {
        before: &NO_RECORDS,
        ..takeback
    });
    assert_eq!(found.problems.len(), 1, "{:?}", found.problems);
}

/// A server may give another server another identity only with the
/// consent of the new key (the box that joined again through it), or the
/// old key itself changes it.
#[test]
fn a_server_rekeys_another_server_only_with_the_consent_of_the_new_key() {
    let old = network();
    let stored = signed(&old, 10);
    // b gives d (a server) a key of its own.
    let mut new = old.clone();
    new.revision = 11;
    new.rekey(id(4), id(9));
    let mut received = stored.clone();
    received.insert(sign(&new, Unit::Identity(id(4), id(9)), 11, 2));
    for unit in signed::carried(&new, id(9)) {
        received.insert(sign(&new, unit, 11, 2));
    }
    let found = check(&change(&old, &new, &received, &stored, 1));
    assert_eq!(
        found.problems,
        ["\"b\" gives site \"d\" another identity without the consent of the new key"]
    );
    assert!(found.doubtful.contains(&id(9)));
    // A consent made with another key than the new one: the same.
    let mut record = sign(&new, Unit::Identity(id(4), id(9)), 11, 2);
    record.proof = Some(key(2).sign(&[&takeover_message(id(4), id(9))], &RANDOM));
    received.insert(record.clone());
    assert_eq!(
        check(&change(&old, &new, &received, &stored, 1))
            .problems
            .len(),
        1
    );
    // With the consent of the new key (it joined again through b): taken.
    record.proof = Some(key(9).sign(&[&takeover_message(id(4), id(9))], &RANDOM));
    received.insert(record.clone());
    let found = check(&change(&old, &new, &received, &stored, 1));
    assert!(found.problems.is_empty(), "{:?}", found.problems);
    // The consent reads back from the record line.
    assert_eq!(Record::parse_line(&record.line()), Some(record));
    // The old key itself may change it.
    let mut received = stored.clone();
    received.insert(sign(&new, Unit::Identity(id(4), id(9)), 11, 4));
    assert!(
        check(&change(&old, &new, &received, &stored, 1))
            .problems
            .is_empty()
    );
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

/// A server removes the limit of the tunnel to its client: the client gets
/// the tombstone with its view (its uplink is in it) and takes the change.
#[test]
fn a_client_takes_the_removal_of_the_limit_of_its_tunnel() {
    let mut full = network();
    full.set_tunnel_limit(id(1), id(3), Some(VlanSet::from_range(10, 20)));
    let stored_full = signed(&full, 10);
    let view = crate::view::view_for(&full, id(3));
    let stored = stored_full.for_view(&view, id(3));
    let limit = Unit::Limit(crate::config::site_pair(id(1), id(3)));
    assert!(stored.get(&limit).is_some());
    let mut removed = full.clone();
    removed.revision = 11;
    removed.set_tunnel_limit(id(1), id(3), None);
    let mut records = stored_full.clone();
    records.insert(sign(&removed, limit, 11, 1));
    let now = crate::view::view_for(&removed, id(3));
    let received = records.for_view(&now, id(3));
    assert!(received.get(&limit).is_some(), "the tombstone comes along");
    let found = check(&Change {
        takeback: Takeback::All,
        ..change(&view, &now, &received, &stored, 3)
    });
    assert!(found.problems.is_empty(), "{:?}", found.problems);
    assert!(found.signed.contains(&limit));
    let mut kept = stored.clone();
    assert!(
        kept.take(&received, &now, &Names::default(), now.revision, |r| {
            found.signed.contains(&r.unit)
        })
    );
    kept.settle(&now);
    assert!(kept.get(&limit).is_some(), "kept as history");
}

/// A client may not fill the history with tombstones of sites and tunnels
/// that never were (they would push the real ones out): none is taken, a
/// real one of a server is.
#[test]
fn made_up_tombstones_of_a_client_are_not_taken() {
    let network = network();
    let mut have = signed(&network, 10);
    let may = |r: &Record| signed::may_sign(&network, id(1), r, false);
    let mut flood = Records::default();
    for n in 0..20u16 {
        let mut bytes = [7u8; 32];
        bytes[..2].copy_from_slice(&n.to_be_bytes());
        let made_up = SiteId::from_bytes(bytes);
        flood.insert(sign(&network, Unit::Site(made_up), 10, 3));
        let pair = crate::config::site_pair(made_up, id(3));
        flood.insert(sign(&network, Unit::Limit(pair), 10, 3));
    }
    assert!(!have.take(&flood, &network, &Names::default(), 10, may));
    flood.insert(sign(&network, Unit::Site(id(8)), 10, 2));
    assert!(have.take(&flood, &network, &Names::default(), 10, may));
    have.settle(&network);
    assert!(have.get(&Unit::Site(id(8))).is_some(), "b's tombstone");
    assert_eq!(have.len(), units(&network).len() + 1);
}

/// The newer network of another server replaces a change of this server:
/// what that change changed goes back to the state before it, but nothing
/// else this site signed (the tunnel of its client) to an older state, and
/// nothing to one older than before the change.
#[test]
fn a_lost_change_goes_back_only_where_it_changed() {
    let old = network();
    let stored = signed(&old, 10);
    // a changes its ports; the others have not taken it.
    let mut mine = old.clone();
    mine.revision = 11;
    mine.site_mut(id(1)).unwrap().ports.control = Some(52000);
    let mut ours = stored.clone();
    ours.insert(sign(&mine, Unit::Ports(id(1)), 11, 1));
    let changed: BTreeMap<Unit, u64> = [(Unit::Ports(id(1)), 10)].into();
    // b's newer network without it: the ports go back.
    let mut theirs = old.clone();
    theirs.revision = 12;
    let lost = Change {
        takeback: Takeback::Changed,
        changed: &changed,
        ..change(&mine, &theirs, &stored, &ours, 1)
    };
    let found = check(&lost);
    assert!(found.problems.is_empty(), "{:?}", found.problems);
    // With c's tunnel at an older state a signed: refused (only the uplink
    // of a client may set back everything).
    let mut older = old.clone();
    older.site_mut(id(3)).unwrap().online = false;
    let mut replay = theirs.clone();
    replay.site_mut(id(3)).unwrap().online = false;
    let mut received = stored.clone();
    received.insert(sign(&older, Unit::Tunnel(id(3)), 5, 1));
    let replayed = Change {
        new: &replay,
        received: &received,
        ..lost
    };
    let found = check(&replayed);
    assert_eq!(found.problems.len(), 1, "{:?}", found.problems);
    assert!(
        found.problems[0].contains("goes back to an older signed state"),
        "{:?}",
        found.problems
    );
    assert!(
        check(&Change {
            takeback: Takeback::All,
            ..replayed
        })
        .problems
        .is_empty()
    );
    // Its ports to a state older than before the change: refused.
    let mut ports = theirs.clone();
    ports.site_mut(id(1)).unwrap().ports.control = Some(51999);
    let mut received = stored.clone();
    received.insert(sign(&ports, Unit::Ports(id(1)), 4, 1));
    let found = check(&Change {
        new: &ports,
        received: &received,
        ..lost
    });
    assert_eq!(found.problems.len(), 1, "{:?}", found.problems);
}

/// 300 sites removed at once: their tombstones stay together, so that
/// every site takes the removal, and go together once newer ones came.
#[test]
fn many_sites_removed_at_once_keep_all_their_tombstones() {
    let many = |from: u32, count: u32| -> Vec<SiteId> {
        (from..from + count)
            .map(|n| {
                let mut bytes = [7; 32];
                bytes[..4].copy_from_slice(&n.to_be_bytes());
                SiteId::from_bytes(bytes)
            })
            .collect()
    };
    let gone = many(0, 300);
    let mut old = network();
    for (n, site) in (1..).zip(&gone) {
        old.sites.push(Site {
            id: *site,
            uplink: Some(id(1)),
            ..Site::new(&format!("s{n}"), Ipv4Addr::from_bits(0xac10_0000 + n))
        });
    }
    let stored = signed(&network(), 10);
    let mut new = network();
    new.revision = 11;
    let mut records = stored.clone();
    for site in &gone {
        records.insert(sign(&new, Unit::Site(*site), 11, 1));
    }
    records.settle(&new);
    let takes = |received: &Records| check(&change(&old, &new, received, &stored, 2)).problems;
    assert_eq!(takes(&records), [""; 0]);
    // b passes it on.
    let mut passed_on = stored.clone();
    let may = |r: &Record| signed::may_sign(&new, id(2), r, false);
    assert!(passed_on.take(&records, &new, &Names::default(), 11, may));
    passed_on.settle(&new);
    assert_eq!(takes(&passed_on), [""; 0]);
    // So after a later removal, until there are as many newer ones.
    let left = |later: u32| {
        let mut network = new.clone();
        network.revision = 11 + u64::from(later);
        let mut records = records.clone();
        for (seq, site) in (12..).zip(many(300, later)) {
            records.insert(sign(&network, Unit::Site(site), seq, 1));
        }
        records.settle(&network);
        let first = records.iter().filter(|r| r.seq == 11).count();
        (first, records.len() - units(&network).len() - first)
    };
    assert_eq!(left(1), (300, 1));
    assert_eq!(left(256), (0, 256));
    // One change is no way to fill the history.
    let mut flood = stored.clone();
    for site in many(0, 1100) {
        flood.insert(sign(&new, Unit::Site(site), 11, 1));
    }
    flood.settle(&new);
    assert_eq!(flood.len(), units(&new).len() + HISTORY_MAX);
}

/// A site removed so long ago that its tombstone left the history comes
/// back only with a newer signature than the history let go: not with its
/// old records. And a part signed here comes only with a newer number: the
/// same number with another content is another state (one taken back).
#[test]
fn a_part_comes_back_only_with_a_newer_signature() {
    let x = Site {
        id: id(5),
        uplink: Some(id(1)),
        ..Site::new("x", Ipv4Addr::new(10, 0, 0, 5))
    };
    let mut with_x = network();
    with_x.sites.push(x.clone());
    let old = signed(&with_x, 10);
    // x is removed at 11, then many others: its tombstone goes.
    let mut now = network();
    now.revision = 11 + HISTORY as u64;
    let mut stored = signed(&network(), 10);
    stored.insert(sign(&now, Unit::Site(id(5)), 11, 1));
    for (seq, n) in (12..).zip(0..HISTORY as u16) {
        let mut bytes = [7u8; 32];
        bytes[..2].copy_from_slice(&n.to_be_bytes());
        stored.insert(sign(&now, Unit::Site(SiteId::from_bytes(bytes)), seq, 1));
    }
    let pruned = stored.settle(&now);
    assert_eq!(pruned, 11);
    assert!(stored.get(&Unit::Site(id(5))).is_none(), "pruned");
    // x again, as it was, with its old records.
    let mut again = now.clone();
    again.revision += 1;
    again.sites.push(x);
    let mut received = stored.clone();
    for unit in Unit::of_site(id(5)) {
        received.insert(old.get(&unit).unwrap().clone());
    }
    let back = |received: &Records| {
        check(&Change {
            pruned,
            ..change(&now, &again, received, &stored, 2)
        })
    };
    let found = back(&received);
    assert_eq!(found.problems.len(), 5, "{:?}", found.problems);
    // Added anew, it is signed anew.
    for unit in Unit::of_site(id(5)) {
        received.insert(sign(&again, unit, again.revision, 1));
    }
    let found = back(&received);
    assert!(found.problems.is_empty(), "{:?}", found.problems);
    // c's tunnel, signed here (a) at 11; the network with another state
    // at 11.
    let base = network();
    let mut offline = base.clone();
    offline.revision = 11;
    offline.site_mut(id(3)).unwrap().online = false;
    let mut here = signed(&base, 10);
    here.insert(sign(&offline, Unit::Tunnel(id(3)), 11, 1));
    let mut other = base.clone();
    other.revision = 12;
    other.site_mut(id(3)).unwrap().vlans = Some(VlanSet::from_range(10, 20));
    let mut received = here.clone();
    received.insert(sign(&other, Unit::Tunnel(id(3)), 11, 1));
    let found = check(&change(&offline, &other, &received, &here, 1));
    assert_eq!(found.problems.len(), 1, "{:?}", found.problems);
    // A newer number: taken.
    received.insert(sign(&other, Unit::Tunnel(id(3)), 12, 1));
    let found = check(&change(&offline, &other, &received, &here, 1));
    assert!(found.problems.is_empty(), "{:?}", found.problems);
}

/// A site whose own state of the network is not signed (an old copy of
/// `network.toml` put back by hand, without the settings of the network)
/// takes the network of a server or its uplink as it is, its settings too;
/// not from a client that passes on a change.
#[test]
fn an_old_copy_put_back_takes_the_network_with_its_settings() {
    let mut network = network();
    network.revision = 11;
    network.mss = Some(1300);
    network.commit_timeout = std::time::Duration::from_secs(90);
    let received = signed(&network, 11);
    let mut copy = crate::config::Network::new(VlanSet::from_range(10, 50));
    copy.sites = network.sites.clone();
    copy.set_tunnel_limit(id(1), id(2), Some(VlanSet::from_range(10, 20)));
    let stored = signed(&network, 11);
    let found = check(&change(&copy, &network, &received, &stored, 4));
    assert!(found.problems.is_empty(), "{:?}", found.problems);
    let passed_on = check(&Change {
        relayed: true,
        ..change(&copy, &network, &received, &stored, 4)
    });
    assert!(!passed_on.problems.is_empty());
}

/// The same number is no older state where this site may not change the part
/// (any more): it signed that when it put two networks together, or before it
/// became a client.
#[test]
fn a_part_this_site_may_not_change_is_taken_with_the_same_number() {
    // b signed the tunnel of a's client c; a made c a server meanwhile.
    let old = network();
    let mut here = signed(&old, 10);
    here.insert(sign(&old, Unit::Tunnel(id(3)), 11, 2));
    let mut new = old.clone();
    new.revision = 12;
    let c = new.site_mut(id(3)).unwrap();
    (c.uplink, c.online) = (None, false);
    let mut received = here.clone();
    for unit in [Unit::Site(id(3)), Unit::Tunnel(id(3))] {
        received.insert(sign(&new, unit, 11, 1));
    }
    let found = check(&change(&old, &new, &received, &here, 2));
    assert!(found.problems.is_empty(), "{:?}", found.problems);
    // d changed its VLANs; a made it a client that may not do that.
    let mut old = network();
    old.site_mut(id(4)).unwrap().vlans = Some(VlanSet::from_range(10, 20));
    let mut here = signed(&old, 10);
    here.insert(sign(&old, Unit::Tunnel(id(4)), 11, 4));
    for changes in [Changes::Server, Changes::Both] {
        let mut new = network();
        new.revision = 12;
        let d = new.site_mut(id(4)).unwrap();
        (d.uplink, d.changes) = (Some(id(1)), changes);
        let mut received = here.clone();
        for unit in [Unit::Site(id(4)), Unit::Tunnel(id(4))] {
            received.insert(sign(&new, unit, 11, 1));
        }
        let found = check(&change(&old, &new, &received, &here, 4));
        let refused = usize::from(changes == Changes::Both);
        assert_eq!(found.problems.len(), refused, "{:?}", found.problems);
    }
}

/// Two servers change one part from the same revision and sign it with the
/// same number; the one that merges both keeps the other's. A third server
/// that took the first takes the merged network: the same number, signed
/// elsewhere, is no state it signed and took back.
#[test]
fn a_merge_of_two_changes_with_the_same_number_is_taken_elsewhere() {
    let base = network();
    let mut by_a = base.clone();
    by_a.revision = 11;
    by_a.site_mut(id(4)).unwrap().online = false;
    let mut by_b = base.clone();
    by_b.revision = 11;
    by_b.site_mut(id(4)).unwrap().vlans = Some(VlanSet::from_range(10, 20));
    // d took a's change.
    let mut here = signed(&base, 10);
    here.insert(sign(&by_a, Unit::Tunnel(id(4)), 11, 1));
    let mut merged = by_b.clone();
    merged.revision = 12;
    let mut received = here.clone();
    received.insert(sign(&by_b, Unit::Tunnel(id(4)), 11, 2));
    let found = check(&change(&by_a, &merged, &received, &here, 4));
    assert!(found.problems.is_empty(), "{:?}", found.problems);
    // Where this site signed that number for another state: not newer.
    let found = check(&change(&by_a, &merged, &received, &here, 1));
    assert_eq!(found.problems.len(), 1, "{:?}", found.problems);
}

/// a with a second address, c its client over that family; every unit
/// signed by a.
fn with_second() -> (Network, Records) {
    let mut network = network();
    network.sites[0].second_address = Some("2001:db8::1".parse().unwrap());
    network.sites[2].address = "2001:db8:5::3".parse().unwrap();
    let records = signed(&network, 10);
    (network, records)
}

/// The second address has a signature of its own, only where there is one: a
/// network without is signed as before.
#[test]
fn a_second_address_is_a_unit_of_its_own() {
    assert!(
        units(&network())
            .iter()
            .all(|u| !matches!(u, Unit::SecondAddress(_)))
    );
    let (old, stored) = with_second();
    let unit = Unit::SecondAddress(id(1));
    assert_eq!(stored.len(), 1 + 4 * 5 + 1 + 1);
    assert_eq!(Unit::parse(&unit.to_string()), Some(unit));
    let mut new = old.clone();
    new.revision = 11;
    new.sites[0].second_address = Some("2001:db8::9".parse().unwrap());
    assert_eq!(stored.missing(&new, id(4)), vec![unit]);
    // Itself and every other server sign it, a client of it does not.
    for (by, taken) in [(1, true), (2, true), (3, false)] {
        let mut received = stored.clone();
        received.insert(sign(&new, unit, 11, by));
        let found = check(&change(&old, &new, &received, &stored, 4));
        assert_eq!(
            found.problems.is_empty(),
            taken,
            "{by}: {:?}",
            found.problems
        );
    }
    // Without a signature, or put back to the state before: refused.
    let found = check(&change(&old, &new, &stored, &stored, 4));
    assert_eq!(
        found.problems,
        ["the second address of site \"a\" changed without a signature"]
    );
    let mut after = stored.clone();
    after.insert(sign(&new, unit, 11, 1));
    let mut back = old.clone();
    back.revision = 12;
    assert!(
        !check(&change(&new, &back, &stored, &after, 4))
            .problems
            .is_empty()
    );
}

/// It goes with a signature too, which the sites keep: an old copy does not
/// bring it back.
#[test]
fn a_second_address_that_went_does_not_come_back() {
    let (mut old, _) = with_second();
    old.sites[2].address = Ipv4Addr::new(10, 0, 0, 3).into();
    let stored = signed(&old, 10);
    let unit = Unit::SecondAddress(id(1));
    let mut new = old.clone();
    new.revision = 11;
    new.sites[0].second_address = None;
    let unsigned = check(&change(&old, &new, &stored, &stored, 4));
    assert_eq!(unsigned.problems.len(), 1, "{:?}", unsigned.problems);
    let mut received = stored.clone();
    received.insert(sign(&new, unit, 11, 1));
    let found = check(&change(&old, &new, &received, &stored, 4));
    assert!(found.problems.is_empty(), "{:?}", found.problems);
    received.settle(&new);
    assert!(received.get(&unit).is_some(), "the tombstone");
    let mut back = old.clone();
    back.revision = 12;
    let found = check(&change(&new, &back, &stored, &received, 4));
    assert!(!found.problems.is_empty());
}

/// The client over the second family gets a view without it, and finds
/// nothing wrong with its server's address there: it is shown at another one
/// than its server signed.
#[test]
fn a_client_over_the_second_family_takes_its_view() {
    let (full, records) = with_second();
    let view = crate::view::view_for(&full, id(3));
    let given = records.for_view(&view, id(3));
    assert!(given.missing(&view, id(3)).is_empty());
    let mut now = full.clone();
    now.revision = 11;
    now.site_mut(id(3)).unwrap().vlans = Some(VlanSet::from_range(10, 12));
    let mut signed = records.clone();
    signed.insert(sign(&now, Unit::Tunnel(id(3)), 11, 1));
    let next = crate::view::view_for(&now, id(3));
    let received = signed.for_view(&next, id(3));
    let found = check(&Change {
        takeback: Takeback::All,
        ..change(&view, &next, &received, &given, 3)
    });
    assert!(found.problems.is_empty(), "{:?}", found.problems);
}
