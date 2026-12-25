//! The signatures that come with a network: from whom a site takes them over.
//! The daemons of the boxes, each with its files (see `lost_tests`).

use wanderlan_core::signed::{Record, Unit};
use wanderlan_core::xeddsa::RANDOM_LEN;

use super::lost_tests::{Daemon, TestBox, boxes};
use super::*;

/// The server s, its client c and x, a client of c: each daemon started
/// with its view.
fn chain(test: &str) -> ([TestBox; 3], [Daemon; 3]) {
    let (s, c, network) = boxes(test);
    let x = TestBox::new(test, "x");
    let network = format!(
        "{network}\n[site.x]\nid = \"{}\"\naddress = \"192.0.2.9\"\nserver = \"{}\"\n",
        x.id, c.id
    );
    let server = s.first(&network);
    let middle = c.first(&server.view_of(c.id));
    let below = x.first(&middle.view_of(x.id));
    ([s, c, x], [server, middle, below])
}

/// The tombstone of a site that is not there, signed by a key that no site
/// has, for `network` (at its revision).
fn made_up_tombstone(network: &Network) -> (Unit, String) {
    let stranger = Identity::from_secret([8; 32]);
    let unit = Unit::Site(Identity::from_secret([6; 32]).id());
    let record = Record::sign(&stranger, unit, network.revision, network, &[1; RANDOM_LEN]);
    (unit, format!("# wanderlan: {}\n", record.line()))
}

/// A client takes a part that is not its own on trust only from its uplink:
/// not from a client below it that sends the network it has.
#[tokio::test]
async fn a_client_takes_records_on_trust_only_from_its_uplink() {
    let ([s, c, x], [server, mut middle, mut below]) = chain("trust");
    let (unit, line) = made_up_tombstone(&middle.network());
    let text = format!("{line}{}", below.sends(c.id));
    let answer = middle.ctl.pushed_to_us(x.id, text).await;
    assert_eq!(answer, sync_net::PushAnswer::Ok, "{}", middle.said());
    assert!(middle.ctl.signing.records.get(&unit).is_none());
    // The same from its uplink: its word.
    let text = format!("{line}{}", server.view_of(c.id));
    middle.ctl.fetched(s.id, FetchMode::Replace, Ok(text)).await;
    assert!(
        middle.ctl.signing.records.get(&unit).is_some(),
        "{}",
        middle.said()
    );
}

/// The servers s and t and c, a client of s: each daemon started with its
/// network.
fn servers(test: &str) -> ([TestBox; 3], [Daemon; 3]) {
    let (s, c, t) = (
        TestBox::new(test, "s"),
        TestBox::new(test, "c"),
        TestBox::new(test, "t"),
    );
    let network = format!(
        "[network]\nvlans = \"10\"\nrevision = 5\n\n[site.s]\nid = \"{}\"\naddress = \"192.0.2.1\"\n\n[site.c]\nid = \"{}\"\naddress = \"192.0.2.2\"\nserver = \"{}\"\n\n[site.t]\nid = \"{}\"\naddress = \"192.0.2.3\"\n",
        s.id, c.id, s.id, t.id
    );
    let server = s.first(&network);
    let other = t.first(&network);
    let client = c.first(&server.view_of(c.id));
    ([s, c, t], [server, client, other])
}

/// A key that no site has replaces no valid record on the way through the
/// network: not at the server of a client that sends the same content with
/// the parts of its server signed anew so (its revision counted on), nor at
/// another server that fetches them from there (as from a server of an
/// older version, which took them). Records refused count no revision on.
#[tokio::test]
async fn a_key_that_no_site_has_replaces_no_valid_record_on_the_way() {
    let ([s, c, _t], [mut server, client, mut other]) = servers("continuity");
    let stranger = Identity::from_secret([8; 32]);
    let mut ahead = server.network();
    ahead.revision += 10;
    let lines = |units: &[Unit]| -> String {
        units
            .iter()
            .map(|u| Record::sign(&stranger, *u, ahead.revision, &ahead, &[1; RANDOM_LEN]))
            .map(|r| format!("# wanderlan: {}\n", r.line()))
            .collect()
    };
    // s has what c signed (its ports, at the revision both have).
    let text = with_records(
        render_network(&client.network()),
        &client.ctl.signing.records,
    );
    let answer = server.ctl.pushed_to_us(c.id, text).await;
    assert_eq!(answer, sync_net::PushAnswer::Ok, "{}", server.said());
    let mut view = client.network();
    view.revision = ahead.revision;
    let text = with_records(render_network(&view), &client.ctl.signing.records);
    // The ports of s, which only s signs: refused, and nothing counted on.
    let refused = lines(&[Unit::Ports(s.id)]);
    let answer = server
        .ctl
        .pushed_to_us(c.id, format!("{refused}{text}"))
        .await;
    assert_eq!(answer, sync_net::PushAnswer::Ok, "{}", server.said());
    assert_eq!(server.network().revision, 5, "{}", server.said());
    // The parts of s that the rights let a server sign.
    let parts = [Unit::Site(s.id), Unit::Tunnel(s.id), Unit::OwnVlans(s.id)];
    let forged = lines(&parts);
    let answer = server
        .ctl
        .pushed_to_us(c.id, format!("{forged}{text}"))
        .await;
    assert_eq!(answer, sync_net::PushAnswer::Ok, "{}", server.said());
    let signers = |d: &Daemon| -> Vec<SiteId> {
        parts
            .iter()
            .filter_map(|u| d.ctl.signing.records.get(u).map(|r| r.signer))
            .collect()
    };
    assert_eq!(signers(&server), [s.id; 3]);
    assert_eq!(server.network().revision, 5, "{}", server.said());
    // t fetches them from s, at that revision.
    let before = signers(&other);
    assert!(!before.contains(&stranger.id()));
    let text = with_records(render_network(&ahead), &server.ctl.signing.records);
    other
        .ctl
        .fetched(s.id, FetchMode::Replace, Ok(format!("{forged}{text}")))
        .await;
    assert_eq!(other.network().revision, ahead.revision, "{}", other.said());
    assert_eq!(signers(&other), before);
}

/// A client counts the revision of its server on by one at most with a
/// push of the same content, also one that sends its own part signed anew
/// further ahead, and a view far ahead is refused: another server that did
/// not fetch in between stays within a step of it.
#[tokio::test]
async fn a_push_counts_the_revision_of_the_server_on_by_one_at_most() {
    let ([_s, c, _t], [mut server, client, other]) = servers("one-step");
    let me = client.ctl.identity.clone().unwrap();
    for (round, ahead) in [view::CLIENT_AHEAD, config::MAX_REVISION_STEP]
        .into_iter()
        .enumerate()
    {
        let before = server.network().revision;
        let mut view = client.network();
        view.revision = before + ahead;
        let random = [u8::try_from(round).unwrap(); RANDOM_LEN];
        let ports = Record::sign(&me, Unit::Ports(c.id), view.revision, &view, &random);
        let text = with_records(render_network(&view), &client.ctl.signing.records);
        let text = format!("# wanderlan: {}\n{text}", ports.line());
        let answer = server.ctl.pushed_to_us(c.id, text).await;
        assert!(
            server.network().revision <= before + 1,
            "{answer:?} {}",
            server.said()
        );
    }
    assert!(server.network().revision <= other.network().revision + config::MAX_REVISION_STEP);
}

/// Nor does a client that sends views one after the other that change nothing
/// at its server, each other than the one it gets and as far ahead as a push
/// may be: past the client the server counts on once in a while only.
#[tokio::test]
async fn pushes_of_another_view_count_the_revision_on_once_in_a_while() {
    let ([_s, c, _t], [mut server, client, _other]) = servers("past-it");
    server.changes(|n| n.vlans = "10-20".parse().unwrap());
    let me = client.ctl.identity.clone().unwrap();
    let before = server.network().revision;
    for round in 0..20u8 {
        let mut view = client.network();
        view.revision = server.network().revision + view::CLIENT_AHEAD;
        let ports = Record::sign(
            &me,
            Unit::Ports(c.id),
            view.revision,
            &view,
            &[round; RANDOM_LEN],
        );
        let text = with_base(render_network(&view), &client.ctl.sync.ancestry);
        let text = with_records(text, &client.ctl.signing.records);
        let text = format!("# wanderlan: {}\n{text}", ports.line());
        let answer = server.ctl.pushed_to_us(c.id, text).await;
        assert_eq!(answer, sync_net::PushAnswer::Ok, "{}", server.said());
        // The first goes past it at once.
        let now = server.network().revision;
        assert!(now > before + view::CLIENT_AHEAD, "{now}");
    }
    let counted = server.network().revision - before;
    assert!(counted <= view::CLIENT_AHEAD + 20, "{counted}");
}
