//! What peers announce in their probes and hellos, and what this site does
//! with it: what it fetches, takes over or waits for. The daemons of the
//! boxes, each with its files (see `lost_tests`).

use super::lost_tests::{Daemon, TestBox, boxes};
use super::*;
use crate::daemon::publish::fingerprint_bytes;

/// `peer` announces the network with the fingerprint `fingerprint` at
/// `revision` to the daemon `at`: in a probe that counted (`authenticated`,
/// the peer is reachable), else in a hello.
pub(super) fn announces(
    at: &Daemon,
    peer: SiteId,
    revision: u64,
    fingerprint: &str,
    authenticated: bool,
) {
    let mut table = at.ctl.probes.write().unwrap();
    let entry = table.entry(peer).or_default();
    entry.announce = Some(wire::Announce {
        revision,
        fingerprint: fingerprint_bytes(fingerprint),
    });
    entry.announced_at = Some(std::time::Instant::now());
    entry.reachable = authenticated;
    entry.signs = authenticated;
}

/// What a peer whose identity is not known (a site named by hand) announces
/// proves nothing: anyone may send a hello from its address. The same
/// content at a higher revision is not taken without a fetch, which proves
/// its key.
#[tokio::test]
async fn a_hello_of_a_peer_without_a_key_counts_no_revision_on() {
    let s = TestBox::new("hello", "s");
    let network = format!(
        "[network]\nvlans = \"10\"\nrevision = 5\n\n[site.s]\nid = \"{}\"\naddress = \"192.0.2.1\"\n\n[site.t]\naddress = \"192.0.2.3\"\n",
        s.id
    );
    let mut server = s.first(&network);
    let ours = config::fingerprint(&server.network());
    let far = 5 + config::MAX_REVISION_STEP;
    announces(&server, SiteId::provisional("t"), far, &ours, false);
    server.ctl.maybe_sync();
    assert_eq!(server.network().revision, 5, "{}", server.said());
}

/// Nor does the hello of such an uplink with the network a client has tell
/// it that the uplink has what it sent.
#[tokio::test]
async fn a_hello_of_an_uplink_without_a_key_settles_nothing_sent() {
    let c = TestBox::new("sent", "c");
    let view = format!(
        "[network]\nvlans = \"10\"\nrevision = 5\n\n[site.s]\naddress = \"192.0.2.1\"\n\n[site.c]\nid = \"{}\"\naddress = \"192.0.2.2\"\nserver = \"s\"\n",
        c.id
    );
    let mut client = c.first(&view);
    client.ctl.sync.own_change_up = true;
    let ours = config::fingerprint(&client.network());
    announces(&client, SiteId::provisional("s"), 5, &ours, false);
    client.ctl.maybe_sync();
    assert!(client.ctl.sync.own_change_up, "{}", client.said());
}

/// A change made here waits only for a newer network that a fetch brings:
/// not for another network that a client with a key announces and does not
/// send (it sends its changes itself, they go onto the network here), nor
/// for one that a server announced and a fetch did not bring. That is told
/// once an hour at most for each peer.
#[tokio::test]
async fn a_change_made_here_waits_only_for_a_network_a_fetch_brings() {
    let (s, c, network) = boxes("wait");
    let t = Identity::from_secret([7; 32]).id();
    let mut server = s.first(&network);
    let base = server.network();
    // t announced revision 6 and brought an older network.
    let announced = Version {
        revision: base.revision + 1,
        fingerprint: "cd".repeat(32),
    };
    let mut older = base.clone();
    older.revision -= 1;
    older.mss = Some(1300);
    server.ctl.sync.fetch_announced = Some((t, announced.clone()));
    let text = render_network(&older);
    server.ctl.fetched(t, FetchMode::Replace, Ok(text)).await;
    announces(&server, t, announced.revision, &announced.fingerprint, true);
    announces(&server, c.id, base.revision + 1, &"ab".repeat(32), true);
    let mut changed = base.clone();
    changed.site_mut(c.id).unwrap().online = false;
    let params = api::ApplyParams {
        config: api::ConfigInput {
            network: render_network(&changed),
            local: "self = \"s\"\ntrunk = \"eth1\"\n".into(),
        },
        base_revision: Some(base.revision),
        timeout_secs: None,
        identity: None,
    };
    for _ in 0..2 {
        assert!(server.ctl.pending.is_none(), "{}", server.said());
        let (reply, mut answer) = oneshot::channel();
        server.ctl.start_apply(params.clone(), reply, None).await;
        assert!(server.ctl.waiting_apply.is_none(), "{}", server.said());
        assert!(answer.try_recv().is_ok());
    }
    let told = server
        .said()
        .matches("which this site does not fetch")
        .count();
    assert_eq!(told, 2, "{}", server.said());
}

/// A network fetched from a server or the uplink counts as announced: one
/// whose revision is more than `MAX_REVISION_STEP` above this one is not
/// taken (the same content neither), nor fetched again while the peer
/// announces the same, and the status says how to go on.
#[tokio::test]
async fn a_fetched_revision_far_ahead_is_not_taken() {
    let (s, c, network) = boxes("ahead");
    let server = s.first(&network);
    let mut client = c.first(&server.view_of(c.id));
    let mut view = client.network();
    let announced = view.revision + 1;
    announces(&client, s.id, announced, &config::fingerprint(&view), true);
    view.revision += config::MAX_REVISION_STEP + 1;
    let records = server.ctl.signing.records.for_view(&view, c.id);
    let text = with_records(render_network(&view), &records);
    client.ctl.fetched(s.id, FetchMode::Replace, Ok(text)).await;
    assert_eq!(client.network().revision, 5, "{}", client.said());
    // Another content.
    view.site_mut(c.id).unwrap().online = false;
    let text = with_records(render_network(&view), &records);
    client.ctl.fetched(s.id, FetchMode::Replace, Ok(text)).await;
    assert!(client.ctl.pending.is_none(), "{}", client.said());
    assert!(client.network().site(c.id).unwrap().online);
    client.ctl.maybe_sync();
    assert!(!client.ctl.fetching);
}

/// A client whose revision went past its server's with the same content
/// (it counted on for its signatures, say) takes the revision its server
/// gave that content (one on at most, see `view::merge`), and so fetches
/// the next network of its server.
#[tokio::test]
async fn a_client_ahead_of_its_server_takes_the_revision_its_change_got() {
    let (s, c, network) = boxes("behind");
    let mut server = s.first(&network);
    let mut client = c.first(&server.view_of(c.id));
    client.changes(|n| n.revision = 7);
    assert_eq!(client.network().revision, 7);
    server.takes(&c, &client.sends(s.id));
    server.ctl.confirm(false).unwrap();
    let theirs = server.network().revision;
    assert_eq!(theirs, 6, "{}", server.said());
    // (Its signatures went up with the push.)
    client.ctl.signing.bump_wanted = false;
    client.pushed_long_ago();
    let view = config::fingerprint(&client.network());
    announces(&client, s.id, theirs, &view, true);
    client.ctl.maybe_sync();
    assert_eq!(client.network().revision, theirs, "{}", client.said());
}

/// A server restored from an old backup: its client made more changes since
/// than a push may be ahead ([`view::CLIENT_AHEAD`]). It is refused, asks
/// why, and takes the state of the backup, at its lower revision; nobody has
/// to reset it.
#[tokio::test]
async fn a_client_far_ahead_of_a_restored_server_takes_the_state_of_the_backup() {
    let (s, c, network) = boxes("restored");
    let mut server = s.first(&network);
    let mut client = c.first(&server.view_of(c.id));
    client.changes(|n| {
        n.site_mut(c.id).unwrap().online = false;
        n.revision += 4 * view::CLIENT_AHEAD;
    });
    let text = client.sends(s.id);
    let answer = server.ctl.pushed_to_us(c.id, text).await;
    let sync_net::PushAnswer::Refused(reason) = &answer else {
        panic!("{answer:?} {}", server.said());
    };
    assert!(reason.contains("too far ahead"), "{reason}");
    client.ctl.push_answered(s.id, Ok(answer));
    let view = server.view_of(c.id);
    let backup = config::parse_network(&view).unwrap().network.unwrap();
    assert!(backup.revision < client.network().revision);
    client.ctl.fetched(s.id, FetchMode::Resync, Ok(view)).await;
    let said = client.said();
    assert!(said.contains("its configuration applies again"), "{said}");
    // It applies that one: in effect or waiting for its confirmation, or (a
    // test without rights on the box) tried and to be tried again.
    let applied = client.ctl.config.as_ref().is_some_and(|c| {
        c.network.revision == backup.revision
            && config::fingerprint(&c.network) == config::fingerprint(&backup)
    });
    let tried = client.ctl.sync.sync_failed.get(&s.id);
    assert!(
        applied || tried.is_some_and(|f| f.revision == backup.revision),
        "{said}"
    );
}

/// The uplink refused the change of this site and has a revision too far
/// ahead of this one: its network is not taken, but the refusal is learned.
#[tokio::test]
async fn a_refusal_comes_also_from_an_uplink_far_ahead() {
    let (s, c, network) = boxes("refused-ahead");
    let server = s.first(&network);
    let mut client = c.first(&server.view_of(c.id));
    client.changes(|n| n.site_mut(c.id).unwrap().online = false);
    let _ = client.sends(s.id);
    let refusal = Refusal {
        reason: "a test".into(),
        fingerprint: Some(config::fingerprint(&client.network())),
        at: std::time::Instant::now(),
    };
    let mut far = config::parse_network(&server.view_of(c.id))
        .unwrap()
        .network
        .unwrap();
    far.revision += config::MAX_REVISION_STEP + 10;
    let text = format!("{}{}", refusal.header(), render_network(&far));
    client.ctl.fetched(s.id, FetchMode::Resync, Ok(text)).await;
    assert_eq!(client.network().revision, 6, "{}", client.said());
    let problem = client.ctl.sync.sync_problem.clone().unwrap_or_default();
    assert!(problem.contains("a test"), "{}", client.said());
}

/// A server here whose network, fetched, was too far ahead and that pushes
/// to this site (it takes this site for its server) is refused, not told
/// to send again forever.
#[tokio::test]
async fn a_push_of_a_server_far_ahead_is_refused() {
    let (s, c, network) = boxes("push-ahead");
    let t = Identity::from_secret([7; 32]).id();
    let mut server = s.first(&network);
    let ours = server.network();
    announces(&server, t, ours.revision + 1, &"cd".repeat(32), true);
    server.ctl.sync.ahead.insert(
        t,
        (
            ours.revision + 1,
            ours.revision + config::MAX_REVISION_STEP + 2,
        ),
    );
    let answer = server.ctl.pushed_to_us(t, render_network(&ours)).await;
    assert!(
        matches!(answer, sync_net::PushAnswer::Refused(_)),
        "{answer:?}"
    );
    let _ = c;
}
