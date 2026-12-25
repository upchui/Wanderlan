//! A join as the inviting site sees it, from its answer to the new site until
//! that one is confirmed here or taken out again. The daemon of the inviting
//! site with its files (see `lost_tests`).

use wanderlan_core::config::Site;

use super::announce_tests::announces;
use super::lost_tests::{Daemon, TestBox, boxes, settled};
use super::*;

/// The new site.
fn new_site() -> SiteId {
    Identity::from_secret([9; 32]).id()
}

/// The server `s`, whose answer to the new site just went out, with the code
/// of its invitation. It asked a server of its own for nine seconds first,
/// and it heard of the network the new site was in before.
fn admits(s: &TestBox, c: &TestBox, network: &str) -> (Daemon, String) {
    let (mut server, _client) = settled(s, c, network);
    let rules = api::SiteRules::default();
    let code = server.ctl.invites.create(now_secs(), rules, 0);
    let code = code.unwrap().code;
    let mut with = server.network();
    with.revision += 1;
    with.sites.push(Site {
        id: new_site(),
        uplink: Some(s.id),
        ..Site::new("x", std::net::Ipv4Addr::new(192, 0, 2, 9))
    });
    server.pending(with, ChangeSource::Join { site: "x".into() }, None);
    server.ctl.pending.as_mut().unwrap().peer = Some(new_site());
    passes(&mut server, Duration::from_secs(9));
    says(&server, 5);
    server.ctl.invites.reserve(&code);
    server.ctl.join_begins();
    (server, code)
}

/// The new site answers a probe now.
fn answers(server: &Daemon) {
    let mut table = server.ctl.probes.write().unwrap();
    table.entry(new_site()).or_default().last_reply_at = Some(std::time::Instant::now());
}

/// The new site says in a probe that it has the network at `revision`, 0 for
/// none.
fn says(server: &Daemon, revision: u64) {
    announces(server, new_site(), revision, &"ab".repeat(32), true);
}

/// `time` passes for the join that waits.
fn passes(server: &mut Daemon, time: Duration) {
    let pending = server.ctl.pending.as_mut().unwrap();
    pending.applied_at = pending.applied_at.checked_sub(time).unwrap();
}

/// A new site answers probes while it still sets itself up, and is gone again
/// where that fails, after a minute on a slow box: its join is confirmed only
/// once it says that it has a confirmed network. Else it is taken out again,
/// and its invitation stays.
#[tokio::test]
async fn a_new_site_counts_as_up_once_it_says_that_it_is_set_up() {
    for (answered, up) in [(false, false), (true, false), (true, true)] {
        let (s, c, network) = boxes("joins");
        let (mut server, code) = admits(&s, &c, &network);
        let probed = server.ctl.probe_config.borrow().joining;
        assert_eq!(probed, Some(new_site()));
        server.ctl.confirm_join();
        assert!(server.ctl.pending.is_some(), "{}", server.said());
        if answered {
            for after in [0, 2, 40] {
                passes(&mut server, Duration::from_secs(after));
                answers(&server);
                says(&server, 0);
                server.ctl.confirm_join();
                assert!(server.ctl.pending.is_some(), "{}", server.said());
            }
        }
        if up {
            says(&server, 6);
            server.ctl.confirm_join();
        } else {
            server.ctl.rollback("not confirmed in time").await.unwrap();
            let said = server.said();
            let hung = said.contains("did not say that it is set up");
            assert_eq!(hung, answered, "{said}");
        }
        assert!(server.ctl.pending.is_none(), "{}", server.said());
        assert_eq!(server.network().site(new_site()).is_some(), up);
        assert_eq!(server.ctl.probe_config.borrow().joining, None);
        let free = server.ctl.invites.find_free(&code, now_secs()).is_some();
        assert_eq!(free, !up);
    }
}

/// A join has 30 s at least, counted from the answer to the new site: also
/// where a change has less.
#[tokio::test]
async fn a_join_has_half_a_minute_at_least() {
    for (timeout, least) in [("10s", 29), ("60s", 59)] {
        let (s, c, network) = boxes("time");
        let set = format!("[network]\ncommit_timeout = \"{timeout}\"\n");
        let network = network.replacen("[network]\n", &set, 1);
        let (server, _) = admits(&s, &c, &network);
        let pending = server.ctl.pending.as_ref().unwrap();
        let left = pending.deadline - Instant::now();
        assert!(left > Duration::from_secs(least), "{timeout}: {left:?}");
        assert!(
            left <= Duration::from_secs(least + 1),
            "{timeout}: {left:?}"
        );
        assert!(pending.applied_at.elapsed() < Duration::from_secs(5));
    }
}
