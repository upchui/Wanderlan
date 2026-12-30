//! Two servers that changed the network at the same time, where one of them
//! gave a site another role: the network they put together is one that every
//! site takes. The daemons of the boxes, each with its files (see
//! `lost_tests`).

use wanderlan_core::config::{Changes, VlanSet};

use super::announce_tests::announces;
use super::lost_tests::{Daemon, TestBox};
use super::*;

/// The servers s, t, c and u, in a network that takes only signed changes.
fn servers(test: &str) -> ([TestBox; 4], [Daemon; 4]) {
    let boxes = ["s", "t", "c", "u"].map(|name| TestBox::new(test, name));
    let mut network = "[network]\nvlans = \"10-50\"\nrevision = 5\n".to_string();
    for (i, b) in boxes.iter().enumerate() {
        network.push_str(&format!(
            "\n[site.{}]\nid = \"{}\"\naddress = \"192.0.2.{}\"\n",
            b.name,
            b.id,
            i + 1
        ));
    }
    let mut daemons = boxes.each_ref().map(|b| b.first(&network));
    // Each has the signatures of the others.
    let texts = daemons
        .each_ref()
        .map(|d| with_records(render_network(&d.network()), &d.ctl.signing.records));
    for daemon in &mut daemons {
        for (b, text) in boxes.iter().zip(&texts) {
            let revision = daemon.network().revision;
            let received = Records::parse(text);
            daemon.ctl.take_records(b.id, revision, &received, true);
        }
        daemon.ctl.signing.enforced = true;
        daemon.ctl.signing.bump_wanted = false;
        assert!(unsigned(daemon).is_empty(), "{:?}", unsigned(daemon));
    }
    (boxes, daemons)
}

/// The parts of its network that a daemon has no valid signature for.
fn unsigned(daemon: &Daemon) -> Vec<Unit> {
    let me = daemon.ctl.own_id().unwrap();
    daemon.ctl.signing.records.missing(&daemon.network(), me)
}

fn vlans(text: &str) -> VlanSet {
    text.parse().unwrap()
}

/// What u's tunnel has in the network of `daemon`: its server, its VLANs,
/// whether it is encrypted.
fn tunnel(daemon: &Daemon, u: SiteId) -> (Option<SiteId>, Option<String>, bool) {
    let network = daemon.network();
    let site = network.site(u).unwrap();
    let vlans = site.vlans.as_ref().map(ToString::to_string);
    (site.uplink, vlans, site.encrypted)
}

/// `at` fetches the network `from` has, as `maybe_sync` does where it hears of
/// it.
async fn fetches(at: &mut Daemon, from: (&TestBox, &Daemon), me: SiteId) {
    let (b, daemon) = from;
    let theirs = daemon.network();
    assert!(theirs.revision > at.network().revision, "nothing to fetch");
    let text = daemon.view_of(me);
    let fingerprint = config::fingerprint(&theirs);
    announces(at, b.id, theirs.revision, &fingerprint, true);
    at.ctl.fetched(b.id, FetchMode::Replace, Ok(text)).await;
}

/// s made u a client of c, which neither of them confirmed in time; u changed
/// its VLANs on what was before, and c took that, and changed something of its
/// own too (`own`).
async fn apart(
    test: &str,
    (encrypt, changes): (bool, Changes),
    own: bool,
) -> ([TestBox; 4], [Daemon; 4]) {
    let (boxes, [mut s, mut t, mut c, mut u]) = servers(test);
    let (cid, uid) = (boxes[2].id, boxes[3].id);
    s.changes(|n| {
        n.make_client(uid, cid, encrypt);
        n.site_mut(uid).unwrap().changes = changes;
    });
    t.takes_over(&boxes[0], s.view_of(boxes[1].id)).await;
    u.changes(|n| n.site_mut(uid).unwrap().vlans = Some(vlans("10-41")));
    u.changes(|n| n.site_mut(uid).unwrap().vlans = Some(vlans("10-42")));
    let text = u.view_of(cid);
    u.ctl.fetched_from_here(&text);
    c.takes_over(&boxes[3], text).await;
    if own {
        c.changes(|n| n.site_mut(cid).unwrap().own_vlans = Some(vlans("3000")));
    }
    assert_eq!(tunnel(&s, uid), (Some(cid), None, encrypt));
    assert_eq!(tunnel(&t, uid), (Some(cid), None, encrypt));
    assert_eq!(tunnel(&c, uid), (None, Some("10-42".into()), false));
    assert!(c.network().revision > s.network().revision);
    (boxes, [s, t, c, u])
}

/// Whichever hears of the other first: the new role of u and its VLANs are
/// both kept, with the encryption that goes with the role, where u may change
/// its VLANs in that role too. Else what s says counts, everywhere.
#[tokio::test]
async fn a_new_role_and_a_change_on_the_old_one_come_together() {
    for encrypt in [true, false] {
        for changes in [Changes::Both, Changes::Client, Changes::Server] {
            for c_first in [false, true] {
                let what = format!("{encrypt} {changes:?} {c_first}");
                println!("{what}");
                let made = Box::pin(apart("role", (encrypt, changes), true)).await;
                let (boxes, [mut s, mut t, mut c, mut u]) = made;
                let [sid, tid, cid, uid] = boxes.each_ref().map(|b| b.id);
                if c_first {
                    for last in 51.. {
                        if s.network().revision > c.network().revision {
                            break;
                        }
                        s.changes(|n| n.vlans = vlans(&format!("10-{last}")));
                    }
                } else {
                    // s may not sign the VLANs of a client of c: where c can,
                    // it leaves both to it, with a revision above that of c.
                    fetches(&mut s, (&boxes[2], &c), sid).await;
                }
                let left = !c_first && changes == Changes::Both;
                if c_first || left {
                    assert_eq!(tunnel(&s, uid), (Some(cid), None, encrypt), "{what}");
                    assert!(s.network().revision > c.network().revision, "{what}");
                    c.takes_over(&boxes[0], s.view_of(cid)).await;
                    s.takes_over(&boxes[2], c.view_of(sid)).await;
                } else {
                    s.takes_over(&boxes[2], c.view_of(sid)).await;
                    c.takes_over(&boxes[0], s.view_of(cid)).await;
                }
                t.takes_over(&boxes[2], c.view_of(tid)).await;
                u.takes_over(&boxes[2], c.view_of(uid)).await;
                let kept = (changes == Changes::Both).then(|| "10-42".to_string());
                for daemon in [&s, &t, &c, &u] {
                    let now = tunnel(daemon, uid);
                    assert_eq!(now, (Some(cid), kept.clone(), encrypt), "{what}");
                }
                for daemon in [&s, &t, &c] {
                    assert_eq!(daemon.network(), c.network(), "{what}");
                    assert_eq!(unsigned(daemon), Vec::new(), "{what}");
                    let own = c.network().site(cid).unwrap().own_vlans.clone();
                    assert_eq!(own, Some(vlans("3000")), "{what}");
                }
            }
        }
    }
}

/// So do two servers that only took these changes over, while the one that
/// made u a client is away: it takes what they agreed on once it is back.
#[tokio::test]
async fn changes_only_taken_over_come_together_too() {
    for encrypt in [true, false] {
        for changes in [Changes::Both, Changes::Client, Changes::Server] {
            let what = format!("{encrypt} {changes:?}");
            println!("{what}");
            let made = Box::pin(apart("taken", (encrypt, changes), false)).await;
            let (boxes, [mut s, mut t, mut c, mut u]) = made;
            let [sid, tid, cid, uid] = boxes.each_ref().map(|b| b.id);
            for daemon in [&t, &c] {
                let fp = config::fingerprint(&daemon.network());
                assert_eq!(daemon.ctl.sync.own(&fp), Own::Nothing, "{what}");
            }
            // t may not sign the VLANs of a client of c either.
            fetches(&mut t, (&boxes[2], &c), tid).await;
            if changes == Changes::Both {
                assert_eq!(tunnel(&t, uid), (Some(cid), None, encrypt), "{what}");
                assert!(t.network().revision > c.network().revision, "{what}");
            } else {
                t.takes_over(&boxes[2], c.view_of(tid)).await;
            }
            c.takes_over(&boxes[1], t.view_of(cid)).await;
            if changes == Changes::Both {
                t.takes_over(&boxes[2], c.view_of(tid)).await;
            }
            s.takes_over(&boxes[1], t.view_of(sid)).await;
            u.takes_over(&boxes[2], c.view_of(uid)).await;
            let kept = (changes == Changes::Both).then(|| "10-42".to_string());
            for daemon in [&s, &t, &c, &u] {
                let now = tunnel(daemon, uid);
                assert_eq!(now, (Some(cid), kept.clone(), encrypt), "{what}");
            }
            for daemon in [&s, &t, &c] {
                assert_eq!(daemon.network(), c.network(), "{what}");
                assert_eq!(unsigned(daemon), Vec::new(), "{what}");
            }
        }
    }
}

/// A server changed the VLANs of a site that another one made a client which
/// only that site itself may change: nothing of its change is left, it is
/// kept in a file.
#[tokio::test]
async fn a_change_that_is_not_kept_is_put_aside() {
    let (boxes, [mut s, _t, mut c, _u]) = servers("aside");
    let [_, _, cid, uid] = boxes.each_ref().map(|b| b.id);
    s.changes(|n| {
        n.make_client(uid, cid, false);
        n.site_mut(uid).unwrap().changes = Changes::Client;
    });
    for last in [51, 52] {
        s.changes(|n| n.vlans = vlans(&format!("10-{last}")));
    }
    c.changes(|n| n.site_mut(uid).unwrap().vlans = Some(vlans("10-42")));
    fetches(&mut c, (&boxes[0], &s), cid).await;
    let aside = boxes[2].aside();
    assert_eq!(aside.len(), 1, "{}", c.said());
    let kept = aside[0].site(uid).unwrap().vlans.clone();
    assert_eq!(kept, Some(vlans("10-42")), "{}", c.said());
    c.takes_over(&boxes[0], s.view_of(cid)).await;
    assert_eq!(tunnel(&c, uid), (Some(cid), None, false));
    assert_eq!(unsigned(&c), Vec::new());
}

/// Both servers changed u first of all after the same network: s made it its
/// client, which only u itself may change then, t changed its VLANs, and both
/// signed that with the same number. t takes what s put together, though the
/// VLANs t signed are gone there.
#[tokio::test]
async fn a_new_role_signed_with_the_same_number_is_taken() {
    for changes in [Changes::Client, Changes::Server] {
        let (boxes, [mut s, mut t, mut c, _u]) = servers("number");
        let [sid, tid, cid, uid] = boxes.each_ref().map(|b| b.id);
        s.changes(|n| {
            n.make_client(uid, sid, false);
            n.site_mut(uid).unwrap().changes = changes;
        });
        t.changes(|n| n.site_mut(uid).unwrap().vlans = Some(vlans("10-42")));
        t.changes(|n| n.site_mut(tid).unwrap().own_vlans = Some(vlans("3000")));
        let number = |d: &Daemon| d.ctl.signing.records.seq(&Unit::Tunnel(uid));
        assert_eq!(number(&s), number(&t));
        let text = t.view_of(sid);
        t.ctl.fetched_from_here(&text);
        s.takes_over(&boxes[1], text).await;
        t.takes_over(&boxes[0], s.view_of(tid)).await;
        c.takes_over(&boxes[0], s.view_of(cid)).await;
        for daemon in [&s, &t, &c] {
            let now = tunnel(daemon, uid);
            assert_eq!(now.0, Some(sid), "{changes:?}");
            assert_eq!(daemon.network(), s.network(), "{changes:?}");
            assert_eq!(unsigned(daemon), Vec::new(), "{changes:?}");
            let own = daemon.network().site(tid).unwrap().own_vlans.clone();
            assert_eq!(own, Some(vlans("3000")), "{changes:?}");
        }
    }
}

/// s made u its own client; u changed its VLANs on what was before, c took
/// that and changed something of its own too. Neither c nor t may sign u's
/// VLANs as s's client has them: they leave both to s.
async fn left_to_s(test: &str) -> ([TestBox; 4], [Daemon; 4]) {
    let (boxes, [mut s, mut t, mut c, mut u]) = servers(test);
    let [sid, tid, cid, uid] = boxes.each_ref().map(|b| b.id);
    s.changes(|n| n.make_client(uid, sid, true));
    t.takes_over(&boxes[0], s.view_of(tid)).await;
    u.changes(|n| n.site_mut(uid).unwrap().vlans = Some(vlans("10-42")));
    let text = u.view_of(cid);
    u.ctl.fetched_from_here(&text);
    c.takes_over(&boxes[3], text).await;
    c.changes(|n| n.site_mut(cid).unwrap().own_vlans = Some(vlans("3000")));
    fetches(&mut t, (&boxes[2], &c), tid).await;
    fetches(&mut c, (&boxes[1], &t), cid).await;
    assert_eq!(tunnel(&t, uid), (Some(sid), None, true), "{}", t.said());
    assert_eq!(tunnel(&c, uid), (None, Some("10-42".into()), false));
    (boxes, [s, t, c, u])
}

const PUT_TOGETHER: &str = "both changes are kept";

/// Two servers that both leave it to s hear of each other's network again,
/// as each counted on past the other: they wait for s, and count on only
/// where s itself has the other network.
#[tokio::test]
async fn who_left_it_to_another_waits_for_that_one() {
    let (boxes, [mut s, mut t, mut c, mut u]) = Box::pin(left_to_s("waits")).await;
    let [sid, tid, cid, uid] = boxes.each_ref().map(|b| b.id);
    let was = t.network();
    fetches(&mut t, (&boxes[2], &c), tid).await;
    assert_eq!(t.network(), was, "{}", t.said());
    assert_eq!(t.network().revision, was.revision, "{}", t.said());
    assert!(!t.said().contains(PUT_TOGETHER), "{}", t.said());
    // s got the revision of t first: it hears of c's network only once that
    // is above it.
    let above = c.network().revision + 1;
    s.ctl.adopt_revision(tid, above);
    fetches(&mut c, (&boxes[0], &s), cid).await;
    assert!(c.network().revision > above, "{}", c.said());
    assert!(!c.said().contains(PUT_TOGETHER), "{}", c.said());
    s.takes_over(&boxes[2], c.view_of(sid)).await;
    t.takes_over(&boxes[0], s.view_of(tid)).await;
    c.takes_over(&boxes[0], s.view_of(cid)).await;
    u.takes_over(&boxes[0], s.view_of(uid)).await;
    for daemon in [&s, &t, &c, &u] {
        let now = tunnel(daemon, uid);
        assert_eq!(now, (Some(sid), Some("10-42".into()), true));
        assert_eq!(unsigned(daemon), Vec::new());
    }
    assert_eq!((&t.network(), &c.network()), (&s.network(), &s.network()));
}

/// s does not do it (an older version): t decides itself after a while. Once
/// s did it all the same, it does not take that from t, but brings back what
/// t may not change.
#[tokio::test]
async fn what_a_site_may_not_take_back_comes_back() {
    let (boxes, [mut s, mut t, mut c, mut u]) = Box::pin(left_to_s("back")).await;
    let [sid, tid, cid, uid] = boxes.each_ref().map(|b| b.id);
    for since in t.ctl.sync.left.values_mut() {
        *since = since.checked_sub(LEFT_FOR).unwrap();
    }
    t.takes_over(&boxes[2], c.view_of(tid)).await;
    assert!(t.said().contains(PUT_TOGETHER), "{}", t.said());
    assert_eq!(tunnel(&t, uid), (Some(sid), None, true), "{}", t.said());
    s.takes_over(&boxes[2], c.view_of(sid)).await;
    assert_eq!(tunnel(&s, uid), (Some(sid), Some("10-42".into()), true));
    t.changes(|n| n.site_mut(tid).unwrap().own_vlans = Some(vlans("3001")));
    s.takes_over(&boxes[1], t.view_of(sid)).await;
    t.takes_over(&boxes[0], s.view_of(tid)).await;
    c.takes_over(&boxes[0], s.view_of(cid)).await;
    u.takes_over(&boxes[0], s.view_of(uid)).await;
    for daemon in [&s, &t, &c, &u] {
        let now = tunnel(daemon, uid);
        assert_eq!(now, (Some(sid), Some("10-42".into()), true));
        assert_eq!(unsigned(daemon), Vec::new());
    }
    assert_eq!((&t.network(), &c.network()), (&s.network(), &s.network()));
    let own = |id| s.network().site(id).unwrap().own_vlans.clone();
    assert_eq!(own(tid), Some(vlans("3001")));
    assert_eq!(own(cid), Some(vlans("3000")));
}

/// A server that takes changes without a signature too leaves to another one
/// what it may not sign: those that take only signed ones would refuse it.
#[tokio::test]
async fn who_takes_unsigned_changes_leaves_it_to_another_too() {
    let made = Box::pin(apart("stage", (true, Changes::Both), true)).await;
    let (boxes, [mut s, mut t, mut c, mut u]) = made;
    let [sid, tid, cid, uid] = boxes.each_ref().map(|b| b.id);
    s.ctl.signing.enforced = false;
    fetches(&mut s, (&boxes[2], &c), sid).await;
    assert_eq!(tunnel(&s, uid), (Some(cid), None, true), "{}", s.said());
    assert!(!s.said().contains(PUT_TOGETHER), "{}", s.said());
    c.takes_over(&boxes[0], s.view_of(cid)).await;
    s.takes_over(&boxes[2], c.view_of(sid)).await;
    t.takes_over(&boxes[2], c.view_of(tid)).await;
    u.takes_over(&boxes[2], c.view_of(uid)).await;
    for daemon in [&s, &t, &c, &u] {
        let now = tunnel(daemon, uid);
        assert_eq!(now, (Some(cid), Some("10-42".into()), true));
        assert_eq!(unsigned(daemon), Vec::new());
    }
    assert_eq!((&s.network(), &t.network()), (&c.network(), &c.network()));
}

/// s made u the client of t, c changed the VLANs of u meanwhile, both with the
/// same number. t puts nothing of s in the place of its own signature (s may
/// not change u there), so c hears the number it has itself: it takes that,
/// as it may not change u there either.
#[tokio::test]
async fn what_came_with_the_same_number_is_taken_here() {
    let (boxes, [mut s, mut t, mut c, _u]) = servers("here");
    let [sid, tid, cid, uid] = boxes.each_ref().map(|b| b.id);
    s.changes(|n| n.make_client(uid, tid, true));
    t.takes_over(&boxes[0], s.view_of(tid)).await;
    c.changes(|n| n.site_mut(uid).unwrap().vlans = Some(vlans("10-42")));
    c.changes(|n| n.site_mut(cid).unwrap().own_vlans = Some(vlans("3000")));
    let text = c.view_of(sid);
    c.ctl.fetched_from_here(&text);
    s.takes_over(&boxes[2], text).await;
    t.takes_over(&boxes[0], s.view_of(tid)).await;
    c.takes_over(&boxes[1], t.view_of(cid)).await;
    for daemon in [&s, &t, &c] {
        assert_eq!(tunnel(daemon, uid), (Some(tid), None, true));
        let print = |d: &Daemon| config::fingerprint(&d.network());
        assert_eq!(print(daemon), print(&t));
        let own = daemon.network().site(cid).unwrap().own_vlans.clone();
        assert_eq!(own, Some(vlans("3000")));
    }
    assert_eq!(unsigned(&c), Vec::new());
}

/// s made u its client while u changed its own VLANs: u gets its view from s
/// (which does not tell it of c and t), and keeps its change in the new role.
#[tokio::test]
async fn a_server_made_a_client_keeps_its_own_change() {
    let (boxes, [mut s, _t, _c, mut u]) = servers("view");
    let [sid, _, _, uid] = boxes.each_ref().map(|b| b.id);
    s.changes(|n| n.make_client(uid, sid, true));
    s.changes(|n| n.site_mut(sid).unwrap().own_vlans = Some(vlans("3000")));
    u.changes(|n| n.site_mut(uid).unwrap().vlans = Some(vlans("10-42")));
    u.takes_over(&boxes[0], s.view_of(uid)).await;
    assert_eq!(tunnel(&u, uid), (Some(sid), Some("10-42".into()), true));
    let sees: BTreeSet<SiteId> = u.network().sites.iter().map(|s| s.id).collect();
    assert_eq!(sees, [sid, uid].into(), "{}", u.said());
    s.takes(&boxes[3], &u.sends(sid));
    s.ctl.confirm(false).unwrap();
    assert_eq!(tunnel(&s, uid), (Some(sid), Some("10-42".into()), true));
    assert_eq!(unsigned(&s), Vec::new());
    assert!(boxes[3].aside().is_empty(), "{}", u.said());
}

/// c hears from u before it knows that s made u its client: it refuses what u
/// has then, which lacks the sites a client does not see. It is no reason to
/// refuse the same as the change of its client later.
#[tokio::test]
async fn a_view_refused_from_a_server_is_taken_from_a_client() {
    let (boxes, [mut s, _t, mut c, mut u]) = servers("later");
    let [sid, _, cid, uid] = boxes.each_ref().map(|b| b.id);
    c.ctl.learn_names(sid, &s.view_of(cid));
    s.changes(|n| n.make_client(uid, cid, true));
    u.takes_over(&boxes[0], s.view_of(uid)).await;
    u.changes(|n| n.site_mut(uid).unwrap().vlans = Some(vlans("10-42")));
    let text = u.sends(cid);
    let (revision, fp) = (u.network().revision, config::fingerprint(&u.network()));
    announces(&c, boxes[3].id, revision, &fp, true);
    let fetched = Ok(text.clone());
    c.ctl.fetched(uid, FetchMode::Replace, fetched).await;
    assert!(c.said().contains("Not using the config"), "{}", c.said());
    c.takes_over(&boxes[0], s.view_of(cid)).await;
    c.ctl.sync.fetch_backoff.clear();
    // (Not applied in a test: no rights.)
    let answer = c.ctl.pushed_to_us(uid, text.clone()).await;
    let refused = matches!(answer, sync_net::PushAnswer::Refused(_));
    assert!(!refused, "{answer:?}: {}", c.said());
    c.takes(&boxes[3], &text);
    c.ctl.confirm(false).unwrap();
    let now = tunnel(&c, uid);
    assert_eq!(now, (Some(cid), Some("10-42".into()), true));
}

/// u changed its VLANs and put that together with a change of c; s made it a
/// client of c meanwhile, with other VLANs and the same number. u takes that,
/// its own change is put aside. Where it may still change its VLANs, it signs
/// those of s anew: they are no older state than what it signed itself.
#[tokio::test]
async fn a_new_role_with_other_vlans_and_the_same_number_is_taken() {
    for changes in [Changes::Server, Changes::Both] {
        let what = format!("{changes:?}");
        let (boxes, [mut s, _t, mut c, mut u]) = servers("othervlans");
        let [sid, _, cid, uid] = boxes.each_ref().map(|b| b.id);
        s.changes(|n| {
            n.make_client(uid, cid, true);
            let site = n.site_mut(uid).unwrap();
            (site.changes, site.vlans) = (changes, Some(vlans("10-41")));
        });
        u.changes(|n| n.site_mut(uid).unwrap().vlans = Some(vlans("10-42")));
        c.changes(|n| n.site_mut(cid).unwrap().own_vlans = Some(vlans("3000")));
        u.takes_over(&boxes[2], c.view_of(uid)).await;
        s.changes(|n| n.site_mut(sid).unwrap().own_vlans = Some(vlans("3001")));
        s.changes(|n| n.site_mut(sid).unwrap().own_vlans = Some(vlans("3002")));
        c.takes_over(&boxes[0], s.view_of(cid)).await;
        let role = (Some(cid), Some("10-41".into()), true);
        assert_eq!(tunnel(&c, uid), role, "{what}: {}", c.said());
        let number = |d: &Daemon| d.ctl.signing.records.seq(&Unit::Tunnel(uid));
        assert_eq!(number(&c), number(&u), "{what}");
        if changes == Changes::Both {
            u.takes_over(&boxes[2], c.view_of(uid)).await;
            assert_eq!(tunnel(&u, uid), role, "{what}: {}", u.said());
            assert_eq!(unsigned(&u), Vec::new(), "{what}");
        } else {
            fetches(&mut u, (&boxes[2], &c), uid).await;
        }
        assert!(!u.said().contains("Not using"), "{what}: {}", u.said());
        let aside = boxes[3].aside();
        assert_eq!(aside.len(), 1, "{what}: {}", u.said());
        let kept = aside[0].site(uid).unwrap().vlans.clone();
        assert_eq!(kept, Some(vlans("10-42")), "{what}");
    }
}

/// s made u a client of c that only u itself may change; u put that together
/// with its VLANs, the servers did without them. u sends what it has: nobody
/// else may say what its VLANs are.
#[tokio::test]
async fn what_only_a_client_may_change_is_as_it_says() {
    let (boxes, [mut s, _t, mut c, mut u]) = servers("onlyclient");
    let [sid, _, cid, uid] = boxes.each_ref().map(|b| b.id);
    s.changes(|n| {
        n.make_client(uid, cid, true);
        n.site_mut(uid).unwrap().changes = Changes::Client;
    });
    s.changes(|n| n.site_mut(sid).unwrap().own_vlans = Some(vlans("3001")));
    u.changes(|n| n.site_mut(uid).unwrap().vlans = Some(vlans("10-42")));
    let text = u.view_of(cid);
    u.ctl.fetched_from_here(&text);
    c.takes_over(&boxes[3], text).await;
    c.changes(|n| n.site_mut(cid).unwrap().own_vlans = Some(vlans("3000")));
    u.takes_over(&boxes[2], c.view_of(uid)).await;
    u.takes_over(&boxes[0], s.view_of(uid)).await;
    let both = (Some(cid), Some("10-42".into()), true);
    assert_eq!(tunnel(&u, uid), both, "{}", u.said());
    s.takes_over(&boxes[2], c.view_of(sid)).await;
    c.takes_over(&boxes[0], s.view_of(cid)).await;
    assert_eq!(tunnel(&c, uid), (Some(cid), None, true), "{}", c.said());
    c.takes(&boxes[3], &u.sends(cid));
    c.ctl.confirm(false).unwrap();
    assert_eq!(tunnel(&c, uid), both, "{}", c.said());
    assert_eq!(unsigned(&c), Vec::new());
}

/// c made its client u a server while u counted its own revision on to the
/// same one. u sends what it has, and c may take that for the newer one of
/// the two, fetch and refuse it. Then it has to say so: u asks for the new
/// network only after that.
#[tokio::test]
async fn a_former_client_hears_that_its_network_is_older() {
    let mut asked = 0;
    for vlan in 3000..3040 {
        let (boxes, [_s, _t, mut c, mut u]) = servers("former");
        let [_, _, cid, uid] = boxes.each_ref().map(|b| b.id);
        c.changes(|n| n.make_client(uid, cid, true));
        u.takes_over(&boxes[2], c.view_of(uid)).await;
        c.changes(|n| {
            n.make_server(uid, true);
            n.site_mut(cid).unwrap().own_vlans = Some(vlans(&vlan.to_string()));
        });
        u.ctl.adopt_revision(cid, c.network().revision);
        let text = u.sends(cid);
        let now = |d: &Daemon| (d.network().revision, config::fingerprint(&d.network()));
        assert_eq!(now(&u).0, now(&c).0);
        let first = c.ctl.pushed_to_us(uid, text.clone()).await;
        if now(&u) > now(&c) {
            assert_eq!(first, sync_net::PushAnswer::Busy);
            announces(&c, uid, now(&u).0, &now(&u).1, true);
            let fetched = Ok(text.clone());
            c.ctl.fetched(uid, FetchMode::Replace, fetched).await;
            c.ctl.sync.fetch_backoff.clear();
            let then = c.ctl.pushed_to_us(uid, text).await;
            let refused = matches!(then, sync_net::PushAnswer::Refused(_));
            assert!(refused, "{then:?}: {}", c.said());
            asked += 1;
        } else {
            assert!(matches!(first, sync_net::PushAnswer::Refused(_)));
        }
        if asked == 2 {
            return;
        }
    }
    panic!("u never had the newer network");
}
