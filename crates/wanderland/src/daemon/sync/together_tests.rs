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
