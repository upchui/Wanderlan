use std::net::Ipv4Addr;

use super::*;
use crate::config::{Changes, LocalVid, Site, VlanMap, VlanSet};
use crate::identity::SiteId;

fn real(n: u8) -> SiteId {
    SiteId::from_bytes([n; 32])
}

fn site(name: &str, n: u8) -> Site {
    Site {
        id: real(n),
        ..Site::new(name, Ipv4Addr::new(10, 0, 0, n))
    }
}

fn vlans(text: &str) -> VlanSet {
    text.parse().unwrap()
}

/// hq, a and b, all online.
fn base() -> Network {
    let mut network = Network::new(vlans("10,20,30"));
    network.revision = 7;
    network.sites = vec![site("hq", 1), site("a", 2), site("b", 3)];
    for s in &mut network.sites {
        s.online = true;
    }
    network
}

fn map(n: u8, local: u16, shared: u16) -> VlanMap {
    VlanMap {
        site: real(n),
        local: LocalVid::Vid(local),
        shared,
    }
}

#[test]
fn changes_of_different_units_are_both_kept() {
    let base = base();
    // Here: a mapping at a, b offline, a new site.
    let mut ours = base.clone();
    ours.maps.push(map(2, 110, 10));
    ours.site_mut(real(3)).unwrap().online = false;
    ours.sites.push(site("new", 9));
    // There: another revision, hq's VLANs, the MSS, hq renamed.
    let mut theirs = base.clone();
    theirs.revision = 8;
    theirs.site_mut(real(1)).unwrap().vlans = Some(vlans("10,30"));
    theirs.mss = Some(1300);
    theirs.rename_site(real(1), "main");
    let m = merge3(&base, &ours, &theirs);
    assert!(m.conflicts.is_empty(), "{:?}", m.conflicts);
    assert!(m.took_ours);
    let n = &m.network;
    assert_eq!(n.revision, 8, "the revision of theirs");
    assert_eq!(n.maps, vec![map(2, 110, 10)]);
    assert!(!n.site(real(3)).unwrap().online);
    assert_eq!(n.site(real(1)).unwrap().vlans, Some(vlans("10,30")));
    assert_eq!(n.mss, Some(1300));
    assert_eq!(n.site(real(1)).unwrap().name, "main");
    assert_eq!(n.sites.last().unwrap().name, "new", "added after theirs");
    // Nothing of ours that theirs lacks: theirs as it is.
    let same = merge3(&base, &base, &theirs);
    assert!(!same.took_ours && same.conflicts.is_empty());
    assert_eq!(same.network, theirs);
}

#[test]
fn the_same_unit_changed_differently_keeps_theirs() {
    let mut base = base();
    base.maps.push(map(2, 110, 10));
    let mut ours = base.clone();
    ours.mss = Some(1200);
    ours.maps = vec![map(2, 120, 10)];
    ours.site_mut(real(3)).unwrap().online = false;
    let mut theirs = base.clone();
    theirs.mss = Some(1300);
    theirs.maps.clear();
    // The same change on both sides is no conflict.
    theirs.site_mut(real(3)).unwrap().online = false;
    let m = merge3(&base, &ours, &theirs);
    assert_eq!(m.network.mss, Some(1300));
    assert!(m.network.maps.is_empty(), "removed there, changed here");
    assert_eq!(
        m.conflicts,
        vec![
            "the VLANs and settings of the network".to_string(),
            "the VLANs, mappings, breakouts, port forwards and online state of site \"a\""
                .to_string(),
        ]
    );
    // A unit is taken whole: a's VLANs there and a mapping of a here.
    let mut ours = base.clone();
    ours.maps = vec![map(2, 120, 10)];
    let mut theirs = base.clone();
    theirs.site_mut(real(2)).unwrap().vlans = Some(vlans("10,20"));
    let m = merge3(&base, &ours, &theirs);
    assert_eq!(m.network.maps, base.maps, "theirs");
    assert_eq!(m.conflicts.len(), 1);
    // Unless ours is kept (it carries the newer signature).
    let m = merge3_with(&base, &ours, &theirs, |_| true);
    assert_eq!(m.network.maps, vec![map(2, 120, 10)]);
    assert_eq!(m.network.site(real(2)).unwrap().vlans, None);
    assert!(m.conflicts.is_empty());
    assert_eq!(m.kept_ours.len(), 1);
}

#[test]
fn removed_sites_and_entries() {
    let mut base = base();
    base.maps.push(map(3, 130, 30));
    // Here b is removed with its mapping; there a changed.
    let mut ours = base.clone();
    ours.sites.retain(|s| s.id != real(3));
    ours.maps.clear();
    let mut theirs = base.clone();
    theirs.site_mut(real(2)).unwrap().online = false;
    let m = merge3(&base, &ours, &theirs);
    assert!(m.conflicts.is_empty(), "{:?}", m.conflicts);
    assert!(m.network.site(real(3)).is_none());
    assert!(m.network.maps.is_empty());
    assert!(!m.network.site(real(2)).unwrap().online);
    // Removed here, changed there: kept, a conflict.
    let mut theirs = base.clone();
    theirs.site_mut(real(3)).unwrap().online = false;
    let m = merge3(&base, &ours, &theirs);
    assert!(m.network.site(real(3)).is_some());
    assert_eq!(
        m.conflicts,
        vec!["site \"b\" (removed here, changed there)"]
    );
    // The removal signed later: gone, with what names the site.
    let pair = crate::config::site_pair(real(1), real(3));
    theirs.encrypted.push(pair);
    let m = merge3_with(&base, &ours, &theirs, |u| *u == Unit::Site(real(3)));
    assert!(m.conflicts.is_empty(), "{:?}", m.conflicts);
    assert_eq!(m.kept_ours.len(), 1);
    assert!(m.took_ours && m.network.site(real(3)).is_none());
    assert!(m.network.maps.is_empty() && m.network.encrypted.is_empty());
}

#[test]
fn a_claimed_identity_is_followed() {
    // b has its provisional identity in the base; it claimed its own there.
    let mut base = base();
    base.sites[2].id = SiteId::provisional("b");
    base.maps.push(VlanMap {
        site: SiteId::provisional("b"),
        ..map(3, 130, 30)
    });
    let mut theirs = base.clone();
    theirs.rekey(SiteId::provisional("b"), real(3));
    theirs.revision = 8;
    // Here b goes offline.
    let mut ours = base.clone();
    ours.site_mut(SiteId::provisional("b")).unwrap().online = false;
    let m = merge3(&base, &ours, &theirs);
    assert!(m.conflicts.is_empty(), "{:?}", m.conflicts);
    assert_eq!(m.network.sites.len(), 3);
    assert!(!m.network.site(real(3)).unwrap().online);
    assert_eq!(m.network.maps, vec![map(3, 130, 30)]);
}

#[test]
fn history_is_bounded() {
    let mut h = Known::default();
    for i in 0..30u64 {
        let mut n = base();
        n.revision = i;
        h.remember(&format!("fp{i}"), &n);
    }
    assert!(h.get("fp0").is_none());
    assert_eq!(h.get("fp29").map(|n| n.revision), Some(29));
    assert_eq!(h.get("fp10").map(|n| n.revision), Some(10));
}

fn fp(n: &Network) -> String {
    crate::config::fingerprint(n)
}

#[test]
fn ancestry_is_bounded_and_read_back() {
    let a = Ancestry::parse(&format!("{} junk {}", "a".repeat(64), "b".repeat(64)));
    assert_eq!(a.render(), format!("{} {}", "a".repeat(64), "b".repeat(64)));
    let mut long = Ancestry::default();
    for i in 0..40u8 {
        long = long.child(&format!("{:064x}", i), u64::from(i) + 1);
    }
    assert_eq!(
        long.render().split(' ').count(),
        1 + Ancestry::KEEP,
        "its own revision, then the networks"
    );
    assert!(long.contains(&format!("{:064x}", 39)), "the newest first");
    assert!(!long.contains(&format!("{:064x}", 0)));
    assert_eq!(Ancestry::parse(&long.render()), long);
}

#[test]
fn a_newer_network_is_merged_only_where_both_changed() {
    let base = base();
    let mut history = Known::default();
    history.remember(&fp(&base), &base);
    let origin = Ancestry::new(7);
    // Ours: b offline, made here from the base.
    let mut ours = base.clone();
    ours.revision = 8;
    ours.site_mut(real(3)).unwrap().online = false;
    let ours_anc = origin.child(&fp(&base), 8);
    // Theirs: the MSS, made elsewhere from the same base.
    let mut theirs = base.clone();
    theirs.revision = 8;
    theirs.mss = Some(1300);
    let theirs_anc = origin.child(&fp(&base), 8);
    let Replace::Merged(m) = on_replace(
        (&ours, &ours_anc),
        Own::Shared,
        &history,
        (&theirs, &theirs_anc),
    ) else {
        panic!("not merged");
    };
    assert_eq!(m.network.revision, 9, "above both");
    assert_eq!(m.network.mss, Some(1300));
    assert!(!m.network.site(real(3)).unwrap().online);
    // Not a change of this site, or theirs was made from ours: taken.
    let take = |own, anc: &Ancestry| on_replace((&ours, &ours_anc), own, &history, (&theirs, anc));
    assert_eq!(take(Own::Nothing, &theirs_anc), Replace::Take);
    assert_eq!(
        take(Own::Shared, &ours_anc.child(&fp(&ours), 9)),
        Replace::Take
    );
    // Where both started is not known: ours is lost.
    assert_eq!(take(Own::Shared, &Ancestry::default()), Replace::Loses);
    let unknown = Ancestry::default().child(&"f".repeat(64), 1);
    assert_eq!(take(Own::Shared, &unknown), Replace::Loses);
    // Both changed the same and nothing else of ours is left: not taken
    // as if it held ours.
    let mut same = ours.clone();
    same.site_mut(real(3)).unwrap().online = true;
    same.site_mut(real(3)).unwrap().vlans = Some(vlans("10"));
    let Replace::Conflicts(what) = on_replace(
        (&ours, &ours_anc),
        Own::Shared,
        &history,
        (&same, &theirs_anc),
    ) else {
        panic!("the conflict is not told");
    };
    assert_eq!(what.len(), 1, "{what:?}");
}

/// A change made here that no other site has: a newer network that says it
/// was made from it (the line of its ancestry proves nothing) is treated
/// like any made meanwhile, and no change is lost unsaid.
#[test]
fn a_change_nobody_has_is_not_held_by_a_network_that_says_so() {
    let base = base();
    let mut history = Known::default();
    history.remember(&fp(&base), &base);
    let origin = Ancestry::new(7);
    // Ours: b offline, made here from the base.
    let mut ours = base.clone();
    ours.revision = 8;
    ours.site_mut(real(3)).unwrap().online = false;
    let ours_anc = origin.child(&fp(&base), 8);
    // Theirs lacks that, and says that it was made from ours.
    let mut theirs = base.clone();
    theirs.revision = 9;
    theirs.mss = Some(1300);
    let claim = ours_anc.child(&fp(&ours), 9);
    let arrives = |own, theirs: &Network, anc: &Ancestry| {
        on_replace((&ours, &ours_anc), own, &history, (theirs, anc))
    };
    // Another site got ours: theirs may well have taken it back.
    assert_eq!(arrives(Own::Shared, &theirs, &claim), Replace::Take);
    // None did: both changes.
    let Replace::Merged(m) = arrives(Own::Unshared, &theirs, &claim) else {
        panic!("the change made here is lost");
    };
    assert!(!m.network.site(real(3)).unwrap().online);
    assert_eq!(m.network.mss, Some(1300));
    // Nothing else named in common: lost, which the site is told.
    let bare = Ancestry::parse(&format!("@9 {}:8", fp(&ours)));
    assert!(bare.holds(&fp(&ours), &ours_anc));
    assert_eq!(arrives(Own::Shared, &theirs, &bare), Replace::Take);
    assert_eq!(arrives(Own::Unshared, &theirs, &bare), Replace::Loses);
    // Theirs changed the same: told too.
    let mut same = theirs.clone();
    same.site_mut(real(3)).unwrap().vlans = Some(vlans("10"));
    assert!(matches!(
        arrives(Own::Unshared, &same, &claim),
        Replace::Conflicts(_)
    ));
    // Theirs holds the change after all: nothing is lost, nothing said.
    let mut holds = ours.clone();
    holds.revision = 9;
    holds.mss = Some(1300);
    assert_eq!(arrives(Own::Unshared, &holds, &claim), Replace::Take);
}

/// A, B, A: a site added here and removed again, while another site that
/// got B changed something else. The A after B is another network than
/// the A before it (only that one is in the other's ancestry), and where
/// both started from is B, not that earlier A: both merges keep both
/// changes. Also where the revision of the first A is not known (an
/// ancestry not kept): ours has its content twice then.
#[test]
fn the_same_content_again_is_another_network() {
    for anc_a in [Ancestry::new(7), Ancestry::default()] {
        a_b_a(&anc_a);
    }
}

fn a_b_a(anc_a: &Ancestry) {
    let a = base();
    let mut b = a.clone();
    b.revision = 8;
    b.sites.push(site("dummy", 9));
    let mut a_again = a.clone();
    a_again.revision = 9;
    assert_eq!(fp(&a_again), fp(&a));
    let anc_b = anc_a.child(&fp(&a), 8);
    let anc_a_again = anc_b.child(&fp(&b), 9);
    // There, made from B: the MSS.
    let mut c = b.clone();
    c.revision = 10;
    c.mss = Some(1300);
    let anc_c = anc_b.child(&fp(&b), 10);
    let mut here = Known::default();
    let mut there = Known::default();
    for n in [&a, &b] {
        here.remember(&fp(n), n);
        there.remember(&fp(n), n);
    }
    there.remember(&fp(&c), &c);
    // Here C arrives: it does not hold the removal.
    let Replace::Merged(m) = on_replace((&a_again, &anc_a_again), Own::Shared, &here, (&c, &anc_c))
    else {
        panic!("taken as if it held the removal");
    };
    assert!(m.network.site(real(9)).is_none(), "the removal stays");
    assert_eq!(m.network.mss, Some(1300), "so does the MSS");
    // There a network made here from A again arrives (hq's VLANs).
    let mut d = a_again.clone();
    d.revision = 11;
    d.site_mut(real(1)).unwrap().vlans = Some(vlans("10,30"));
    let anc_d = anc_a_again.child(&fp(&a_again), 11);
    let Replace::Merged(m) = on_replace((&c, &anc_c), Own::Shared, &there, (&d, &anc_d)) else {
        panic!("not merged");
    };
    assert!(m.network.site(real(9)).is_none(), "not added again");
    assert_eq!(m.network.mss, Some(1300));
    assert_eq!(m.network.site(real(1)).unwrap().vlans, Some(vlans("10,30")));
}

/// A, B, A, and B comes back with a higher revision only (another site
/// counted it on): ours was made from that B itself, so the step back
/// stays, where A, what both were made from, said that nothing changed
/// here.
#[test]
fn an_earlier_network_with_a_higher_revision_takes_nothing_back() {
    let a = base();
    let mut b = a.clone();
    b.revision = 8;
    b.mss = Some(1300);
    let mut ours = a.clone();
    ours.revision = 9;
    let anc_b = Ancestry::new(7).child(&fp(&a), 8);
    let anc_ours = anc_b.child(&fp(&b), 9);
    let mut history = Known::default();
    for n in [&a, &b] {
        history.remember(&fp(n), n);
    }
    let mut counted_on = b.clone();
    counted_on.revision = 11;
    let arrives =
        |own, anc: &Ancestry| on_replace((&ours, &anc_ours), own, &history, (&counted_on, anc));
    for own in [Own::Unshared, Own::Shared] {
        let Replace::Merged(m) = arrives(own, &anc_b) else {
            panic!("the step back is lost");
        };
        assert_eq!((m.network.mss, m.network.revision), (None, 12));
        assert!(m.conflicts.is_empty());
        // The other site takes it, also where B was a change of its own
        // (which this site got from it): both end at the same network.
        let anc = Ancestry::joined((&fp(&b), &anc_b), (&fp(&ours), &anc_ours), 12);
        for own in [Own::Nothing, Own::Shared] {
            let theirs = (&m.network, &anc);
            let back = on_replace((&counted_on, &anc_b), own, &history, theirs);
            assert_eq!(back, Replace::Take, "{own:?}");
        }
    }
    // Another site took the step back and went to B again on purpose: that
    // is another B, made from ours.
    let again = anc_ours.child(&fp(&ours), 10);
    assert_eq!(arrives(Own::Shared, &again), Replace::Take);
    // It does not tell which B it is (an older version, an ancestry not
    // kept): no guess.
    let old = Ancestry::parse(&format!("{} {}", fp(&ours), fp(&a)));
    assert_eq!(arrives(Own::Shared, &old), Replace::Take);
    assert_eq!(arrives(Own::Shared, &Ancestry::default()), Replace::Loses);
}

#[test]
fn a_view_changed_from_an_older_one_keeps_the_newer_changes() {
    // b is a client of hq.
    let mut full = base();
    full.site_mut(real(3)).unwrap().uplink = Some(real(1));
    let mut history = Known::default();
    history.remember(&fp(&full), &full);
    let old_view = crate::view::view_for(&full, real(3));
    // Meanwhile at hq: the MSS; b sends a change made on the old view.
    let mut now = full.clone();
    now.mss = Some(1300);
    now.revision = 8;
    let mut pushed = old_view.clone();
    pushed.site_mut(real(3)).unwrap().vlans = Some(vlans("10"));
    pushed.revision = 8;
    let anc = Ancestry::default().child(&fp(&old_view), 7);
    let m = rebase_view(&history, None, &now, real(3), &pushed, &anc).unwrap();
    assert_eq!(m.network.mss, Some(1300), "the change of hq stays");
    assert_eq!(m.network.site(real(3)).unwrap().vlans, Some(vlans("10")));
    assert_eq!(m.network.revision, 8, "that of the client");
    // Made from the current view, or an unknown one: as it is.
    let current = Ancestry::default().child(&fp(&crate::view::view_for(&now, real(3))), 8);
    assert!(rebase_view(&history, None, &now, real(3), &pushed, &current).is_none());
    assert!(rebase_view(&Known::default(), None, &now, real(3), &pushed, &anc).is_none());
    // A, B, A: hq took b's change of its VLANs back (b kept its ancestry:
    // it got the same content), b changed more from that change. The view
    // has the content again that b had before: the step back stays.
    let mut with_vlans = now.clone();
    with_vlans.site_mut(real(3)).unwrap().vlans = Some(vlans("10"));
    with_vlans.revision = 9;
    let mut back = now.clone();
    back.revision = 10;
    history.remember(&fp(&with_vlans), &with_vlans);
    history.remember(&fp(&back), &back);
    let first = crate::view::view_for(&with_vlans, real(3));
    let mut second = first.clone();
    second.rename_site(real(3), "b2");
    second.revision = 10;
    let anc = current.child(&fp(&first), 10);
    let m = rebase_view(&history, None, &back, real(3), &second, &anc).expect("as if made from it");
    assert_eq!(
        m.network.site(real(3)).unwrap().vlans,
        None,
        "the step back"
    );
    assert_eq!(m.network.site(real(3)).unwrap().name, "b2", "b's change");
}

/// A, B, A at the client: b changed its VLANs (B, which hq took), undid
/// that (A again, the content of hq's older view) and changed more, before
/// hq got the undo. Made from B, which hq has: taken as it is, the undo
/// kept (from the older view A as the base, hq's B came back).
#[test]
fn a_view_the_client_went_back_to_is_not_the_older_one() {
    let mut full = base();
    full.site_mut(real(3)).unwrap().uplink = Some(real(1));
    let mut history = Known::default();
    history.remember(&fp(&full), &full);
    let a = crate::view::view_for(&full, real(3));
    // b's change B (revision 8), taken at hq.
    let mut with_vlans = full.clone();
    with_vlans.site_mut(real(3)).unwrap().vlans = Some(vlans("10"));
    with_vlans.revision = 8;
    history.remember(&fp(&with_vlans), &with_vlans);
    let b = crate::view::view_for(&with_vlans, real(3));
    // At b: A (7), B (8), A again (9), then the rename (10).
    let anc_b = Ancestry::new(7).child(&fp(&a), 8);
    let anc_undo = anc_b.child(&fp(&b), 9);
    let mut renamed = a.clone();
    renamed.rename_site(real(3), "b2");
    renamed.revision = 10;
    let anc = anc_undo.child(&fp(&a), 10);
    assert!(
        rebase_view(&history, None, &with_vlans, real(3), &renamed, &anc).is_none(),
        "made from B, the view hq has: as it is"
    );
    // Where hq does not have B yet, A is the newest both had.
    assert!(rebase_view(&history, None, &full, real(3), &renamed, &anc).is_none());
}

/// b counted its revision on with what it has while hq changed something: b
/// changed nothing, so hq's change stays. Also where what b has was made from
/// nothing hq knows (its first network).
#[test]
fn a_view_as_it_was_here_is_no_change() {
    let mut full = base();
    full.site_mut(real(3)).unwrap().uplink = Some(real(1));
    let mut history = Known::default();
    history.remember(&fp(&full), &full);
    let mut now = full.clone();
    now.vlans = vlans("10-20");
    now.revision = 8;
    history.remember(&fp(&now), &now);
    let mut pushed = crate::view::view_for(&full, real(3));
    pushed.revision = 8;
    let first = Ancestry::new(full.revision);
    let m = rebase_view(&history, None, &now, real(3), &pushed, &first).unwrap();
    assert_eq!(m.network, {
        let mut view = crate::view::view_for(&now, real(3));
        view.revision = 8;
        view
    });
    assert!(!m.took_ours && m.conflicts.is_empty(), "{m:?}");
    // A, B, A: b went back to that content itself, after B, which hq never
    // got: made from something not known here, as it is.
    let undone = Ancestry::new(8).child("b", 9);
    assert!(rebase_view(&history, None, &now, real(3), &pushed, &undone).is_none());
}

/// Between two servers: one made b a client, the other changed its VLANs on
/// what was before. Both are kept, with what goes with the role; and to the
/// server that did the one, the result holds its change (it is not told that
/// it is lost).
#[test]
fn a_new_role_goes_with_vlans_changed_on_the_old_one() {
    let base = base();
    let first = Ancestry::new(base.revision);
    let mut history = Known::default();
    history.remember(&fp(&base), &base);
    let mut role = base.clone();
    role.make_client(real(3), real(1), true);
    role.site_mut(real(3)).unwrap().changes = Changes::Client;
    role.revision += 1;
    let mut ranges = base.clone();
    ranges.site_mut(real(3)).unwrap().vlans = Some(vlans("10"));
    ranges.revision += 2;
    let (of_role, of_ranges) = (
        first.child(&fp(&base), role.revision),
        first.child(&fp(&base), ranges.revision),
    );
    let sides = [(&role, &of_role), (&ranges, &of_ranges)];
    for (ours, theirs) in [(sides[0], sides[1]), (sides[1], sides[0])] {
        let Replace::Merged(m) = on_replace(ours, Own::Unshared, &history, theirs) else {
            panic!("put together");
        };
        assert!(m.conflicts.is_empty() && m.kept_ours.is_empty(), "{m:?}");
        let b = m.network.site(real(3)).unwrap();
        assert_eq!((b.uplink, b.encrypted), (Some(real(1)), true));
        assert_eq!(b.changes, Changes::Client);
        assert_eq!(b.vlans, Some(vlans("10")));
        // Each of both holds its change in that.
        let anc = Ancestry::joined(
            (&fp(theirs.0), theirs.1),
            (&fp(ours.0), ours.1),
            m.network.revision,
        );
        for side in sides {
            let taken = on_replace(side, Own::Unshared, &history, (&m.network, &anc));
            assert_eq!(taken, Replace::Take);
        }
    }
}

/// `wanderlan revert`: one change taken back, a later one kept; a unit a
/// later change changed again refuses it (`--to` takes the whole network
/// back: the sites added since go, those removed since come back).
#[test]
fn a_revision_is_reverted_alone_unless_changed_again() {
    // Revision 8 takes b offline and maps VLAN 10 at a; revision 9 sets
    // the MSS and adds a site.
    let before = base();
    let mut at = before.clone();
    at.revision = 8;
    at.site_mut(real(3)).unwrap().online = false;
    at.maps.push(map(2, 110, 10));
    let mut now = at.clone();
    now.revision = 9;
    now.mss = Some(1300);
    now.sites.push(site("new", 9));
    let reverted = revert(&at, &before, &now).unwrap();
    assert_eq!(reverted.revision, 9, "the revision of now");
    assert!(reverted.site(real(3)).unwrap().online);
    assert!(reverted.maps.is_empty());
    assert_eq!(reverted.mss, Some(1300), "the later change stays");
    assert!(
        reverted.site(real(9)).is_some(),
        "so does the site added since"
    );
    // Reverting the later one keeps revision 8.
    let without_9 = revert(&now, &at, &now).unwrap();
    assert_eq!(without_9.mss, None);
    assert!(without_9.site(real(9)).is_none());
    assert!(!without_9.site(real(3)).unwrap().online);
    // b changed again since (its VLANs, the same unit as its online
    // state): refused, naming it.
    let mut again = now.clone();
    again.site_mut(real(3)).unwrap().vlans = Some(vlans("10"));
    let refused = revert(&at, &before, &again).unwrap_err();
    assert_eq!(refused.len(), 1, "{refused:?}");
    assert!(refused[0].contains("site \"b\""), "{refused:?}");
    // The whole network as at revision 7: the new site goes.
    let RevertedTo {
        network: to,
        gone,
        back,
    } = revert_to(&before, &again);
    assert_eq!((gone, back), (vec!["new".to_string()], vec![]));
    assert_eq!(to.revision, 9);
    assert!(to.site(real(9)).is_none());
    assert!(to.site(real(3)).unwrap().online);
    assert_eq!(to.site(real(3)).unwrap().vlans, None);
    assert_eq!((to.mss, to.maps.len()), (None, 0));
    // A site removed since comes back.
    let mut without_b = again.clone();
    without_b.sites.retain(|s| s.id != real(3));
    let reverted = revert_to(&before, &without_b);
    assert_eq!(reverted.back, ["b"]);
    assert!(reverted.network.site(real(3)).is_some());
}

/// What became of a change of the client a in the network of its uplink hq,
/// each part told by the numbers of its signatures.
#[test]
fn a_change_the_uplink_lost_is_told_from_one_it_changed_again() {
    use crate::identity::Identity;
    use crate::signed::{Record, changes, units};
    let (hq, a) = (
        Identity::from_secret([1; 32]),
        Identity::from_secret([2; 32]),
    );
    let mut base = base();
    base.sites[0].id = hq.id();
    base.sites[1].id = a.id();
    base.sites[1].uplink = Some(hq.id());
    base.sites[2].uplink = Some(a.id());
    let b = base.sites[2].id;
    let signed = |by: &Identity, seq, network: &Network, units: Vec<Unit>, on: &Records| {
        let mut out = on.clone();
        for unit in units {
            out.insert(Record::sign(by, unit, seq, network, &[7; 64]));
        }
        out
    };
    let first = signed(&hq, 7, &base, units(&base), &Records::default());
    // `change` made by `by` on a network, with its signatures.
    let change = |by: &Identity, on: &(Network, Records), change: &dyn Fn(&mut Network)| {
        let mut network = on.0.clone();
        change(&mut network);
        network.revision += 1;
        let parts = changes(&on.0, &network, &[]);
        let records = signed(by, network.revision, &network, parts, &on.1);
        (network, records)
    };
    let base = (base, first);
    let other = change(&hq, &base, &|n| n.mss = Some(1300));
    let other = change(&hq, &other, &|n| n.mss = Some(1301));
    let what = |ours: &(Network, Records), theirs: &(Network, Records)| {
        let changed = changes(&base.0, &ours.0, &[]);
        let view = theirs.1.for_view(&theirs.0, a.id());
        sent_change((&ours.0, &ours.1), changed.iter(), (&theirs.0, &view))
    };
    let limit = |n: &mut Network| n.set_tunnel_limit(a.id(), b, Some(vlans("10")));
    let remove = |n: &mut Network| n.sites.retain(|s| s.id != b);
    let offline = |n: &mut Network| n.site_mut(b).unwrap().online = false;
    for made in [&limit as &dyn Fn(&mut Network), &remove, &offline] {
        let ours = change(&a, &base, made);
        assert_eq!(what(&ours, &other), SentChange::Lost);
        // Taken over, and something else changed since.
        let later = change(&hq, &ours, &|n| n.mss = Some(1300));
        assert_eq!(what(&ours, &later), SentChange::Had);
    }
    // Taken back there: nothing tells that from one it never had and
    // changed itself.
    let ours = change(&a, &base, &offline);
    let back = change(&hq, &ours, &|n| n.site_mut(b).unwrap().online = true);
    assert_eq!(what(&ours, &back), SentChange::Unknown);
    let ours = change(&a, &base, &limit);
    let back = change(&hq, &ours, &|n| n.tunnels.clear());
    assert_eq!(what(&ours, &back), SentChange::Unknown);
    // But where another part of it is still there.
    let both = change(&a, &base, &|n| {
        offline(n);
        limit(n);
    });
    let back = change(&hq, &both, &|n| n.site_mut(b).unwrap().online = true);
    assert_eq!(what(&both, &back), SentChange::Had);
    // A site added by hand, whose box joined there since: it is there.
    let ours = change(&a, &base, &|n| {
        n.sites.push(Site {
            id: SiteId::provisional("new"),
            uplink: Some(a.id()),
            ..site("new", 9)
        });
    });
    let mut joined = ours.clone();
    joined.0.rekey(SiteId::provisional("new"), real(9));
    joined.0.revision += 1;
    assert_eq!(what(&ours, &joined), SentChange::Had);
    // Gone: the uplink tells its client nothing of what it removed.
    let gone = change(&hq, &ours, &|n| n.sites.retain(|s| s.name != "new"));
    assert_eq!(what(&ours, &gone), SentChange::Unknown);
    assert_eq!(what(&ours, &other), SentChange::Unknown);
}
