//! Two networks put together ([`crate::merge3`]), as the sites that have one
//! or the other will judge the result.
//!
//! A site judges what changed by the rights in the network it has
//! ([`super::check`]). Where one side made a server a client (or a client a
//! server) and the other changed something on what was before, the result has
//! parts that nobody signed as they are now, or that one of the sides does not
//! take: signed with an older number than it has (or the same, where it signed
//! something else with that itself), or by a site that may not
//! change them there. Each side then keeps what it has, and refuses what the
//! other says, until someone changes the same part again.
//!
//! So whoever puts the two together settles these parts ([`settle`]): a change
//! of a site that may not make it as the other side sees the network goes; the
//! rest it signs anew, if it may make that change on both sides. If it may not,
//! another site can ([`Settled::left_to`]).

use std::collections::BTreeSet;

use super::{Record, Records, Unit, changes, checked, content, copy_unit, rekeyed, rekeys};
use crate::config::Network;
use crate::identity::SiteId;
use crate::{policy, topology};

/// What has to be done so that both sides take what was put together.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Settled {
    /// The parts this site signs anew.
    pub sign: Vec<Unit>,
    /// The parts where the change of theirs goes, in words.
    pub kept_ours: Vec<String>,
    /// The parts where the change of ours goes, in words.
    pub kept_theirs: Vec<String>,
    /// The parts one of the sides refuses and this site may not sign.
    pub open: Vec<Unit>,
    /// A server that may sign all of those.
    pub left_to: Option<SiteId>,
}

/// One of the two networks, with the identities of the result.
struct Side<'a> {
    /// The site it comes from, and whether that is this one, which says that
    /// its own change goes.
    by: SiteId,
    gives_way: bool,
    network: Network,
    rekeys: Vec<(SiteId, SiteId)>,
    records: &'a Records,
}

impl<'a> Side<'a> {
    fn new(
        (network, records): (&Network, &'a Records),
        (by, me): (SiteId, SiteId),
        merged: &Network,
        all: [&Records; 2],
    ) -> Self {
        let rekeys = rekeys(network, merged, &all);
        Self {
            by,
            gives_way: by == me,
            network: rekeyed(network, &rekeys),
            rekeys,
            records,
        }
    }

    /// True if `unit` is another one in `merged` than on this side.
    fn sees(&self, merged: &Network, unit: &Unit) -> bool {
        content(&self.network, unit) != content(merged, unit)
    }

    /// True if `site` may change `unit` to what it is in `merged`, as this side
    /// sees the network.
    fn lets(&self, merged: &Network, unit: &Unit, site: SiteId) -> bool {
        policy::authorized(&self.network, merged, unit, site)
    }

    /// The number of the record of `unit` on this side.
    fn seq(&self, unit: &Unit) -> u64 {
        let was = self.rekeys.iter();
        let was = was.fold(*unit, |u, (from, to)| u.rekeyed(*to, *from));
        self.records.seq(unit).max(self.records.seq(&was))
    }

    /// True if this side takes `unit` of `merged` with one of the records.
    fn takes(&self, merged: &Network, unit: &Unit, all: [&Records; 2]) -> bool {
        !self.sees(merged, unit)
            || all.iter().filter_map(|r| r.get(unit)).any(|r| {
                r.seq >= self.seq(unit)
                    && !self.signed_as_new(unit, r)
                    && self.lets(merged, unit, r.signer)
                    && r.verifies(merged)
            })
    }

    /// True if the site this side comes from (or one below it) signed another
    /// state of `unit` with the number of `record`: it takes that for no newer
    /// one, unless it gives way.
    fn signed_as_new(&self, unit: &Unit, record: &Record) -> bool {
        let mine = |id: SiteId| id == self.by || topology::is_below(&self.network, id, self.by);
        let had = self.records.get(unit).filter(|r| r.seq == record.seq);
        let own = |r: &Record| mine(r.signer) && self.lets(&self.network, unit, r.signer);
        !self.gives_way && had.is_some_and(|r| !r.same(record) && own(r))
    }

    /// True if this side may not take what `other` made of `unit`, whoever
    /// signs it: who changed it there may not, as this side sees the network.
    /// Or that is older than what this side has, and the site `other` comes
    /// from may not change it either: it would bring back a state of a site
    /// it has nothing to do with (one it kept, with its valid signature).
    fn denies(&self, other: &Self, merged: &Network, unit: &Unit) -> bool {
        let lets = |site: SiteId| self.lets(merged, unit, site);
        let record = other.records.valid(&other.network, unit);
        self.sees(merged, unit)
            && !record
                .is_some_and(|r| lets(r.signer) && (r.seq >= self.seq(unit) || lets(other.by)))
    }
}

/// Settles `merged`, put together from `ours` and `theirs` (each with its
/// records), for the sites of both; `me` is this site, `from` the one that
/// `theirs` comes from. What this site may not sign is left to a server that
/// may, unless `alone`; where there is none, one of the two changes goes, if
/// this site may do that. It signs nothing of theirs that it would not take
/// from the site that changed it.
pub fn settle(
    merged: &mut Network,
    ours: (&Network, &Records),
    theirs: (&Network, &Records),
    (me, from): (SiteId, SiteId),
    alone: bool,
) -> Settled {
    let all = [ours.1, theirs.1];
    let sides = [
        Side::new(ours, (me, me), merged, all),
        Side::new(theirs, (from, me), merged, all),
    ];
    settle_sides(merged, sides, all, me, alone)
}

/// `network` is the one of the server `from`, which this site refuses (it has
/// `ours`): a part of it is no newer than here, or a site changed it that may
/// not. The latter stay as they are here; the rest this site signs anew as
/// `from` has it, if it may change that. `None` if it refuses it all the same.
pub fn correct(
    network: &mut Network,
    ours: (&Network, &Records),
    records: &Records,
    (me, from): (SiteId, SiteId),
) -> Option<Settled> {
    let theirs = network.clone();
    let all = [ours.1, records];
    let sides = [
        Side {
            gives_way: false,
            ..Side::new(ours, (me, me), network, all)
        },
        Side::new((&theirs, records), (from, me), network, all),
    ];
    let mut out = settle_sides(network, sides, all, me, true);
    let ours = Side::new(ours, (me, me), network, all);
    let given_way = out.sign.iter().filter(|u| ours.sees(network, u));
    out.kept_theirs = given_way.map(|u| u.describe(network)).collect();
    let nothing = out.sign.is_empty() && out.kept_ours.is_empty();
    (out.open.is_empty() && !nothing).then_some(out)
}

/// [`settle`] for the `sides`, ours and theirs, with their records `all`.
fn settle_sides(
    merged: &mut Network,
    sides: [Side<'_>; 2],
    all: [&Records; 2],
    me: SiteId,
    alone: bool,
) -> Settled {
    let [ours, theirs] = &sides;
    let taken = |merged: &Network, unit: &Unit| sides.iter().all(|s| s.takes(merged, unit, all));
    let may = |merged: &Network, unit: &Unit, site: SiteId| {
        let mut sides = sides.iter();
        sides.all(|s| !s.sees(merged, unit) || s.lets(merged, unit, site))
    };
    let signs =
        |merged: &Network, unit: &Unit| !ours.denies(theirs, merged, unit) && may(merged, unit, me);
    let mut units: BTreeSet<Unit> = BTreeSet::new();
    for side in &sides {
        units.extend(changes(&side.network, merged, &[]));
    }
    units.retain(|unit| in_view(merged, me, unit));
    let mut out = Settled::default();
    for unit in units {
        if taken(merged, &unit) {
            continue;
        }
        if ours.denies(theirs, merged, &unit) {
            keep(ours, merged, &unit, &mut out.kept_ours);
        } else if theirs.denies(ours, merged, &unit) {
            keep(theirs, merged, &unit, &mut out.kept_theirs);
        }
        if taken(merged, &unit) {
            continue;
        }
        if signs(merged, &unit) {
            out.sign.push(unit);
        } else {
            out.open.push(unit);
        }
    }
    if out.open.is_empty() {
        return out;
    }
    if !alone {
        let can = |site: SiteId| out.open.iter().all(|u| may(merged, u, site));
        out.left_to = server_that(merged, me, can);
        if out.left_to.is_some() {
            return out;
        }
    }
    for unit in std::mem::take(&mut out.open) {
        // One of both as it is.
        let mut done = false;
        for (side, words) in [(theirs, &mut out.kept_theirs), (ours, &mut out.kept_ours)] {
            let mut with = merged.clone();
            keep(side, &mut with, &unit, &mut Vec::new());
            if side.sees(&with, &unit) {
                continue;
            }
            let signed = !taken(&with, &unit);
            if signed && !signs(&with, &unit) {
                continue;
            }
            keep(side, merged, &unit, words);
            if signed {
                out.sign.push(unit);
            }
            done = true;
            break;
        }
        if !done {
            out.open.push(unit);
        }
    }
    out
}

/// Settles only the parts of `merged` that neither side has as they are there
/// (nobody can have signed them), where `me` takes changes without a
/// signature too: it signs those, or leaves all to a server that may.
pub fn mixed(
    merged: &Network,
    ours: (&Network, &Records),
    theirs: (&Network, &Records),
    me: SiteId,
) -> Settled {
    let all = [ours.1, theirs.1];
    let sides = [ours, theirs].map(|side| Side::new(side, (me, me), merged, all));
    let may = |site: SiteId, unit: &Unit| sides.iter().all(|s| s.lets(merged, unit, site));
    let mut units = changes(&sides[0].network, merged, &[]);
    units.retain(|unit| sides.iter().all(|s| s.sees(merged, unit)));
    let (sign, open): (Vec<Unit>, Vec<Unit>) = units.into_iter().partition(|u| may(me, u));
    let mut out = Settled {
        sign,
        open,
        ..Default::default()
    };
    if !out.open.is_empty() {
        out.left_to = server_that(merged, me, |site| out.open.iter().all(|u| may(site, u)));
    }
    out
}

/// True if `network` tells the site `me` what `unit` is. To a client it is a
/// view: a site that is not there is not gone, and its server shows its own
/// place otherwise.
fn in_view(network: &Network, me: SiteId, unit: &Unit) -> bool {
    if network.site(me).is_none_or(|s| s.uplink.is_none()) {
        return true;
    }
    if !checked(network, me, unit) {
        return false;
    }
    let mut others = network.sites.iter().filter(|s| unit.touches(s.id));
    match *unit {
        Unit::Network | Unit::Identity(..) => true,
        Unit::Limit(_) | Unit::Encrypted(_) => others.count() == 2,
        _ => others.next().is_some(),
    }
}

/// The first server of `network` besides `me` that `can`.
fn server_that(network: &Network, me: SiteId, can: impl Fn(SiteId) -> bool) -> Option<SiteId> {
    let mut servers = network.sites.iter().filter(|s| s.uplink.is_none());
    servers.find(|s| s.id != me && can(s.id)).map(|s| s.id)
}

/// `unit` is in `merged` as `side` has it, if that can be (a site that only
/// one of both has stays as it is).
fn keep(side: &Side<'_>, merged: &mut Network, unit: &Unit, words: &mut Vec<String>) {
    if !same_role(&side.network, merged, unit) {
        return;
    }
    copy_unit(&side.network, merged, unit);
    if !side.sees(merged, unit) {
        words.push(unit.describe(merged));
    }
}

/// True unless `unit` is the tunnel of a site that is a client in one of the
/// networks and a server in the other: it says what only one of them has.
fn same_role(a: &Network, b: &Network, unit: &Unit) -> bool {
    let client = |n: &Network, id: SiteId| n.site(id).is_some_and(|s| s.uplink.is_some());
    !matches!(*unit, Unit::Tunnel(id) if client(a, id) != client(b, id))
}

#[cfg(test)]
mod tests;
