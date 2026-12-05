//! Two changes of one network made at the same time, put together.
//!
//! Two sites changed the network from the same `base` (two servers within
//! a commit timeout, a client that pushes onto a view that has changed
//! since): `ours` and `theirs`. What only one of them changed is taken
//! over, unit by unit: the units of [`crate::signed`] (each is signed as a
//! whole, so it is taken whole): the VLANs and settings of the network,
//! where a site is, its name, its ports, its tunnel (VLANs, mappings,
//! breakouts, port forwards, online state, encryption), its own VLANs,
//! each tunnel limit, the encryption of each tunnel between servers. Where
//! both
//! changed the same unit differently, `theirs` wins and the unit is named
//! in [`Merge3::conflicts`] (unless the caller keeps ours: a newer
//! signature). Sites that got another identity on one side (a claim, a box
//! that joined again) are followed on the other first.
//!
//! The result is not validated: two changes that are fine on their own can
//! contradict each other (the same mapped VLAN twice); the caller checks.

use std::collections::BTreeSet;

use crate::config::Network;
use crate::identity::SiteId;
use crate::rename::rekeyed;
use crate::signed::{Unit, content, copy_unit};

/// What [`merge3`] made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Merge3 {
    /// `theirs` with what only `ours` changed (the revision of `theirs`).
    pub network: Network,
    /// The units both changed differently (`theirs` kept them), in words.
    pub conflicts: Vec<String>,
    /// The units both changed differently where ours was kept, in words.
    pub kept_ours: Vec<String>,
    /// True if anything of `ours` was taken over.
    pub took_ours: bool,
}

/// Puts `ours` and `theirs`, both changed from `base`, together (see the
/// module doc).
pub fn merge3(base: &Network, ours: &Network, theirs: &Network) -> Merge3 {
    merge3_with(base, ours, theirs, |_| false)
}

/// [`merge3`], where `ours_wins` tells for a unit both changed whether ours
/// is kept (it carries the newer signature).
pub fn merge3_with(
    base: &Network,
    ours: &Network,
    theirs: &Network,
    ours_wins: impl Fn(&Unit) -> bool,
) -> Merge3 {
    // The identities of both sides.
    let (base, theirs_rekeys) = rekeyed(base, theirs);
    let mut ours = ours.clone();
    for (from, to) in &theirs_rekeys {
        ours.rekey(*from, *to);
    }
    let (base, ours_rekeys) = rekeyed(&base, &ours);
    let mut out = theirs.clone();
    for (from, to) in &ours_rekeys {
        out.rekey(*from, *to);
    }
    let mut m = Merger {
        conflicts: Vec::new(),
        kept_ours: Vec::new(),
        took: !ours_rekeys.is_empty(),
    };
    let units = m.sites(&base, &ours, &mut out);
    for unit in units {
        m.unit(&base, &ours, &mut out, &unit, &ours_wins);
    }
    out.canonicalize();
    Merge3 {
        network: out,
        conflicts: m.conflicts,
        kept_ours: m.kept_ours,
        took_ours: m.took,
    }
}

/// The network `now` without the change that made revision `at` from
/// `before` (the revision before it), unit by unit: what later changes
/// changed stays, sites added since too. `Err`: what later changes changed
/// again of what that change changed, in words; it cannot be taken back
/// alone. The result has the revision of `now`.
pub fn revert(at: &Network, before: &Network, now: &Network) -> Result<Network, Vec<String>> {
    let m = merge3(at, now, before);
    if !m.conflicts.is_empty() {
        return Err(m.conflicts);
    }
    let mut network = m.network;
    network.revision = now.revision;
    Ok(network)
}

/// What [`revert_to`] made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevertedTo {
    /// The network as it was, with the revision of `now`.
    pub network: Network,
    /// The sites of `now` it lacks (added later, they go), by name.
    pub gone: Vec<String>,
    /// Its sites that `now` lacks (removed later, they come back with the
    /// identities they had then), by name.
    pub back: Vec<String>,
}

/// The whole network as it was at `at`, with the identities its sites took
/// since (as `now` has them) and the revision of `now`; with the sites that
/// go and those that come back.
pub fn revert_to(at: &Network, now: &Network) -> RevertedTo {
    let (mut network, _) = rekeyed(at, now);
    network.revision = now.revision;
    network.canonicalize();
    let gone = now
        .sites
        .iter()
        .filter(|s| network.site(s.id).is_none())
        .map(|s| now.label(s.id))
        .collect();
    let back = network
        .sites
        .iter()
        .filter(|s| now.site(s.id).is_none())
        .map(|s| network.label(s.id))
        .collect();
    RevertedTo {
        network,
        gone,
        back,
    }
}

/// True if the site `id` is the same in `a` and `b`, all its units.
fn same_site(a: &Network, b: &Network, id: SiteId) -> bool {
    Unit::of_site(id)
        .iter()
        .all(|u| content(a, u) == content(b, u))
}

struct Merger {
    conflicts: Vec<String>,
    kept_ours: Vec<String>,
    took: bool,
}

impl Merger {
    /// The sites added and removed here; returns the units to merge one by
    /// one (those of the sites all three have, the network, the limits, the
    /// encrypted pairs).
    fn sites(&mut self, base: &Network, ours: &Network, out: &mut Network) -> Vec<Unit> {
        // Removed here: gone, unless changed there.
        for b in &base.sites {
            if ours.site(b.id).is_some() {
                continue;
            }
            match out.site(b.id) {
                Some(_) if same_site(base, out, b.id) => {
                    out.sites.retain(|s| s.id != b.id);
                    out.maps.retain(|m| m.site != b.id);
                    self.took = true;
                }
                Some(t) => self
                    .conflicts
                    .push(format!("site \"{}\" (removed here, changed there)", t.name)),
                None => {}
            }
        }
        let mut units = vec![Unit::Network];
        for o in &ours.sites {
            match (base.site(o.id).is_some(), out.site(o.id).is_some()) {
                // Added here only: added (after their sites).
                (false, false) => {
                    out.sites.push(o.clone());
                    out.maps.extend(ours.maps_of(o.id).cloned());
                    self.took = true;
                }
                (false, true) => {
                    if !same_site(ours, out, o.id) {
                        self.conflicts
                            .push(format!("site \"{}\" (added on both sides)", o.name));
                    }
                }
                (true, false) => {
                    if !same_site(base, ours, o.id) {
                        self.conflicts
                            .push(format!("site \"{}\" (changed here, removed there)", o.name));
                    }
                }
                (true, true) => units.extend(Unit::of_site(o.id)),
            }
        }
        let limits: BTreeSet<[SiteId; 2]> = base
            .tunnels
            .iter()
            .chain(ours.tunnels.iter())
            .map(|t| t.sites)
            .collect();
        units.extend(limits.into_iter().map(Unit::Limit));
        let pairs: BTreeSet<[SiteId; 2]> = base
            .encrypted
            .iter()
            .chain(ours.encrypted.iter())
            .copied()
            .collect();
        units.extend(pairs.into_iter().map(Unit::Encrypted));
        units
    }

    /// One unit: `out` holds theirs; ours where only ours changed it (or
    /// where `ours_wins`).
    fn unit(
        &mut self,
        base: &Network,
        ours: &Network,
        out: &mut Network,
        unit: &Unit,
        ours_wins: impl Fn(&Unit) -> bool,
    ) {
        let (b, o, t) = (content(base, unit), content(ours, unit), content(out, unit));
        if o == b || o == t {
            return;
        }
        if t == b {
            copy_unit(ours, out, unit);
            self.took = true;
        } else if ours_wins(unit) {
            self.kept_ours.push(unit.describe(out));
            copy_unit(ours, out, unit);
            self.took = true;
        } else {
            self.conflicts.push(unit.describe(out));
        }
    }
}

/// The fingerprints of the networks a site confirmed last, each with the
/// one it was made from: the bases [`merge3`] needs. Bounded; the oldest go
/// first.
#[derive(Debug, Clone, Default)]
pub struct Known {
    known: Vec<(String, Network)>,
}

impl Known {
    /// How many networks are kept.
    pub const KEEP: usize = 20;

    /// Remembers `network` under its fingerprint `fp`.
    pub fn remember(&mut self, fp: &str, network: &Network) {
        self.known.retain(|(f, _)| f != fp);
        self.known.push((fp.to_string(), network.clone()));
        if self.known.len() > Self::KEEP {
            self.known.remove(0);
        }
    }

    /// The network with the fingerprint `fp`, if known.
    pub fn get(&self, fp: &str) -> Option<&Network> {
        self.known.iter().find(|(f, _)| f == fp).map(|(_, n)| n)
    }

    /// The networks, the newest first.
    pub fn iter(&self) -> impl Iterator<Item = &Network> {
        self.known.iter().rev().map(|(_, n)| n)
    }

    /// Forgets everything (a reset).
    pub fn clear(&mut self) {
        self.known.clear();
    }
}

/// The fingerprints a network was made from, the newest first (bounded):
/// whether a network another site has already holds the changes of this
/// one, and where both started from if not. Sent with the network (see
/// `wanderland`'s sync), never part of its fingerprint.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ancestry(Vec<String>);

impl Ancestry {
    /// How many fingerprints are kept.
    pub const KEEP: usize = 16;

    /// Reads the fingerprints separated by spaces (anything else is left
    /// out).
    pub fn parse(words: &str) -> Self {
        let is_fp = |w: &&str| w.len() == 64 && w.bytes().all(|b| b.is_ascii_hexdigit());
        let mut out = Self(Vec::new());
        for w in words.split_whitespace().filter(is_fp) {
            out.push(w);
        }
        out
    }

    /// The fingerprints separated by spaces.
    pub fn render(&self) -> String {
        self.0.join(" ")
    }

    /// True if there are none (a network of an older version).
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// True if `fp` is one of them.
    pub fn contains(&self, fp: &str) -> bool {
        self.0.iter().any(|f| f == fp)
    }

    /// The ancestry of a network made from the one with fingerprint `fp`
    /// and this ancestry.
    pub fn child(&self, fp: &str) -> Self {
        let mut out = Self(vec![fp.to_string()]);
        for f in &self.0 {
            out.push(f);
        }
        out
    }

    /// The ancestry of a network put together from two: both, each with
    /// its own.
    pub fn joined(a: (&str, &Self), b: (&str, &Self)) -> Self {
        let mut out = a.1.child(a.0);
        out.push(b.0);
        for f in &b.1.0 {
            out.push(f);
        }
        out
    }

    fn push(&mut self, fp: &str) {
        if self.0.len() < Self::KEEP && !self.contains(fp) {
            self.0.push(fp.to_string());
        }
    }
}

/// A view the client `client` changed from an older view than the one it
/// gets from `full` now: its changes put onto the current view (where both
/// changed the same, the current view's). `None` if it was made from the
/// current view, or from one not in `history` (the networks confirmed
/// here).
pub fn rebase_view(
    history: &Known,
    full: &Network,
    client: crate::identity::SiteId,
    pushed: &Network,
    ancestry: &Ancestry,
) -> Option<Merge3> {
    use crate::config::fingerprint;
    let current = crate::view::view_for(full, client);
    let current_fp = fingerprint(&current);
    if ancestry.is_empty() || ancestry.contains(&current_fp) || fingerprint(pushed) == current_fp {
        return None;
    }
    let views: Vec<(String, Network)> = history
        .iter()
        .map(|n| {
            let v = crate::view::view_for(n, client);
            (fingerprint(&v), v)
        })
        .collect();
    let base = ancestry
        .0
        .iter()
        .find_map(|f| views.iter().find(|(vf, _)| vf == f).map(|(_, v)| v))?;
    let mut m = merge3(base, pushed, &current);
    m.network.revision = m.network.revision.max(pushed.revision);
    // Not what the client has: above its revision, else it keeps its own
    // (it takes only a higher one from its uplink).
    if fingerprint(&m.network) != fingerprint(pushed) {
        m.network.revision = crate::config::next_revision(m.network.revision);
    }
    Some(m)
}

/// What becomes of the confirmed network `ours` when a newer `theirs`
/// arrives that replaces it (from a server: see [`on_replace`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Replace {
    /// It holds everything of ours (or ours has nothing of its own).
    Take,
    /// Both changed it: put together, their revision counted on.
    Merged(Box<Merge3>),
    /// Ours holds a change that theirs lacks, and where both started from is
    /// not known (any more): ours is lost.
    Loses,
}

/// Decides how `theirs` (with its ancestry) replaces `ours`: `own` tells
/// whether ours holds a change made at this site that may not have reached
/// others; `history` holds the networks confirmed here, the bases.
pub fn on_replace(
    ours: (&Network, &Ancestry),
    own: bool,
    history: &Known,
    theirs: (&Network, &Ancestry),
) -> Replace {
    on_replace_with(ours, own, history, theirs, |_| false)
}

/// [`on_replace`], where `ours_wins` tells for a unit both changed whether
/// ours is kept (see [`merge3_with`]).
pub fn on_replace_with(
    ours: (&Network, &Ancestry),
    own: bool,
    history: &Known,
    theirs: (&Network, &Ancestry),
    ours_wins: impl Fn(&Unit) -> bool,
) -> Replace {
    let ours_fp = crate::config::fingerprint(ours.0);
    if !own || theirs.1.contains(&ours_fp) {
        return Replace::Take;
    }
    // The newest network both were made from.
    let Some(base) = theirs
        .1
        .0
        .iter()
        .filter(|f| ours.1.contains(f))
        .find_map(|f| history.get(f))
    else {
        return Replace::Loses;
    };
    let mut m = merge3_with(base, ours.0, theirs.0, ours_wins);
    if !m.took_ours {
        return Replace::Take;
    }
    m.network.revision = crate::config::next_revision(ours.0.revision.max(theirs.0.revision));
    Replace::Merged(Box::new(m))
}

#[cfg(test)]
mod tests;
