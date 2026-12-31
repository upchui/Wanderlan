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
//! signature); the same for a site removed here that `theirs` changed.
//! Between two servers ([`on_replace_with`]) what goes with the role of a
//! site (the option `changes` and the encryption of a client) stays with it:
//! where one side made it a client, or a server, and the other changed its
//! VLANs, both are in the result, a tunnel unit that neither side had (the
//! caller settles it, see [`crate::signed::together`]).
//! Sites that got another identity on one side (a claim, a box
//! that joined again) are followed on the other first.
//!
//! The result is not validated: two changes that are fine on their own can
//! contradict each other (the same mapped VLAN twice); the caller checks.

use std::collections::{BTreeMap, BTreeSet};

use crate::config::Network;
use crate::identity::SiteId;
use crate::rename::rekeyed;
use crate::signed::{Records, Unit, content, copy_unit, tunnel_besides_role};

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
    merge3_by(base, ours, theirs, false, ours_wins)
}

/// [`merge3_with`], where `roles` tells whether what goes with the role of a
/// site is put together on its own (see the module doc).
fn merge3_by(
    base: &Network,
    ours: &Network,
    theirs: &Network,
    roles: bool,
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
        roles,
        moved: BTreeMap::new(),
        conflicts: Vec::new(),
        kept_ours: Vec::new(),
        took: !ours_rekeys.is_empty(),
    };
    let units = m.sites(&base, &ours, &mut out, &ours_wins);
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
    Unit::all_of_site(id)
        .iter()
        .all(|u| content(a, u) == content(b, u))
}

struct Merger {
    /// Whether what goes with a role is put together on its own.
    roles: bool,
    /// The sites that are a client in one of the networks and a server in
    /// another. Where that differs between both sides: whether the result has
    /// the role they have in ours.
    moved: BTreeMap<SiteId, Option<bool>>,
    conflicts: Vec<String>,
    kept_ours: Vec<String>,
    took: bool,
}

impl Merger {
    /// The sites added and removed here; returns the units to merge one by
    /// one (those of the sites all three have, the network, the limits, the
    /// encrypted pairs).
    fn sites(
        &mut self,
        base: &Network,
        ours: &Network,
        out: &mut Network,
        ours_wins: impl Fn(&Unit) -> bool,
    ) -> Vec<Unit> {
        // Removed here: gone, unless changed there (or where `ours_wins`:
        // a removal signed after what is there).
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
                Some(t) => {
                    let what = format!("site \"{}\" (removed here, changed there)", t.name);
                    if ours_wins(&Unit::Site(b.id)) {
                        self.kept_ours.push(what);
                        out.remove_sites(&[b.id]);
                        self.took = true;
                    } else {
                        self.conflicts.push(what);
                    }
                }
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
                (true, true) => units.extend(Unit::all_of_site(o.id)),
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
        let client = |n: &Network, id: SiteId| n.site(id).is_some_and(|s| s.uplink.is_some());
        match *unit {
            // (The first unit of its site.)
            Unit::Site(id) if self.roles => {
                let [b, o, t] = [client(base, id), client(ours, id), client(out, id)];
                self.plain(base, ours, out, unit, ours_wins);
                if b != o || o != t {
                    let of_ours = (o != t).then(|| client(out, id) == o);
                    self.moved.insert(id, of_ours);
                }
            }
            Unit::Tunnel(id) if self.moved.contains_key(&id) => {
                self.tunnel_of_moved(base, ours, out, id, ours_wins);
            }
            _ => self.plain(base, ours, out, unit, ours_wins),
        }
    }

    /// The tunnel of the site `id`, which is a client in one of the networks
    /// and a server in another: what goes with the role comes from the side
    /// the result has the role from, the rest is put together like a unit of
    /// its own. (Else one side's VLANs would go with the other's new role, as
    /// both changed the same unit; and what both have would look like a
    /// change of the same, where one has the other's change already.)
    fn tunnel_of_moved(
        &mut self,
        base: &Network,
        ours: &Network,
        out: &mut Network,
        id: SiteId,
        ours_wins: impl Fn(&Unit) -> bool,
    ) {
        let unit = Unit::Tunnel(id);
        // Of (the base, ours, theirs): whether ours is taken, and whether both
        // changed it.
        let decide = |changed: bool, same: bool, theirs_changed: bool| {
            let both = changed && !same && theirs_changed;
            (changed && !same && (!both || ours_wins(&unit)), both)
        };
        let rest = |n: &Network| tunnel_besides_role(n, id);
        let role = |n: &Network| {
            let client = n.site(id).filter(|s| s.uplink.is_some());
            client.map(|s| (s.changes, s.encrypted))
        };
        let (b, o, t) = (rest(base), rest(ours), rest(out));
        let (takes, both) = decide(o != b, o == t, t != b);
        let (b, o, t) = (role(base), role(ours), role(out));
        let (takes_role, both_role) = match self.moved.get(&id) {
            Some(Some(of_ours)) => (*of_ours, false),
            _ => decide(o != b, o == t, t != b),
        };
        let what = unit.describe(out);
        if both && !takes || both_role && !takes_role {
            self.conflicts.push(what);
        } else if both || both_role {
            self.kept_ours.push(what);
        }
        self.took |= takes || takes_role;
        let entry = |n: &Network| n.site(id).map(|s| (s.changes, s.encrypted));
        let with = entry(if takes_role { ours } else { out });
        if takes {
            copy_unit(ours, out, &unit);
        }
        if let (Some(site), Some((changes, encrypted))) = (out.site_mut(id), with) {
            (site.changes, site.encrypted) = (changes, encrypted);
        }
    }

    /// One unit, taken as a whole.
    fn plain(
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

/// The networks a network was made from, the newest first (bounded):
/// whether a network another site has already holds the changes of this
/// one, and where both started from if not. Sent with the network (see
/// `wanderland`'s sync), never part of its fingerprint.
///
/// A network is its fingerprint and the revision it came about at (made
/// or put together, or changed on the way in): the same content comes
/// again later (A, B, A: a site added and removed again), and the A after
/// B is another network than the one before it. That revision stays with
/// the network wherever it goes (a later revision of the same content
/// keeps it, a site keeps it over a restart), so every site names a
/// network alike; 0 where it is not known (one of an older version, or
/// whose ancestry was not kept).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ancestry {
    /// The revision the network with this ancestry came about at.
    since: u64,
    /// The networks it was made from: fingerprint and the revision each
    /// came about at.
    from: Vec<(String, u64)>,
}

impl Ancestry {
    /// How many networks are kept.
    pub const KEEP: usize = 16;

    /// The ancestry of a network that came about at revision `since` from
    /// nothing known here.
    pub fn new(since: u64) -> Self {
        Self {
            since,
            from: Vec::new(),
        }
    }

    /// Reads the words separated by spaces: `@` with the revision of the
    /// network itself, then its networks, each a fingerprint with `:` and
    /// its revision (a bare fingerprint: one of an older version, its
    /// revision is not known). Anything else is left out.
    pub fn parse(words: &str) -> Self {
        let is_fp = |w: &str| w.len() == 64 && w.bytes().all(|b| b.is_ascii_hexdigit());
        let mut out = Self::default();
        for w in words.split_whitespace() {
            if let Some(since) = w.strip_prefix('@') {
                out.since = since.parse().unwrap_or(0);
                continue;
            }
            let (fp, since) = match w.split_once(':') {
                Some((fp, n)) => (fp, n.parse().unwrap_or(0)),
                None => (w, 0),
            };
            if is_fp(fp) {
                out.push((fp, since));
            }
        }
        out
    }

    /// The words separated by spaces (see [`Self::parse`]).
    pub fn render(&self) -> String {
        let since = (self.since != 0).then(|| format!("@{}", self.since));
        let from = self.from.iter().map(|(fp, since)| match since {
            0 => fp.clone(),
            n => format!("{fp}:{n}"),
        });
        since.into_iter().chain(from).collect::<Vec<_>>().join(" ")
    }

    /// True if it names no network (one of an older version, or one whose
    /// ancestry was not kept).
    pub fn is_empty(&self) -> bool {
        self.from.is_empty() && self.since == 0
    }

    /// The revision the network came about at (0: not known).
    pub fn since(&self) -> u64 {
        self.since
    }

    /// True if a network with the content `fp` is one of them, whenever it
    /// came about (for a view: its content is what counts).
    pub fn contains(&self, fp: &str) -> bool {
        self.from.iter().any(|(f, _)| f == fp)
    }

    /// True if the network `fp` with the ancestry `ours` is one of them (not
    /// only the same content). Where a revision is not known, that content
    /// counts only where it is neither twice in this ancestry nor in `ours`
    /// (A, B, A: an A of no known revision may be the A before B, and ours
    /// the A after it).
    pub fn holds(&self, fp: &str, ours: &Self) -> bool {
        let lineage: Vec<(String, u64)> = std::iter::once((fp.to_string(), ours.since))
            .chain(ours.from.iter().cloned())
            .collect();
        self.from
            .iter()
            .any(|e| same(e, (fp, ours.since), &self.from, &lineage))
    }

    /// True if the network `fp` with the ancestry `theirs` is certainly one
    /// of them: the revision both came about at is known. By its content
    /// alone it may be a later one that went back to it (A, B, A).
    fn came_from(&self, fp: &str, theirs: &Self) -> bool {
        theirs.since != 0 && self.from.iter().any(|(f, s)| f == fp && *s == theirs.since)
    }

    /// The fingerprints of the networks both were made from, the newest
    /// first (by this one's order).
    fn shared<'a>(&'a self, other: &'a Self) -> impl Iterator<Item = &'a str> {
        self.from
            .iter()
            .filter(|(fp, since)| {
                other
                    .from
                    .iter()
                    .any(|e| same(e, (fp, *since), &other.from, &self.from))
            })
            .map(|(fp, _)| fp.as_str())
    }

    /// The ancestry of a network that came about at revision `since`, made
    /// from the one with the fingerprint `fp` and this ancestry.
    pub fn child(&self, fp: &str, since: u64) -> Self {
        let mut out = Self {
            since,
            from: vec![(fp.to_string(), self.since)],
        };
        for (f, s) in &self.from {
            out.push((f, *s));
        }
        out
    }

    /// The ancestry of a network put together at revision `since` from two:
    /// both, each with its own.
    pub fn joined(a: (&str, &Self), b: (&str, &Self), since: u64) -> Self {
        let mut out = a.1.child(a.0, since);
        out.push((b.0, b.1.since));
        for (f, s) in &b.1.from {
            out.push((f, *s));
        }
        out
    }

    fn push(&mut self, (fp, since): (&str, u64)) {
        if self.from.len() < Self::KEEP && !self.from.iter().any(|(f, s)| f == fp && *s == since) {
            self.from.push((fp.to_string(), since));
        }
    }
}

/// True if the network `e` (of the list `a`) is the network `fp` that came
/// about at `since` (of the list `b`): the same content that came about at
/// the same revision. Where a revision is not known, the same content if
/// neither list has it twice (else which of them it is is not known).
fn same(
    e: &(String, u64),
    (fp, since): (&str, u64),
    a: &[(String, u64)],
    b: &[(String, u64)],
) -> bool {
    if e.0 != fp {
        return false;
    }
    if e.1 != 0 && since != 0 {
        return e.1 == since;
    }
    let once = |list: &[(String, u64)]| list.iter().filter(|(f, _)| f == fp).count() <= 1;
    once(a) && once(b)
}

/// A view the client `client` changed from an older view than the one it
/// gets from `full` now: its changes put onto the current view (where both
/// changed the same, the current view's, but for its tunnel where only it may
/// change that). `None` if it was made from the
/// current view (the network it was made from has its content: not one
/// before that, A, B, A, where the current view went back to an older
/// content meanwhile), or from one not known here (the networks confirmed
/// here, `history`, and the view this site took over from the client last,
/// `sent`: where it had changed something meanwhile, no network here has
/// that view), or where the newest view both had is the current one.
pub fn rebase_view(
    history: &Known,
    sent: Option<&Network>,
    full: &Network,
    client: crate::identity::SiteId,
    pushed: &Network,
    ancestry: &Ancestry,
) -> Option<Merge3> {
    use crate::config::fingerprint;
    let current = crate::view::view_for(full, client);
    let current_fp = fingerprint(&current);
    let made_from_current = ancestry.from.first().is_some_and(|(f, _)| *f == current_fp);
    if ancestry.is_empty() || made_from_current || fingerprint(pushed) == current_fp {
        return None;
    }
    let views: Vec<(String, u64, Network)> = sent
        .into_iter()
        .chain(history.iter())
        .map(|n| {
            let v = crate::view::view_for(n, client);
            (fingerprint(&v), n.revision, v)
        })
        .collect();
    // The content the client changed (a view is its content): the newest
    // network of its ancestry that was a view here. One the client made
    // itself came about at a revision no network here with that view
    // reached (a network here keeps the last revision it had): where the
    // client went back to the content of an older view (A, B, A: a change
    // undone), that A is not the older view, the newest both had is B.
    // (Revision 0: not known, the content alone.) The pushed view itself
    // first: one that was a view here, where the client changed nothing (it
    // counted its revision on while this network changed).
    let itself = (ancestry.since != 0).then(|| (fingerprint(pushed), ancestry.since));
    let base = itself.iter().chain(&ancestry.from).find_map(|(f, since)| {
        views
            .iter()
            .find(|(vf, revision, _)| vf == f && revision >= since)
            .map(|(_, _, v)| v)
    })?;
    if fingerprint(base) == current_fp {
        return None;
    }
    // (What only the client may change is as it says.)
    let only_client = |unit: &Unit| match unit {
        Unit::Tunnel(id) => full
            .site(*id)
            .is_some_and(|s| *id == client && !s.changes.server()),
        _ => false,
    };
    let mut m = merge3_with(base, pushed, &current, only_client);
    // (The caller counts on past the client, see `view::Merged::count_past`.)
    m.network.revision = m.network.revision.max(pushed.revision);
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
    /// Both changed the same (in words), and that is all ours changed: it
    /// is lost.
    Conflicts(Vec<String>),
    /// Ours holds a change that theirs lacks, and where both started from is
    /// not known (any more): ours is lost.
    Loses,
}

/// Whether the confirmed network holds a change made at this site that
/// others may not have.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Own {
    /// None: what another site has is taken.
    #[default]
    Nothing,
    /// One that no other site has, as far as this one knows: no newer
    /// network was made from it, whatever the ancestry of one says (it is
    /// the word of the site it comes from).
    Unshared,
    /// One another site got (or where that is not known).
    Shared,
}

/// Decides how `theirs` (with its ancestry) replaces `ours`: `own` tells
/// whether ours holds a change made at this site that may not have reached
/// others; `history` holds the networks confirmed here, the bases.
pub fn on_replace(
    ours: (&Network, &Ancestry),
    own: Own,
    history: &Known,
    theirs: (&Network, &Ancestry),
) -> Replace {
    on_replace_with(ours, own, history, theirs, |_| false)
}

/// [`on_replace`], where `ours_wins` tells for a unit both changed whether
/// ours is kept (see [`merge3_with`]).
pub fn on_replace_with(
    ours: (&Network, &Ancestry),
    own: Own,
    history: &Known,
    theirs: (&Network, &Ancestry),
    ours_wins: impl Fn(&Unit) -> bool,
) -> Replace {
    let ours_fp = crate::config::fingerprint(ours.0);
    // Made from ours itself: not from an earlier network with the same
    // content (A, B, A: theirs has the A before B, ours is the A after it).
    let from_ours = || own == Own::Shared && theirs.1.holds(&ours_fp, ours.1);
    if own == Own::Nothing || from_ours() {
        return Replace::Take;
    }
    // The newest network both were made from (not one with its content
    // that only one of them came by later): theirs itself where ours was
    // made from it (a higher revision of it is the same network).
    let theirs_fp = crate::config::fingerprint(theirs.0);
    let older = ours
        .1
        .came_from(&theirs_fp, theirs.1)
        .then_some(theirs_fp.as_str());
    let Some(base) = older
        .into_iter()
        .chain(theirs.1.shared(ours.1))
        .find_map(|f| history.get(f))
    else {
        return Replace::Loses;
    };
    let mut m = merge3_by(base, ours.0, theirs.0, true, ours_wins);
    if !m.took_ours {
        return if m.conflicts.is_empty() {
            Replace::Take
        } else {
            Replace::Conflicts(m.conflicts)
        };
    }
    m.network.revision = crate::config::next_revision(ours.0.revision.max(theirs.0.revision));
    Replace::Merged(Box::new(m))
}

/// What a newer network of the uplink says of a change of this site (see
/// [`sent_change`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SentChange {
    /// The uplink has it, or had it and changed it since (its word is the
    /// last).
    Had,
    /// The uplink does not have it and never did (or lost it before it was
    /// confirmed there).
    Lost,
    /// Something else is there, and not whether the uplink had the change
    /// before: it changed the same part, or a site the change added is not
    /// there (a client is not told of one its server removed).
    Unknown,
}

/// What became of the change of this site (a client) to the parts `changed`
/// of its network `ours`, in the network `theirs` of its uplink; each with
/// its signatures. A part is signed with the revision of the network that
/// changed it, and the uplink's network with the change has that revision or
/// a higher one: a part signed there before the change was never changed by
/// it, and where one part of the change is there as this site signed it, the
/// uplink had all that was signed up to then.
pub fn sent_change<'a>(
    ours: (&Network, &Records),
    changed: impl Iterator<Item = &'a Unit> + Clone,
    theirs: (&Network, &Records),
) -> SentChange {
    let (here, rekeys) = rekeyed(ours.0, theirs.0);
    let now = |unit: &Unit| rekeys.iter().fold(*unit, |u, (a, b)| u.rekeyed(*a, *b));
    // Up to this number the uplink had what this site signed.
    let had = changed
        .clone()
        .filter_map(|u| ours.1.get(u).zip(theirs.1.get(&now(u))))
        .filter(|(our, their)| our.same(their))
        .map(|(our, _)| our.seq)
        .max();
    let everywhere = |id: SiteId| here.site(id).is_some() && theirs.0.site(id).is_some();
    let mut found = SentChange::Had;
    for unit in changed {
        let (sent, unit) = (ours.1.seq(unit), now(unit));
        if content(&here, &unit) == content(theirs.0, &unit) || had.is_some_and(|had| sent <= had) {
            continue;
        }
        // What belongs to a site that only one of them has: its entry tells.
        let one_sided = |s: &crate::config::Site| unit.touches(s.id) && !everywhere(s.id);
        let mut sites = here.sites.iter().chain(&theirs.0.sites);
        if !matches!(unit, Unit::Site(_)) && sites.any(one_sided) {
            continue;
        }
        let told = match unit {
            Unit::Site(id) if theirs.0.site(id).is_none() => theirs.1.get(&unit).is_some(),
            _ => !theirs.1.is_empty(),
        };
        if told && theirs.1.seq(&unit) < sent {
            return SentChange::Lost;
        }
        found = SentChange::Unknown;
    }
    found
}

#[cfg(test)]
mod tests;
