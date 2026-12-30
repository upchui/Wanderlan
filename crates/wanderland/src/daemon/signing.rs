//! Signed changes on this site (see `wanderlan_core::signed`): what it
//! signs, the records it keeps for the network in effect (in its state
//! directory, `signatures`) and the stage of the network.
//!
//! **Stage 1:** this site signs every change it makes (and what it may
//! sign that was never signed: never content another site changed without
//! a valid signature), sends the records with the
//! network and checks every network it takes over; what is not signed as
//! it must be is only reported (the log, the status). **Stage 2** begins
//! by itself once every site of the network has an identity, an
//! authenticated probe of every direct peer counted (every version that
//! speaks them signs, see `crate::probe::PeerProbe::signs`), and every part
//! of the network this site checks carries a valid signature: from then on
//! a network with a change that is not signed as it must be is refused. A
//! site stays in stage 2; a reset starts anew.
//!
//! Records spread without a change of the network too: a site that signed
//! parts that were never signed counts its revision on, and a peer
//! that signs fetches a network with the same content from a server or its
//! uplink to take over the records (a client sends them to its uplink).
//!
//! What this site signs it signs with the **name of the network** too (see
//! `wanderlan_core::signed::names`): a server makes one, a client gets that
//! of its uplink. It keeps those it knows in `network-names`, learns them
//! with every network text of a server or its uplink, and asks these for
//! them after a start, and one whose name it does not know again
//! ([`Controller::names_from`]).

use std::collections::VecDeque;

use wanderlan_core::api::SignatureStatus;
use wanderlan_core::policy;
use wanderlan_core::signed::{self, Name, Names, Record, Records, Unit};

use super::*;

/// The line of the file that tells stage 2.
const STAGE_2: &str = "stage 2";
/// Lines of the file: a site that got another identity without a valid
/// signature, a site or tunnel limit a change of this site added.
const DOUBT: &str = "doubt ";
const ADDED: &str = "added ";
/// Before a part a change of this site changed, with the number its record
/// had before.
const CHANGED: &str = "changed ";
/// Before a record a change of this site replaced (in the file).
const BEFORE: &str = "before ";
/// Before the highest number of the history this site let go (versions
/// before leave the line out and write the file without it).
const PRUNED: &str = "pruned ";
/// Networks refused for their signatures, remembered at most.
const REFUSED: usize = 64;
/// Problems kept for the status.
const PROBLEMS: usize = 5;
/// Parts of the network a message names at most.
const PARTS: usize = 5;
/// Networks whose problems were told, at most (then told again).
const TOLD: usize = 64;
/// How long until a peer that gave the network no name is asked again, and
/// one that signed with a name this site does not know.
const NAMES_AGAIN: Duration = Duration::from_secs(1800);
const NAMES_WANTED: Duration = Duration::from_secs(60);

/// Records that come with a change being applied: received with it, or
/// signed here.
#[derive(Debug, Clone)]
pub(super) struct Incoming {
    /// The records.
    pub(super) records: Records,
    /// The units whose records [`signed::check`] found signed by a site
    /// that may change them; `None`: all (signed here).
    pub(super) checked: Option<BTreeSet<Unit>>,
    /// From a server or the uplink: what this site added is settled (taken
    /// over there, or set back).
    pub(super) upstream: bool,
    /// The sites and limits a client's change added that this site passes
    /// on (its uplink may set them back).
    pub(super) added: BTreeSet<Unit>,
}

impl Incoming {
    /// Records signed here (by this site's change, its join).
    pub(super) fn own(records: Records) -> Self {
        Self {
            records,
            checked: None,
            upstream: false,
            added: BTreeSet::new(),
        }
    }
}

/// What this site keeps of the signatures.
#[derive(Debug, Default)]
pub(super) struct Signing {
    /// The records of the network in effect.
    pub(super) records: Records,
    /// Stage 2: only signed changes are taken.
    pub(super) enforced: bool,
    /// Counted on with every change of the records (the texts for the
    /// peers carry them).
    pub(super) generation: u64,
    /// The parts of the network this site checks, and how many of them
    /// carry a valid signature (counted when the records change).
    pub(super) units: usize,
    pub(super) signed: usize,
    /// The first parts without a valid signature, in words.
    unsigned_parts: Vec<String>,
    /// The records of the change being applied (taken by `apply`).
    pub(super) incoming: Option<Incoming>,
    /// Changes taken over that were not signed as they must be, for the
    /// status (stage 1).
    problems: VecDeque<String>,
    /// The networks whose problems were told.
    told: BTreeSet<String>,
    /// This site signed records its uplink does not have yet.
    pub(super) unsent: bool,
    /// This site signed records for a network its peers have already: it
    /// counts the revision on once a server or its uplink announces the
    /// same content (never above another content).
    pub(super) bump_wanted: bool,
    /// The revision this site counted on for records it signed: another
    /// server may have done the same at once, with the same revision.
    pub(super) bumped: Option<u64>,
    /// Peers fetched from for their records at the same version, and that
    /// revision.
    pub(super) fetched_same: BTreeSet<(SiteId, u64)>,
    /// Sites that got another identity without a valid signature (taken
    /// over in stage 1): what is theirs this site does not sign on its own.
    pub(super) doubtful: BTreeSet<SiteId>,
    /// The sites, tunnel limits and encrypted tunnels a change of this site
    /// (or of a client it passed on) added, until its uplink or the other
    /// servers have it: an uplink that refuses the change sets them back
    /// without a tombstone.
    pub(super) added: BTreeSet<Unit>,
    /// The parts a change of this site (or of a client it took over)
    /// changed, with the number of the record each had before, until a
    /// server or its uplink gives it a network: a newer network of another
    /// server that replaces the change sets back these, no older.
    pub(super) changed: BTreeMap<Unit, u64>,
    /// The records of other sites a change of this site replaced (the state
    /// of the join, say), until its uplink or the other servers have the
    /// change: an uplink that refuses it sets them back to exactly these.
    pub(super) before: Records,
    /// The networks refused here for their signatures (stage 2), by
    /// fingerprint: a peer that has one does not hold up changes here.
    pub(super) refused: BTreeSet<String>,
    /// The names of the network.
    pub(super) names: Names,
    /// The highest number of the history the records let go (see
    /// `signed::Change::pruned`).
    pub(super) pruned: u64,
    /// When each peer was asked for its names last (or told them with its
    /// network), and the version it ran then (after an update it is asked
    /// at once).
    names_asked: BTreeMap<SiteId, (Instant, Option<String>)>,
    /// The peers whose name a signature lacked that was refused for it.
    names_wanted: BTreeSet<SiteId>,
    /// Peers that know names, but lacked signatures with one that this site
    /// has (an older version passed them on without): they get them once.
    named_again: BTreeSet<SiteId>,
}

/// Units in [`Signing::added`] above which those the network no longer has
/// go (the others are at most as many as it has parts).
const ADDED_MAX: usize = 256;
/// Units in [`Signing::changed`] above which those that neither the network
/// nor its records have go (a site that no other server gives a network
/// gathers them; the others are at most as many as it has parts and
/// records).
const CHANGED_MAX: usize = 4096;

impl Controller {
    /// Reads the records and the stage of the network (at the start).
    pub(super) fn load_signing(&mut self) {
        match crate::files::read_optional(&self.paths.signatures()) {
            Ok(text) => {
                self.signing.records = Records::parse(&text);
                self.signing.enforced = text.lines().any(|l| l.trim() == STAGE_2);
                for line in text.lines() {
                    if let Some(id) = line.strip_prefix(DOUBT).and_then(|t| t.parse().ok()) {
                        self.signing.doubtful.insert(id);
                    }
                    if let Some(unit) = line.strip_prefix(ADDED).and_then(Unit::parse) {
                        self.signing.added.insert(unit);
                    }
                    if let Some((seq, unit)) = line
                        .strip_prefix(CHANGED)
                        .and_then(|t| t.split_once(' '))
                        .and_then(|(seq, unit)| Some((seq.parse().ok()?, Unit::parse(unit)?)))
                    {
                        self.signing.changed.insert(unit, seq);
                    }
                    if let Some(record) = line.strip_prefix(BEFORE).and_then(Record::parse_line) {
                        self.signing.before.insert(record);
                    }
                    if let Some(seq) = line.strip_prefix(PRUNED).and_then(|t| t.parse().ok()) {
                        self.signing.pruned = seq;
                    }
                }
            }
            Err(e) => self.events.error(format!("{e:#}")),
        }
        match crate::files::read_optional(&self.paths.network_names()) {
            Ok(text) => self.signing.names = Names::parse(&text),
            Err(e) => self.events.error(format!("{e:#}")),
        }
    }

    /// Writes the names of the network.
    fn save_names(&self) {
        let text = format!(
            "# The names of the network (its signatures count only with one), written by wanderland.\n{}",
            self.signing.names.render()
        );
        if let Err(e) = crate::files::write_atomic(&self.paths.network_names(), &text) {
            warn!("{e:#}");
        }
    }

    /// Writes the records and the stage.
    fn save_signing(&self) {
        let mut text =
            String::from("# The signatures of the network in effect, written by wanderland.\n");
        if self.signing.enforced {
            text.push_str(STAGE_2);
            text.push('\n');
        }
        for id in &self.signing.doubtful {
            text.push_str(&format!("{DOUBT}{id}\n"));
        }
        for unit in &self.signing.added {
            text.push_str(&format!("{ADDED}{unit}\n"));
        }
        for (unit, seq) in &self.signing.changed {
            text.push_str(&format!("{CHANGED}{seq} {unit}\n"));
        }
        text.push_str(&self.signing.before.render(BEFORE));
        if self.signing.pruned > 0 {
            text.push_str(&format!("{PRUNED}{}\n", self.signing.pruned));
        }
        text.push_str(&self.signing.records.render(""));
        if let Err(e) = crate::files::write_atomic(&self.paths.signatures(), &text) {
            warn!("{e:#}");
        }
    }

    /// Signs `units` of `network` with the key of this box, each with the
    /// number `seq` gives it.
    pub(super) fn sign_units(
        &self,
        network: &Network,
        units: impl IntoIterator<Item = Unit>,
        seq: impl Fn(&Unit) -> u64,
    ) -> Records {
        let mut out = Records::default();
        let Some(me) = self.identity.clone() else {
            return out;
        };
        let name = self.own_name(network);
        for unit in units {
            let Some(random) = signature_random() else {
                break;
            };
            let mut record = Record::sign(&me, unit, seq(&unit), network, &random);
            if let Some(name) = &name {
                record.name(&me, name, network, &random);
            }
            out.insert(record);
        }
        out
    }

    /// The name this site signs with in `network`.
    fn own_name(&self, network: &Network) -> Option<Name> {
        let me = self.own_id()?;
        let uplink = network.site(me).and_then(|s| s.uplink);
        self.signing.names.own(me, uplink)
    }

    /// The header lines of the names of the network for its peers.
    pub(super) fn names_header(&self) -> String {
        let own = self
            .confirmed
            .as_ref()
            .and_then(|cfg| self.own_name(&cfg.network));
        self.signing.names.header(own.as_ref())
    }

    /// Before this site signs for `network`: a server gives it a name. The
    /// names of another network this box had with the same key (`replaced`:
    /// its files were replaced by hand) go first: what it signs here must
    /// not count there. Returns true if anything changed.
    fn settle_names(&mut self, network: &Network, replaced: bool) -> bool {
        let Some(me) = self.own_id() else {
            return false;
        };
        let before = self.signing.names.clone();
        if replaced {
            self.signing.names = Names::default();
        }
        match network.site(me).map(|s| s.uplink) {
            Some(None) => {
                self.signing.names.no_uplink();
                if self.own_name(network).is_none() {
                    match crate::random::bytes() {
                        Ok(random) => self.signing.names.add(Name { server: me, random }),
                        Err(e) => warn!("{e:#}"),
                    }
                }
            }
            // It told its names last when it was another server here, or not
            // at all: asked again, for the one to sign with.
            Some(Some(uplink)) if !self.signing.names.of_uplink(uplink) => {
                self.signing.names_asked.remove(&uplink);
            }
            _ => {}
        }
        if self.signing.names == before {
            return false;
        }
        self.save_names();
        true
    }

    /// Signs what this site signed without the name of the network, or with
    /// another one, with it too. Returns true if it signed any.
    fn name_signatures(&mut self, network: &Network) -> bool {
        let (Some(me), Some(name)) = (self.identity.clone(), self.own_name(network)) else {
            return false;
        };
        self.signing
            .records
            .name(&me, &name, network, signature_random)
    }

    /// The inviting site `inviter` let this box join `network` (its text):
    /// the names of the network are those it gives.
    pub(super) fn joined_names(&mut self, network: &Network, inviter: SiteId, text: &str) {
        let me = self.own_id();
        let uplink = me.and_then(|me| network.site(me)).and_then(|s| s.uplink);
        self.signing.names = Names::default();
        if uplink == Some(inviter) {
            self.signing.names.learn_from_uplink(inviter, text);
        } else if let Some(me) = me {
            self.signing.names.learn_from_server(me, inviter, text);
        }
        self.save_names();
    }

    /// Learns the names of the network from a text of `peer`, a server or
    /// the uplink (fetched with its key).
    pub(super) fn learn_names(&mut self, peer: SiteId, text: &str) {
        let Some(cfg) = self.confirmed.clone() else {
            return;
        };
        let kind = topology::tunnels_for(&cfg.network, cfg.self_id())
            .into_iter()
            .find(|t| t.peer.id == peer)
            .map(|t| t.kind);
        // (A peer without a key is a name in a file.)
        let learned = match kind.filter(|_| !peer.is_provisional()) {
            Some(TunnelKind::Server) => {
                let me = self.own_id().unwrap_or_else(|| cfg.self_id());
                self.signing.names.learn_from_server(me, peer, text)
            }
            Some(TunnelKind::Uplink) => self.signing.names.learn_from_uplink(peer, text),
            Some(TunnelKind::Client) | None => return,
        };
        // Its text tells all: it is not asked for them soon.
        let version = self.runtime.peer_versions.get(&peer).cloned();
        self.signing
            .names_asked
            .insert(peer, (Instant::now(), version));
        let mut spread = false;
        if learned {
            debug!(
                "\"{}\" tells its names of the network",
                self.peer_label(peer)
            );
            self.signing.names_wanted.remove(&peer);
            self.save_names();
            spread = self.name_signatures(&cfg.network);
            // Networks refused for their signatures may fit now.
            self.sync.rejected.retry();
            self.records_changed();
        }
        // Signatures with the name that the peer had no place for before
        // its update (its version kept those without): they go there again.
        let told = match kind {
            Some(TunnelKind::Uplink) => self.signing.names.of_uplink(peer),
            _ => self.signing.names.of_server(peer),
        };
        if !told {
            self.signing.named_again.remove(&peer);
        } else if !self.signing.named_again.contains(&peer)
            && self.signing.records.name_more_than(&Records::parse(text))
        {
            self.signing.named_again.insert(peer);
            spread = true;
        }
        if spread {
            self.signing.unsent = true;
            self.signing.bump_wanted = true;
        }
    }

    /// The first configuration of this box was taken back: no names, also
    /// where a join brought them.
    pub(super) fn forget_network_names(&mut self) {
        self.signing.names = Names::default();
        self.paths.clear_network_names();
    }

    /// A server peer or the uplink to ask for its names of the network: one
    /// whose name this site does not know, or not the newest, and each once
    /// after a start: a crash may have come before the signatures with the
    /// name went to it ([`Self::learn_names`] sees that it lacks them).
    pub(super) fn names_from(
        &self,
        tunnels: &[(SiteId, TunnelKind)],
        probes: &BTreeMap<SiteId, probe::PeerProbe>,
        now: Instant,
    ) -> Option<SiteId> {
        let ask = |peer: &SiteId, kind: &TunnelKind| {
            let known = match kind {
                TunnelKind::Server => self.signing.names.of_server(*peer),
                TunnelKind::Uplink => self.signing.names.of_uplink(*peer),
                TunnelKind::Client => return false,
            };
            let wanted = self.signing.names_wanted.contains(peer);
            let asked = self.signing.names_asked.get(peer);
            let due = match asked {
                None => true,
                Some((at, version)) => {
                    let since = now.duration_since(*at);
                    version.as_ref() != self.runtime.peer_versions.get(peer)
                        || since >= NAMES_AGAIN
                        || (wanted && since >= NAMES_WANTED)
                }
            };
            due && (wanted || !known || asked.is_none())
                && self.peer_keys.contains_key(peer)
                && probes.get(peer).is_some_and(|p| p.reachable && p.signs)
                && self.sync.fetch_backoff.get(peer).is_none_or(|t| *t <= now)
        };
        tunnels
            .iter()
            .find(|(peer, kind)| ask(peer, kind))
            .map(|(peer, _)| *peer)
    }

    /// `peer` is asked for its names of the network (`now`).
    pub(super) fn asked_names(&mut self, peer: SiteId, now: Instant) {
        let version = self.runtime.peer_versions.get(&peer).cloned();
        self.signing.names_asked.insert(peer, (now, version));
        self.signing.names_wanted.remove(&peer);
    }

    /// The units this site changes from `old` to `new` that have no valid
    /// signature yet: those it may sign, and those it may not. `known` are
    /// identity changes it makes (a box that joins again, maybe at another
    /// address); the others are found.
    fn change_units(
        &self,
        old: &Network,
        new: &Network,
        known: &[(SiteId, SiteId)],
    ) -> (Vec<Unit>, Vec<Unit>) {
        let Some(me) = self.own_id() else {
            return (Vec::new(), Vec::new());
        };
        let mut rekeys = known.to_vec();
        for (from, to) in signed::rekeys(old, new, &[&self.signing.records]) {
            if !rekeys.iter().any(|(a, b)| *a == from || *b == to) {
                rekeys.push((from, to));
            }
        }
        let base = signed::rekeyed(old, &rekeys);
        let (mut may, mut may_not) = (Vec::new(), Vec::new());
        for unit in signed::changes(old, new, &rekeys) {
            if self.signing.records.valid(new, &unit).is_some() {
                continue;
            }
            let judged = if matches!(unit, Unit::Identity(..)) {
                old
            } else {
                &base
            };
            if policy::authorized(judged, new, &unit, me) {
                may.push(unit);
            } else {
                may_not.push(unit);
            }
        }
        for unit in self.carried_units(old, new, &rekeys, None) {
            if !may.contains(&unit) && !may_not.contains(&unit) {
                may.push(unit);
            }
        }
        (may, may_not)
    }

    /// The units that change only with an identity change from `old` to
    /// `new` that this site may sign (of the site `to` only, if given),
    /// and have no valid signature: this site signs them anew as they were
    /// (see [`signed::carried`]).
    fn carried_units(
        &self,
        old: &Network,
        new: &Network,
        rekeys: &[(SiteId, SiteId)],
        to: Option<SiteId>,
    ) -> Vec<Unit> {
        let Some(me) = self.own_id() else {
            return Vec::new();
        };
        let base = signed::rekeyed(old, rekeys);
        let mut out = Vec::new();
        for (from, now) in rekeys {
            if to.is_some_and(|t| t != *now)
                || !policy::authorized(old, new, &Unit::Identity(*from, *now), me)
            {
                continue;
            }
            for unit in signed::carried(new, *now) {
                if signed::content(&base, &unit) == signed::content(new, &unit)
                    && self.signing.records.valid(new, &unit).is_none()
                    && !out.contains(&unit)
                {
                    out.push(unit);
                }
            }
        }
        out
    }

    /// The records of a change this site makes from `old` to `new` (a
    /// join, before it is applied: they go with it at once).
    pub(super) fn sign_change(
        &self,
        old: &Network,
        new: &Network,
        known: &[(SiteId, SiteId)],
    ) -> Records {
        let (may, _) = self.change_units(old, new, known);
        let seq = new.revision;
        self.sign_units(new, may, |_| seq)
    }

    /// Why this site may not make the change from `old` to `new` in stage
    /// 2: it would have to sign a part it may not.
    pub(super) fn unsignable(
        &self,
        old: &Network,
        new: &Network,
        known: &[(SiteId, SiteId)],
    ) -> Option<String> {
        if !self.signing.enforced {
            return None;
        }
        let (_, may_not) = self.change_units(old, new, known);
        if may_not.is_empty() {
            return None;
        }
        let what: Vec<String> = may_not.iter().map(|u| u.describe(old)).collect();
        Some(format!(
            "this network takes only signed changes, and this site may not sign {}",
            some_of(&what, ", ")
        ))
    }

    /// The confirmed network changed (from `previous`): takes over the
    /// records that came with it, signs what this site changed itself
    /// (`own`) or claimed on the way in, signs anew what has no valid
    /// signature and this site may sign, and keeps the records of the
    /// network. Records signed for a network the peers may have already
    /// (not `fresh`: taken over as it came, or files edited by hand, which
    /// other sites may have too) go out with the next revision.
    pub(super) fn settle_signing(
        &mut self,
        previous: Option<&Network>,
        own: bool,
        fresh: bool,
        incoming: Option<Incoming>,
    ) {
        let Some(cfg) = self.confirmed.clone() else {
            return;
        };
        let network = &cfg.network;
        let before = self.signing.records.clone();
        let (doubtful, added) = (self.signing.doubtful.clone(), self.signing.added.clone());
        let (kept_before, changed) = (self.signing.before.clone(), self.signing.changed.clone());
        let me = cfg.self_id();
        // Files replaced by hand hold another network than the one before.
        // Names without a signature are of none that was ever in effect (a
        // join that was taken back).
        let replaced = incoming.is_none()
            && self.own_id().is_some_and(|id| {
                before.is_empty() || signed::another_network(&[&before], network, id)
            });
        let named = self.settle_names(network, replaced);
        // The change of a client, taken over here.
        let merged = incoming
            .as_ref()
            .is_some_and(|i| !i.upstream && i.checked.is_some());
        if let Some(Incoming {
            records,
            checked,
            upstream,
            added,
        }) = incoming
        {
            // On trust only from upstream: a client's is its uplink.
            self.signing.records.take(
                &records,
                network,
                &self.signing.names,
                network.revision,
                |r| {
                    checked.as_ref().is_none_or(|c| c.contains(&r.unit))
                        || signed::may_sign(network, me, r, upstream)
                },
            );
            if upstream {
                // Taken over there, or set back.
                self.signing.added.clear();
                self.signing.before = Records::default();
                self.signing.changed.clear();
            }
            self.signing.added.extend(added);
        }
        // What a change of this site (or of its client) changed, with the
        // number each part had before.
        if (own || merged)
            && let Some(old) = previous
        {
            let mut all: BTreeSet<Unit> = signed::units(old).into_iter().collect();
            all.extend(signed::units(network));
            for unit in all {
                if signed::content(old, &unit) != signed::content(network, &unit) {
                    self.signing
                        .changed
                        .entry(unit)
                        .or_insert_with(|| before.seq(&unit));
                }
            }
        }
        let made = match (previous, self.own_id()) {
            (Some(old), Some(id)) => {
                let units: Vec<Unit> = if own {
                    self.change_units(old, network, &[]).0
                } else {
                    // Its own identity, claimed on the way in.
                    let rekeys = signed::rekeys(old, network, &[&self.signing.records]);
                    rekeys
                        .iter()
                        .filter(|(_, to)| *to == id)
                        .map(|(from, to)| Unit::Identity(*from, *to))
                        .filter(|u| self.signing.records.valid(network, u).is_none())
                        .chain(self.carried_units(old, network, &rekeys, Some(id)))
                        .collect()
                };
                let seq = network.revision;
                self.sign_units(network, units, |_| seq)
            }
            _ => Records::default(),
        };
        if let Some(old) = previous {
            self.keep_before(old, &made);
        }
        for record in made.iter() {
            self.signing.records.insert(record.clone());
        }
        // What this site added itself (its uplink may set it back).
        if own && let Some(old) = previous {
            for unit in signed::units(network) {
                if unit.comes_and_goes() && signed::content(old, &unit).is_none() {
                    self.signing.added.insert(unit);
                }
            }
        }
        // A site of the network again, or no more: no doubt left.
        self.signing.doubtful.retain(|id| {
            network.site(*id).is_some()
                && !self
                    .signing
                    .records
                    .iter()
                    .any(|r| matches!(r.unit, Unit::Identity(_, to) if to == *id))
        });
        // What was never signed and this site may sign (the network as it
        // was before signatures, after an update): it signs the state it
        // has. Never a part whose signed state another site changed without
        // a valid signature, nor a part of a site that got another identity
        // so: that content this site did not choose.
        let filled = match self.own_id() {
            Some(id) => {
                let doubted = |u: &Unit| match *u {
                    Unit::Limit([a, b]) | Unit::Encrypted([a, b]) => {
                        doubtful.contains(&a) || doubtful.contains(&b)
                    }
                    _ => u.site().is_some_and(|s| doubtful.contains(&s)),
                };
                let fill: Vec<Unit> = self
                    .signing
                    .records
                    .missing(network, cfg.self_id())
                    .into_iter()
                    .filter(|u| self.signing.records.get(u).is_none() && !doubted(u))
                    .filter(|u| policy::authorized(network, network, u, id))
                    .collect();
                // Its own parts as it has them (its files, a first
                // configuration) it chose: numbered with the revision, like
                // a change of its own. The others with 0: any signed change
                // of them wins.
                let revision = network.revision;
                let me = cfg.self_id();
                self.sign_units(network, fill, |u| {
                    if u.site() == Some(me) { revision } else { 0 }
                })
            }
            None => Records::default(),
        };
        for record in filled.iter() {
            self.signing.records.insert(record.clone());
        }
        // And all it signed with the name of the network (an older version
        // signs without).
        let renamed = self.name_signatures(network);
        let pruned = self.signing.records.settle(network);
        self.signing.pruned = self.signing.pruned.max(pruned);
        // Only what the network has can be set back: the rest goes (but
        // not all of it, else the uplink could not refuse a change that
        // added that many).
        if self.signing.added.len() > ADDED_MAX {
            self.signing
                .added
                .retain(|u| signed::content(network, u).is_some());
        }
        // Only what has a record here can be set back (the parts the network
        // has the sync compares too): the rest goes (but not all of it, else
        // a network that replaces a change of that many parts could not).
        if self.signing.changed.len() > CHANGED_MAX {
            let records = &self.signing.records;
            self.signing
                .changed
                .retain(|u, _| signed::content(network, u).is_some() || records.get(u).is_some());
        }
        if !made.is_empty() || !filled.is_empty() || renamed {
            self.signing.unsent = true;
        }
        self.recount();
        if named
            || self.signing.records != before
            || self.signing.doubtful != doubtful
            || self.signing.added != added
            || self.signing.before != kept_before
            || self.signing.changed != changed
        {
            self.records_changed();
        }
        // Signed for a network the peers may have already (not `fresh`):
        // they learn so with the next revision (see `maybe_sync`).
        if !fresh && (!filled.is_empty() || !made.is_empty() || renamed) {
            self.signing.bump_wanted = true;
        }
        self.maybe_enforce();
    }

    /// Keeps the records of other sites, valid for `old`, that the records
    /// `made` of a change of this site replace (the first such state of a
    /// part: a takeback goes back to it).
    pub(super) fn keep_before(&mut self, old: &Network, made: &Records) {
        let Some(me) = self.own_id() else {
            return;
        };
        for record in made.iter() {
            if self.signing.before.get(&record.unit).is_some() {
                continue;
            }
            if let Some(had) = self
                .signing
                .records
                .get(&record.unit)
                .filter(|r| r.signer != me && r.verifies(old))
            {
                self.signing.before.insert(had.clone());
            }
        }
    }

    /// True if this site does not wait for the network `fingerprint` of
    /// `peer` before a change of its own: it refused it for its signatures,
    /// or refused it as the change of its client.
    pub(super) fn not_waited_for(&self, peer: SiteId, fingerprint: &str) -> bool {
        self.signing.refused.contains(fingerprint)
            || self
                .sync
                .refused
                .get(&peer)
                .is_some_and(|r| r.fingerprint.as_deref() == Some(fingerprint))
    }

    /// Remembers a network refused for its signatures. True if it is news.
    pub(super) fn refused_for_signatures(&mut self, fingerprint: String) -> bool {
        if self.signing.refused.len() >= REFUSED {
            self.signing.refused.clear();
        }
        self.signing.refused.insert(fingerprint)
    }

    /// Counts the parts of the network in effect that this site checks and
    /// those with a valid signature.
    fn recount(&mut self) {
        let Some(cfg) = &self.confirmed else {
            return;
        };
        let me = cfg.self_id();
        let units = signed::units(&cfg.network)
            .into_iter()
            .filter(|u| signed::checked(&cfg.network, me, u))
            .count();
        let missing = self.signing.records.missing(&cfg.network, me);
        self.signing.units = units;
        self.signing.signed = units.saturating_sub(missing.len());
        self.signing.unsigned_parts = missing
            .iter()
            .take(3)
            .map(|u| u.describe(&cfg.network))
            .collect();
    }

    /// The records changed: written, and in the texts for the peers (and
    /// in the history of the revisions, with the newest).
    fn records_changed(&mut self) {
        self.signing.generation = self.signing.generation.wrapping_add(1);
        self.save_signing();
        self.note_revision(None);
        self.publish();
    }

    /// A new revision of the network in effect, the same content as a
    /// server or the uplink has: its peers fetch it and the records signed
    /// here with it.
    pub(super) fn count_on_for_records(&mut self) {
        self.signing.bump_wanted = false;
        let Some(mut cfg) = self.confirmed.clone() else {
            return;
        };
        let revision = config::next_revision(cfg.network.revision);
        cfg.network.revision = revision;
        if let Err(e) = self.write_revision(&cfg) {
            warn!("cannot write the configuration files: {e:#}");
            return;
        }
        debug!("Signed parts of the network that were never signed; network revision {revision}");
        self.signing.bumped = Some(revision);
        self.follow_lineage(&cfg.network, None);
        self.confirmed = Some(cfg.clone());
        self.note_revision(Some(Origin::new(api::ChangeKind::Local)));
        self.set_config(Some(cfg));
    }

    /// Stage 2, once every site has an identity, a probe of every direct
    /// peer counted (it signs) and every part this site checks carries a
    /// valid signature.
    pub(super) fn maybe_enforce(&mut self) {
        if self.signing.enforced || self.identity.is_none() {
            return;
        }
        let Some(cfg) = &self.confirmed else {
            return;
        };
        if !cfg.network.all_identified()
            || self.signing.units == 0
            || self.signing.signed < self.signing.units
            || !self.unsigned_peers().is_empty()
        {
            return;
        }
        self.signing.enforced = true;
        self.save_signing();
        self.events.info(
            "Every site of the network signs its changes: from now on this site takes only signed changes (stage 2)",
        );
    }

    /// The direct peers of which no authenticated probe counted yet (not
    /// known to sign their changes).
    fn unsigned_peers(&self) -> Vec<SiteId> {
        let peers = self.direct_peers();
        let Ok(table) = self.probes.read() else {
            return peers.into_keys().collect();
        };
        peers
            .into_keys()
            .filter(|id| !table.get(id).is_some_and(|p| p.signs))
            .collect()
    }

    /// What is wrong with the signatures of `network`, which came with
    /// `received` (see [`signed::check`]). `None`: nothing is in effect here.
    pub(super) fn found_in(
        &self,
        network: &Network,
        received: &Records,
        takeback: signed::Takeback,
        relayed: bool,
    ) -> Option<signed::Checked> {
        let cfg = self.confirmed.as_ref()?;
        Some(signed::check(&signed::Change {
            old: &cfg.network,
            new: network,
            received,
            stored: &self.signing.records,
            me: cfg.self_id(),
            takeback,
            relayed,
            added: &self.signing.added,
            changed: &self.signing.changed,
            before: &self.signing.before,
            names: (now_secs() >= signed::NAMED_FROM).then_some(&self.signing.names),
            pruned: self.signing.pruned,
        }))
    }

    /// Checks the signatures of `network`, taken over from `peer` (its text
    /// carried `received`; see [`signed::check`]). `Err`: refused (stage 2),
    /// and why.
    pub(super) fn check_signed(
        &mut self,
        peer: SiteId,
        network: &Network,
        received: &Records,
        takeback: signed::Takeback,
        relayed: bool,
    ) -> Result<Incoming, String> {
        let found = self.found_in(network, received, takeback, relayed);
        let (Some(cfg), Some(found)) = (&self.confirmed, found) else {
            return Ok(Incoming::own(received.clone()));
        };
        self.signing.names_wanted.extend(&found.unnamed);
        // A client's additions this site passes on to its uplink.
        let added: BTreeSet<Unit> =
            if relayed && cfg.self_site().is_some_and(|s| s.uplink.is_some()) {
                signed::units(network)
                    .into_iter()
                    .filter(|u| u.comes_and_goes() && signed::content(&cfg.network, u).is_none())
                    .collect()
            } else {
                BTreeSet::new()
            };
        if !found.problems.is_empty() {
            let why = some_of(&found.problems, "; ");
            if self.signing.enforced {
                return Err(format!("{why} (this network takes only signed changes)"));
            }
            let label = self.peer_label(peer);
            let fingerprint = config::fingerprint(network);
            if self.signing.told.len() >= TOLD {
                self.signing.told.clear();
            }
            if self.signing.told.insert(fingerprint) {
                self.events.emit(
                    Level::Warn,
                    Some(&label),
                    format!(
                        "The configuration from \"{label}\" has changes that are not signed as they must be: {why}; taken over all the same (this network does not take only signed changes yet)"
                    ),
                );
                if self.signing.problems.len() >= PROBLEMS {
                    self.signing.problems.pop_front();
                }
                self.signing
                    .problems
                    .push_back(format!("from \"{label}\": {why}"));
            }
            self.signing.doubtful.extend(found.doubtful);
        }
        Ok(Incoming {
            records: received.clone(),
            checked: Some(found.signed),
            upstream: !relayed,
            added,
        })
    }

    /// A network with the content of the one in effect came from `peer`
    /// (`upstream`: a server or the uplink here, else a client): its records
    /// are taken over (where they win). Its revision if higher: that of a
    /// server or the uplink, whose network it is; that of a client only
    /// with records taken (refused ones count nothing on). Records a client
    /// takes on trust come only from its uplink (not from a client below
    /// it).
    pub(super) fn take_records(
        &mut self,
        peer: SiteId,
        revision: u64,
        received: &Records,
        upstream: bool,
    ) {
        let Some(cfg) = self.confirmed.clone() else {
            return;
        };
        let me = cfg.self_id();
        let uplink = cfg.self_site().and_then(|s| s.uplink) == Some(peer);
        // The records may be numbered up to its revision.
        let mut network = cfg.network.clone();
        network.revision = network.revision.max(revision);
        let names = &self.signing.names;
        let taken = self
            .signing
            .records
            .take(received, &network, names, revision, |r| {
                signed::may_sign(&network, me, r, uplink)
            });
        if revision > cfg.network.revision && (upstream || taken) {
            self.adopt_revision(peer, revision);
        }
        if !taken {
            return;
        }
        // The history stays bounded, and nothing is numbered after the
        // revision (where it could not be written).
        if let Some(cfg) = &self.confirmed {
            let pruned = self.signing.records.settle(&cfg.network);
            self.signing.pruned = self.signing.pruned.max(pruned);
        }
        debug!(
            "Took over signatures of the network from \"{}\"",
            self.peer_label(peer)
        );
        self.recount();
        self.records_changed();
        self.maybe_enforce();
    }

    /// The records a peer gets with `network` (the network in effect, or
    /// a client's view of it, `client`).
    pub(super) fn records_for(&self, network: &Network, client: Option<SiteId>) -> Records {
        match client {
            Some(site) => self.signing.records.for_view(network, site),
            None => self.signing.records.clone(),
        }
    }

    /// The signatures in the status.
    pub(super) fn signature_status(&self) -> Option<SignatureStatus> {
        let cfg = self.confirmed.as_ref()?;
        let mut waiting = Vec::new();
        if !self.signing.enforced {
            if self.identity.is_none() {
                waiting.push("an identity of this box".to_string());
            }
            let unnamed: Vec<String> = cfg
                .network
                .sites
                .iter()
                .filter(|s| !s.has_identity())
                .map(|s| cfg.network.label(s.id))
                .collect();
            if !unnamed.is_empty() {
                waiting.push(format!("an identity of {}", unnamed.join(", ")));
            }
            let peers: Vec<String> = self
                .unsigned_peers()
                .into_iter()
                .map(|id| self.peer_label(id))
                .collect();
            if !peers.is_empty() {
                waiting.push(format!(
                    "{} to say that they sign (an older version, or not reached)",
                    peers.join(", ")
                ));
            }
            if self.signing.signed < self.signing.units {
                let count = self.signing.units - self.signing.signed;
                let more = if count > self.signing.unsigned_parts.len() {
                    ", ..."
                } else {
                    ""
                };
                waiting.push(format!(
                    "the signatures of {count} parts ({}{more})",
                    self.signing.unsigned_parts.join(", ")
                ));
            }
        }
        Some(SignatureStatus {
            stage: if self.signing.enforced { 2 } else { 1 },
            units: self.signing.units,
            signed: self.signing.signed,
            waiting,
            problems: self.signing.problems.iter().cloned().collect(),
        })
    }
}

/// The first few of `parts`, and how many more there are: in a large
/// network there may be thousands.
pub(super) fn some_of(parts: &[String], separator: &str) -> String {
    let more = parts.len().saturating_sub(PARTS);
    let mut text = parts[..parts.len() - more].join(separator);
    if more > 0 {
        text.push_str(&format!("{separator}and {more} more"));
    }
    text
}

/// Fresh random bytes for a signature (logged where there are none).
fn signature_random() -> Option<[u8; wanderlan_core::xeddsa::RANDOM_LEN]> {
    crate::random::bytes().map_err(|e| warn!("{e:#}")).ok()
}

/// A network text with the header lines of the names of the network (see
/// [`with_records`]).
pub(super) fn with_names(text: String, names: &str) -> String {
    if names.is_empty() {
        return text;
    }
    format!("{names}{text}")
}

/// A network text with the header lines of `records` (after a refusal
/// line, before the line of its ancestry: every version reads the header
/// lines in any order, older ones skip these).
pub(super) fn with_records(text: String, records: &Records) -> String {
    if records.is_empty() {
        return text;
    }
    let lines = records.render("# wanderlan: ");
    format!("{lines}{text}")
}
