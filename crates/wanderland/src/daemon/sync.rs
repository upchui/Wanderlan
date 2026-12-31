//! The configuration sync of a network: a newer network a peer announces is
//! fetched (from a server or the uplink) or merged (the changes of a
//! client), a client sends its changes to its uplink, and [`SyncState`]
//! keeps what the sync knows between its rounds.

use wanderlan_core::config::{Diagnostic, render_network};
use wanderlan_core::merge3::{self, SentChange};
use wanderlan_core::policy;
use wanderlan_core::signed::{Records, Takeback, Unit, together};
use wanderlan_core::sync;

use super::signing::some_of;
use super::*;

/// Wait time after a failed fetch before trying the same peer again, at most.
const FETCH_BACKOFF: Duration = Duration::from_secs(30);
/// The same after the first failure: a peer that moves its control port, or
/// starts again, is there a moment later. It doubles with each failure in a
/// row, up to [`FETCH_BACKOFF`].
const FETCH_RETRY: Duration = Duration::from_secs(2);
/// The longest pause before a configuration that could not be applied
/// here is tried again (the pause doubles from [`FETCH_BACKOFF`]).
const FETCH_BACKOFF_MAX: Duration = Duration::from_secs(600);
/// The failures in a row after which a configuration that could not be
/// applied here counts as one that cannot be (see [`fetches`]): a passing
/// error gets two more tries, a lasting one is known after about a minute
/// and a half.
const FAILURES_LASTING: u32 = 3;

/// A configuration of a peer that could not be applied here.
#[derive(Debug, Clone)]
pub(super) struct SyncFailed {
    /// Its revision.
    pub(super) revision: u64,
    /// Why not (the last time).
    pub(super) why: String,
    /// Tries in a row.
    failures: u32,
}

impl SyncFailed {
    /// The pause before it is tried again: it doubles with each try, up to
    /// [`FETCH_BACKOFF_MAX`].
    fn pause(&self) -> Duration {
        FETCH_BACKOFF
            .saturating_mul(1 << self.failures.saturating_sub(1).min(5))
            .min(FETCH_BACKOFF_MAX)
    }
}
/// How long a rejected configuration is not fetched again.
const REJECT_TTL: Duration = Duration::from_secs(600);
/// How long a client waits after a push that failed (no answer).
const PUSH_RETRY: Duration = Duration::from_secs(5);
/// How long a client waits before it tries again to push a network that is
/// longer than sites take from each other (its signatures may become fewer).
const PUSH_TOO_LONG: Duration = Duration::from_secs(60);
/// How long the uplink may answer busy to the same change before this site
/// warns (it sends it on).
const BUSY_WARN_AFTER: Duration = Duration::from_secs(60);
/// How long a client waits for its uplink to take over a change before it
/// asks whether the uplink refused it.
const RESYNC_AFTER: Duration = Duration::from_secs(15);

/// How long a client with a key may announce another network than its view
/// without sending it before its server counts its revision on (it does not
/// know it is a client here: made one while it was away).
const NUDGE_AFTER: Duration = Duration::from_secs(30);
/// How long a server waits after it counted its revision on by more than one
/// for a push of a client that changed nothing, before it does so again for
/// that client (about as often as it could confirm a change of it).
const COUNT_PAST_PAUSE: Duration = Duration::from_secs(5);
/// Networks this site left to another one to put together, at most (then
/// left to it again).
const LEFT: usize = 16;
/// How long that one has to do it (it hears of it, fetches it, confirms what
/// it put together) before this site decides itself: a site with an older
/// version does not do it.
const LEFT_FOR: Duration = Duration::from_secs(30);
/// How long a peer that announces such a network meanwhile is not asked for
/// it again. (Nor one that was made a client for its view.)
const LEFT_PAUSE: Duration = Duration::from_secs(5);

/// Why the last change of a client was refused here, and when.
#[derive(Debug, Clone)]
pub(super) struct Refusal {
    pub(super) reason: String,
    /// The fingerprint of the refused network, if known.
    pub(super) fingerprint: Option<String>,
    /// On the clock of the probe table (compared with its announces).
    pub(super) at: std::time::Instant,
}

impl Refusal {
    /// The header lines with it on the client's view. A reason may quote
    /// what the client or the uplink sent: one line, without a control
    /// character (TOML takes none in a comment, the client could not read
    /// its view).
    pub(super) fn header(&self) -> String {
        let reason = wanderlan_core::text::cut_bytes(
            &wanderlan_core::text::line(&self.reason),
            wanderlan_core::text::REASON_BYTES,
        );
        let fingerprint = self
            .fingerprint
            .as_ref()
            .map_or_else(String::new, |fp| format!("{REFUSED_FP_MARKER}{fp}\n"));
        format!("{REFUSED_MARKER}{reason}\n{fingerprint}")
    }
}

/// Fingerprints of configurations that were rejected and are not fetched
/// again for [`REJECT_TTL`]; after that they get another chance. Those that
/// did not fit this site (`retry`) get it with the next change made here.
/// Each up to a revision: one refused for its signatures only up to the
/// revision it had (the same content later is another network, A, B, A,
/// whose signatures may be newer), the others whatever the revision.
#[derive(Debug, Default)]
pub(super) struct Rejected(BTreeMap<String, (Instant, bool, u64)>);

impl Rejected {
    fn insert(&mut self, fingerprint: String, now: Instant, retry: bool) {
        self.insert_up_to(fingerprint, u64::MAX, now, retry);
    }

    fn insert_up_to(&mut self, fingerprint: String, revision: u64, now: Instant, retry: bool) {
        self.0.retain(|_, (until, _, _)| *until > now);
        self.0
            .insert(fingerprint, (now + REJECT_TTL, retry, revision));
    }

    /// The fingerprints still rejected at `now`, each up to which revision.
    fn active(&self, now: Instant) -> BTreeMap<String, u64> {
        self.0
            .iter()
            .filter(|(_, (until, _, _))| *until > now)
            .map(|(fp, (_, _, revision))| (fp.clone(), *revision))
            .collect()
    }

    /// A change made here may make those fit that did not.
    pub(super) fn retry(&mut self) {
        self.0.retain(|_, (_, retry, _)| !*retry);
    }
}

/// True if `theirs` is one of the `rejected` (see [`Rejected::active`]).
fn rejects(rejected: &BTreeMap<String, u64>, theirs: &Version) -> bool {
    rejected
        .get(&theirs.fingerprint)
        .is_some_and(|up_to| theirs.revision <= *up_to)
}

/// What became of a network taken over from a peer.
#[derive(Debug)]
enum TakeOver {
    /// Applied (or there was nothing to do).
    Applied,
    /// Not taken over; the client learns why.
    Refused(String),
    /// Could not be applied now; tried again later.
    Failed(String),
}

/// Why the change of this site and a newer network cannot be put together.
#[derive(Debug)]
enum Lost {
    /// Both changed these parts since the network both were made from.
    Conflicts(Vec<String>),
    Why(String),
}

impl std::fmt::Display for Lost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Conflicts(what) => write!(f, "both changed the same: {}", some_of(what, ", ")),
            Self::Why(why) => f.write_str(why),
        }
    }
}

/// The network of this site and a newer one put together (see
/// [`Controller::concurrent`]).
#[derive(Debug)]
struct Together {
    merge: merge3::Merge3,
    /// The parts this site signed anew for that.
    made: Records,
    /// The server that has to do it instead.
    left_to: Option<SiteId>,
}

/// What the configuration sync knows: what this site keeps from its peers,
/// what it sent its uplink and how that went. A reset starts it anew
/// ([`SyncState::new`]); the flags of a fetch, a push or a join running stay
/// in the controller (their tasks answer into them).
pub(super) struct SyncState {
    /// Fingerprints not to fetch again, until when.
    pub(super) rejected: Rejected,
    /// Clients whose last change was refused here, with the reason.
    pub(super) refused: BTreeMap<SiteId, Refusal>,
    /// The last push of each client that was refused here: the hash and the
    /// length of its text, why, and when. The same text again within
    /// [`REJECT_TTL`] gets the same answer without being read again.
    pub(super) refused_push: BTreeMap<SiteId, (u64, usize, String, Instant)>,
    /// Since when the uplink has not taken over a change of this site.
    pub(super) diverged_since: Option<Instant>,
    /// Why the last change of this site was not taken over by its uplink.
    pub(super) sync_problem: Option<String>,
    /// The version each client of this site should have (its view).
    pub(super) expected: BTreeMap<SiteId, Version>,
    /// The name this site had before it was renamed last. Its uplink may
    /// give it back (a newer network of the uplink that does not have the
    /// rename yet wins, like for every change of this site).
    pub(super) renamed_from: Option<String>,
    pub(super) fetch_backoff: BTreeMap<SiteId, Instant>,
    /// The peers the last fetch from failed (no answer, not what came), and
    /// how often in a row.
    fetch_failures: BTreeMap<SiteId, u32>,
    /// The configurations of peers that could not be applied here (until one
    /// can, or they have another).
    pub(super) sync_failed: BTreeMap<SiteId, SyncFailed>,
    /// The identities a user confirmed for sites known by their names only
    /// (added by hand), by their placeholders: the network of such a site
    /// is taken only from the box that proves this one.
    pub(super) confirmed_keys: BTreeMap<SiteId, SiteId>,
    /// The identities such sites proved without one confirmed (or with
    /// another one): told, not taken.
    pub(super) offered: BTreeMap<SiteId, SiteId>,
    pub(super) grace: BTreeMap<SiteId, (IpAddr, Instant)>,
    /// The keys of the peers in `grace`: with them they still fetch the new
    /// network (authenticated), e.g. a server that became a client of
    /// another site learns so from its old peers.
    pub(super) grace_keys: BTreeMap<SiteId, PeerKeys>,
    /// The peers the last configuration change put in grace (taken by the
    /// pending change it makes).
    pub(super) grace_added: Vec<SiteId>,
    /// Changes of clients of this site (by client, their fingerprint) that
    /// this client passed on and its uplink has not taken over yet: if the
    /// uplink refuses, so does this site, and the client learns why.
    pub(super) relayed: BTreeMap<SiteId, String>,
    /// A change made on this site itself (not passed on from a client) is
    /// in what the uplink has not taken over yet: a refusal may be about it.
    pub(super) own_change_up: bool,
    /// Since when the uplink has a newer network while this site sends it
    /// its change first (else the newer network replaces it).
    pub(super) push_first_since: Option<Instant>,
    /// What the uplink announced when it took over the push of this site,
    /// and when: until it confirms the change it still announces that one,
    /// which would undo the change here (for a while).
    pub(super) push_taken: Option<(String, Instant)>,
    /// When the uplink took over a push of this site last: what it announced
    /// before may be from before changes made here and taken back since.
    pub(super) push_ok_at: Option<std::time::Instant>,
    /// The networks confirmed here last: the bases of a three-way merge.
    pub(super) known: merge3::Known,
    /// The view each client of this site sent last that was taken over here
    /// for good: what its next change is made from, until it fetches what
    /// became of it here. Kept over a start (see [`super::views`]).
    pub(super) client_views: BTreeMap<SiteId, Network>,
    /// What the confirmed network was made from.
    pub(super) ancestry: Ancestry,
    /// The text of it (a [`Kept`]) last kept in the state directory.
    pub(super) ancestry_kept: Option<String>,
    /// The fingerprint of the confirmed network if it holds a change made
    /// here (or put together here) that others may not have.
    pub(super) own_change: Option<String>,
    /// Another site got that network (see [`Controller::peer_has`]), or
    /// whether one did is not known (a start after a version that did not
    /// keep it): only then a newer network may be made from it.
    pub(super) own_shared: bool,
    /// Where the next change applied comes from (set by a takeover).
    pub(super) next_lineage: Option<Lineage>,
    /// Clients with a key that announce another network than their view and
    /// send nothing: that network, since when, and whether this site counted
    /// its revision on for them.
    pub(super) silent_clients: BTreeMap<SiteId, (String, Instant, bool)>,
    /// After a failed push: not before then again.
    pub(super) push_retry_at: Instant,
    /// The fingerprint of the network last pushed to the uplink.
    pub(super) pushed: Option<String>,
    /// The uplink refused that push: the fingerprint and why (its view may
    /// not say so, e.g. after a restart there).
    pub(super) push_refused: Option<(String, String)>,
    /// The fingerprint of the change the uplink took and lost, sent to it
    /// once more (see [`Controller::lost_there`]).
    sent_again: Option<String>,
    /// How long the uplink has answered busy to that push.
    pub(super) push_busy: BusyPush,
    /// The fetch from a server or the uplink running now: the version that
    /// peer announced.
    fetch_announced: Option<(SiteId, Version)>,
    /// The fingerprint of the network this site had when that fetch began.
    fetch_for: Option<String>,
    /// Servers and the uplink that announce another fingerprint for the
    /// content this site has (a version that computes it otherwise): ours
    /// and theirs. Taken for the same, not fetched again and again (while
    /// this site has that network, see [`Controller::maybe_sync`]).
    pub(super) same_content: BTreeMap<SiteId, (String, String)>,
    /// The peers for which the network is too long (said once).
    pub(super) too_long: BTreeSet<SiteId>,
    /// The network this site could not push for its length (said once).
    push_too_long: Option<String>,
    /// Peers whose newer network a change made here did not wait for, and
    /// when that was said (see [`Controller::waits_for`]).
    pub(super) not_waited: BTreeMap<SiteId, Instant>,
    /// Servers and the uplink whose network, fetched, had a revision too far
    /// ahead of this one: the revision they announced then, and that one.
    /// It counts as announced (not fetched again while they announce the
    /// same).
    pub(super) ahead: BTreeMap<SiteId, (u64, u64)>,
    /// When this site counted its revision on by more than one for a push
    /// that changed nothing here, by client (see
    /// [`Controller::counts_for_client`]).
    counted_past: BTreeMap<SiteId, Instant>,
    /// The networks this site left to another one to put together with its own,
    /// and since when (see [`Controller::leave_together`]), [`LEFT`] at most.
    left: BTreeMap<String, Instant>,
}

impl SyncState {
    /// The confirmed network is the one with the fingerprint `fp` now:
    /// whether it holds a change made here (or put together here) that
    /// others may not have.
    pub(super) fn set_own(&mut self, fp: &str, own: Own) {
        self.own_change = (own != Own::Nothing).then(|| fp.to_string());
        self.own_shared = own == Own::Shared;
    }

    /// Another site has the network with the fingerprint `fp`: true if that
    /// is news of the change made here.
    fn shared(&mut self, fp: &str) -> bool {
        let news = !self.own_shared && self.own_change.as_deref() == Some(fp);
        self.own_shared |= news;
        news
    }

    /// Whether the confirmed network, with the fingerprint `fp`, holds a
    /// change made here that others may not have.
    pub(super) fn own(&self, fp: &str) -> Own {
        if self.own_change.as_deref() != Some(fp) {
            Own::Nothing
        } else if self.own_shared {
            Own::Shared
        } else {
            Own::Unshared
        }
    }

    /// A fetch from `peer` failed: it waits a moment, and longer with each
    /// one in a row.
    fn fetch_failed(&mut self, peer: SiteId) {
        let failures = self.fetch_failures.entry(peer).or_default();
        let pause = FETCH_RETRY
            .saturating_mul(1 << (*failures).min(5))
            .min(FETCH_BACKOFF);
        *failures = failures.saturating_add(1);
        self.fetch_backoff.insert(peer, Instant::now() + pause);
    }

    /// `peer` uses another control port now: a fetch that failed at the one
    /// before says nothing about this one.
    pub(super) fn peer_moved(&mut self, peer: SiteId) {
        if self.fetch_failures.remove(&peer).is_some() {
            self.fetch_backoff.remove(&peer);
        }
    }

    /// `peer` is asked again at once, whatever failed before (a user
    /// confirmed its identity).
    pub(super) fn ask_again(&mut self, peer: SiteId) {
        self.fetch_failures.remove(&peer);
        self.fetch_backoff.remove(&peer);
    }

    /// The view `sent` of the client `from` is taken over in `now`, the
    /// network confirmed here.
    pub(super) fn took_view(&mut self, from: SiteId, sent: Network, now: &Network) {
        self.client_views.retain(|id, _| now.site(*id).is_some());
        self.client_views.insert(from, sent);
    }

    /// Nothing known yet (the start, a reset): a push may go at once (`now`).
    pub(super) fn new(now: Instant) -> Self {
        Self {
            rejected: Rejected::default(),
            refused: BTreeMap::new(),
            refused_push: BTreeMap::new(),
            diverged_since: None,
            sync_problem: None,
            expected: BTreeMap::new(),
            renamed_from: None,
            fetch_backoff: BTreeMap::new(),
            fetch_failures: BTreeMap::new(),
            sync_failed: BTreeMap::new(),
            confirmed_keys: BTreeMap::new(),
            offered: BTreeMap::new(),
            grace: BTreeMap::new(),
            grace_keys: BTreeMap::new(),
            grace_added: Vec::new(),
            relayed: BTreeMap::new(),
            own_change_up: false,
            push_first_since: None,
            push_taken: None,
            push_ok_at: None,
            known: merge3::Known::default(),
            client_views: BTreeMap::new(),
            ancestry: Ancestry::default(),
            ancestry_kept: None,
            own_change: None,
            own_shared: false,
            next_lineage: None,
            silent_clients: BTreeMap::new(),
            push_retry_at: now,
            pushed: None,
            push_refused: None,
            sent_again: None,
            push_busy: BusyPush::default(),
            fetch_announced: None,
            fetch_for: None,
            same_content: BTreeMap::new(),
            too_long: BTreeSet::new(),
            push_too_long: None,
            not_waited: BTreeMap::new(),
            ahead: BTreeMap::new(),
            counted_past: BTreeMap::new(),
            left: BTreeMap::new(),
        }
    }
}

/// What the sync keeps of the confirmed network in the state directory, for
/// the next start (see [`Controller::keep_ancestry`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Kept {
    /// What it was made from.
    pub(super) ancestry: Ancestry,
    /// Whether it holds a change made here that others may not have
    /// ([`SyncState::own`]).
    pub(super) own: Own,
    /// It holds a change the uplink has not taken over yet
    /// ([`SyncState::own_change_up`], [`SyncState::relayed`]).
    pub(super) unsent: bool,
    /// The uplink answered that it took that change: it may have lost it
    /// or changed it since, which its next network tells (see
    /// [`Controller::lost_there`]).
    pub(super) taken_up: bool,
}

impl Kept {
    const OWN: &str = "own";
    /// Kept rather than that another site has it: an older version kept
    /// neither, and what it kept is not known then.
    const UNSHARED: &str = "unshared";
    const UNSENT: &str = "unsent";
    const TAKEN_UP: &str = "taken";

    /// The line for the network with the fingerprint `fp`: the words after
    /// its ancestry are ones that [`Ancestry::parse`] leaves out.
    pub(super) fn render(&self, fp: &str) -> String {
        let ancestry = self.ancestry.render();
        let words = [
            (true, fp),
            (!ancestry.is_empty(), ancestry.as_str()),
            (self.own != Own::Nothing, Self::OWN),
            (self.own == Own::Unshared, Self::UNSHARED),
            (self.unsent, Self::UNSENT),
            (self.taken_up, Self::TAKEN_UP),
        ];
        let words: Vec<&str> = words.iter().filter(|w| w.0).map(|w| w.1).collect();
        format!("{}\n", words.join(" "))
    }

    /// Reads it: nothing known where it was kept for another network than
    /// the one with the fingerprint `fp`.
    pub(super) fn parse(text: &str, fp: &str) -> Self {
        let mut words = text.split_whitespace();
        if words.next() != Some(fp) {
            return Self::default();
        }
        let words: Vec<&str> = words.collect();
        Self {
            ancestry: Ancestry::parse(&words.join(" ")),
            own: match (words.contains(&Self::OWN), words.contains(&Self::UNSHARED)) {
                (false, _) => Own::Nothing,
                (true, true) => Own::Unshared,
                (true, false) => Own::Shared,
            },
            unsent: words.contains(&Self::UNSENT),
            taken_up: words.contains(&Self::TAKEN_UP),
        }
    }
}

impl Controller {
    /// A peer has the network with the fingerprint `fp` (it announces it, or
    /// fetches it from here): where that holds a change made here, the
    /// change is not only here any more, and a newer network may be made
    /// from it (see [`Own`]). Kept for the next start.
    pub(super) fn peer_has(&mut self, fp: &str) {
        if self.sync.shared(fp) {
            self.keep_ancestry();
        }
    }

    /// A peer fetches the network `text` from here (a client its view,
    /// which is another network).
    pub(super) fn fetched_from_here(&mut self, text: &str) {
        // Read only where it tells something.
        if self.sync.own_shared || self.sync.own_change.is_none() {
            return;
        }
        if let Some(network) = config::parse_network(text).ok().and_then(|p| p.network) {
            self.peer_has(&config::fingerprint(&network));
        }
    }

    /// Notes whether a peer announces the change made here.
    fn note_announced(&mut self) {
        if self.sync.own_shared || self.sync.own_change.is_none() {
            return;
        }
        let announced: Vec<String> = self.probes.read().map_or_else(
            |_| Vec::new(),
            |t| {
                t.values()
                    .filter_map(|p| p.announce)
                    .map(|a| fingerprint_hex(&a.fingerprint))
                    .collect()
            },
        );
        for fp in announced {
            self.peer_has(&fp);
        }
    }

    /// Fetches a newer network from a peer, if one announces it: from a server
    /// or the uplink (replacing the own network), otherwise the changes of a
    /// client (merged into the own network).
    pub(super) fn maybe_sync(&mut self) {
        self.note_announced();
        if self.pending.is_some() || self.fetching || self.reload_wanted {
            return;
        }
        let Some(confirmed) = &self.confirmed else {
            return;
        };
        let me = confirmed.self_id();
        let ours = match self.derived().confirmed {
            Some(v) => v,
            None => Version::of(&confirmed.network),
        };
        let tunnels: Vec<(SiteId, TunnelKind)> = topology::tunnels_for(&confirmed.network, me)
            .into_iter()
            .map(|t| (t.peer.id, t.kind))
            .collect();
        // Taken for the same only while this site has that network and the
        // peer is one: else forgotten (at worst it is fetched once more).
        self.sync
            .same_content
            .retain(|id, (o, _)| *o == ours.fingerprint && tunnels.iter().any(|(n, _)| n == id));
        let now = Instant::now();
        let table = self.probes.read().map(|t| t.clone()).unwrap_or_default();
        // A network fetched too far ahead counts as announced while the peer
        // announces the same (and is one).
        self.sync.ahead.retain(|id, (at, _)| {
            tunnels.iter().any(|(n, _)| n == id)
                && table.get(id).and_then(|p| p.announce).map(|a| a.revision) == Some(*at)
        });
        let rejected = self.sync.rejected.active(now);
        let mut upstream: Vec<(SiteId, Version)> = Vec::new();
        let mut client_changes: Option<(SiteId, Version)> = None;
        let mut adopt: Option<(SiteId, u64)> = None;
        let mut resync: Option<SiteId> = None;
        let mut push: Option<SiteId> = None;
        let mut nudge: Option<(SiteId, u64)> = None;
        // A server or the uplink with the same content and signatures this
        // site may lack.
        let mut records_from: Option<SiteId> = None;
        // One with the same content that may lack signatures made here.
        let mut count_on = false;
        let mut in_sync_again: Vec<SiteId> = Vec::new();
        // A change of this site (or of its clients) the uplink may not have.
        let unsent = self.sync.own_change_up || !self.sync.relayed.is_empty();
        for (name, kind) in &tunnels {
            let Some(probe) = table.get(name) else {
                continue;
            };
            let Some(announce) = probe.announce else {
                continue;
            };
            // A configuration that could not be applied here is settled
            // once the peer has another one, or ours: its pause ends (once;
            // a failure after that pauses again).
            if self.sync.sync_failed.get(name).is_some_and(|f| {
                f.revision != announce.revision
                    || fingerprint_hex(&announce.fingerprint) == ours.fingerprint
            }) {
                self.sync.sync_failed.remove(name);
                self.sync.fetch_backoff.remove(name);
            }
            if self.sync.fetch_backoff.get(name).is_some_and(|t| *t > now) {
                continue;
            }
            // A revision that no network.toml can hold, or a jump far
            // ahead (written by hand somewhere), is not adopted: announced,
            // or fetched while it announced this one.
            if !within_step(ours.revision, announce.revision) || self.sync.ahead.contains_key(name)
            {
                continue;
            }
            let theirs = Version {
                revision: announce.revision,
                fingerprint: fingerprint_hex(&announce.fingerprint),
            };
            let same = theirs.fingerprint == ours.fingerprint
                || self
                    .sync
                    .same_content
                    .get(name)
                    .is_some_and(|(o, t)| *o == ours.fingerprint && *t == theirs.fingerprint);
            match kind {
                TunnelKind::Server | TunnelKind::Uplink if same => {
                    // Same content, only a newer revision number: no fetch,
                    // unless the peer signs (its signatures come along). A
                    // peer that may have counted on at the same time as this
                    // site, for signatures too, is asked once. What a peer
                    // whose identity is not known announces proves nothing
                    // (anyone may send its hello): its revision only with
                    // its network, fetched (which proves its key), and it
                    // tells nothing of what this site sent.
                    let keyed = self.peer_keys.contains_key(name);
                    let signs = probe.signs && keyed;
                    let bumped = self.signing.bumped == Some(ours.revision)
                        && !self.signing.fetched_same.contains(&(*name, ours.revision));
                    // The uplink has the content of this site at a lower
                    // revision than this site counted on (it counts on by
                    // one with the same content, see `view::merge`): its
                    // revision, once the signatures made here went there.
                    // Only as announced since the last push: before that, it
                    // may be the revision from before a change made here that
                    // was taken back since, below the numbers this site signed
                    // with. The next change would get one the uplink refuses.
                    let since = self.sync.push_ok_at.is_none_or(|at| {
                        let late = at + crate::probe::RTT_TIMEOUT;
                        probe.announced_at.is_some_and(|t| t > late)
                    });
                    let taken = *kind == TunnelKind::Uplink
                        && !self.signing.unsent
                        && !self.signing.bump_wanted
                        && since;
                    let lower = taken && theirs.revision < ours.revision;
                    let higher = theirs.revision > ours.revision && !signs;
                    if keyed && (lower || higher) && adopt.is_none() {
                        adopt = Some((*name, theirs.revision));
                    } else if (signs || !keyed)
                        && (theirs.revision > ours.revision
                            || (signs && theirs.revision == ours.revision && bumped))
                        && records_from.is_none()
                    {
                        records_from = Some(*name);
                    }
                    if signs && self.signing.bump_wanted && theirs.revision <= ours.revision {
                        count_on = true;
                    }
                    if *kind == TunnelKind::Uplink && keyed {
                        self.sync.diverged_since = None;
                        // The uplink has what this site passed on. Not where
                        // signatures made here did not go there yet: then it
                        // may have the same content from before a change made
                        // here that was taken back since.
                        if !(self.signing.unsent && signs) {
                            self.sync.relayed.clear();
                            self.sync.own_change_up = false;
                            self.sync.sent_again = None;
                            if unsent {
                                self.keep_ancestry();
                            }
                            self.signing.added.clear();
                            self.signing.changed.clear();
                            self.signing.before = Records::default();
                        }
                        // But not the signatures signed here since.
                        if self.signing.unsent
                            && signs
                            && probe.reachable
                            && theirs.revision <= ours.revision
                        {
                            push = Some(*name);
                        }
                    }
                }
                _ if rejects(&rejected, &theirs) => {}
                TunnelKind::Server => upstream.push((*name, theirs)),
                // The uplink has the last word on what this site knows, after
                // it got what this site changed (for a while: one that does
                // not answer probes or pushes does not hold the sync up).
                TunnelKind::Uplink if theirs.revision > ours.revision => {
                    self.sync.diverged_since = None;
                    let since = *self.sync.push_first_since.get_or_insert(now);
                    let first = unsent
                        && self.peer_keys.contains_key(name)
                        && now.duration_since(since) < RESYNC_AFTER;
                    if !first || self.sync.pushed.as_deref() == Some(ours.fingerprint.as_str()) {
                        // Taken over there a moment ago: what it announces
                        // is from before (it confirms the change soon). Not
                        // where nothing was changed here: then the uplink has
                        // counted on past what this site sent.
                        let taken = unsent
                            && self.sync.push_taken.as_ref().is_some_and(|(fp, at)| {
                                *fp == theirs.fingerprint && now.duration_since(*at) < RESYNC_AFTER
                            });
                        if !self.pushing && !taken {
                            upstream.push((*name, theirs));
                        }
                    } else if probe.reachable {
                        // (It may announce before it answers a probe.)
                        push = Some(*name);
                    }
                }
                TunnelKind::Uplink => {
                    // A change of this site that the uplink has not taken
                    // over (yet): sent to it at once (its uplink never
                    // fetches from a client with a key), and after a while
                    // ask whether it refused it.
                    let since = *self.sync.diverged_since.get_or_insert(now);
                    if self.peer_keys.contains_key(name)
                        && probe.reachable
                        && self.sync.pushed.as_deref() != Some(ours.fingerprint.as_str())
                    {
                        push = Some(*name);
                    }
                    if probe.reachable && now.duration_since(since) >= RESYNC_AFTER {
                        resync = Some(*name);
                    }
                }
                TunnelKind::Client => {
                    let Some(expected) = self.sync.expected.get(name) else {
                        continue;
                    };
                    if theirs.fingerprint == expected.fingerprint {
                        self.sync.silent_clients.remove(name);
                        // Back in sync only by an announce made after a
                        // refusal: a pushed change arrives before the
                        // client's next probe announces it.
                        if self
                            .sync
                            .refused
                            .get(name)
                            .is_none_or(|r| probe.announced_at.is_some_and(|t| t > r.at))
                        {
                            in_sync_again.push(*name);
                        }
                    } else if theirs.revision < expected.revision {
                        // It fetches its view.
                        self.sync.silent_clients.remove(name);
                    } else if !self.peer_keys.contains_key(name) {
                        if client_changes.is_none() {
                            client_changes = Some((*name, theirs));
                        }
                    } else {
                        // A client with a key sends its changes itself. One
                        // that does not for a while does not know it is a
                        // client here (made one while it was away, it takes
                        // this site for a server): with a revision above its
                        // own it fetches its view (once per network of it).
                        let entry = self
                            .sync
                            .silent_clients
                            .entry(*name)
                            .or_insert_with(|| (theirs.fingerprint.clone(), now, false));
                        if entry.0 != theirs.fingerprint {
                            *entry = (theirs.fingerprint.clone(), now, false);
                        }
                        if !entry.2 && now.duration_since(entry.1) >= NUDGE_AFTER && nudge.is_none()
                        {
                            entry.2 = true;
                            nudge = Some((*name, theirs.revision));
                        }
                    }
                }
            }
        }
        // A client that is in sync again has nothing refused any more.
        let mut republish = false;
        for name in in_sync_again {
            republish |= self.sync.refused.remove(&name).is_some();
        }
        if republish {
            self.publish();
        }
        // A newer revision number with the same content, from a peer with a
        // key that does not sign: taken over without a fetch. Not where a
        // peer that signs has it too: then its signatures are fetched first
        // (the revision comes with them, see `take_records`); taken over
        // alone, this site would have the revision without the signatures
        // numbered with it, and no peer announces anything newer to fetch
        // them for.
        if let Some((peer, revision)) = adopt.filter(|_| records_from.is_none()) {
            self.adopt_revision(peer, revision);
            return;
        }
        // Signatures made here for the content a server or the uplink has:
        // they fetch them with the next revision.
        if count_on && records_from.is_none() && upstream.is_empty() && !self.pushing {
            self.count_on_for_records();
            return;
        }
        if let Some((peer, revision)) = nudge {
            let label = self.peer_label(peer);
            self.events.emit(
                Level::Info,
                Some(&label),
                format!(
                    "Client \"{label}\" has another network (revision {revision}) and does not send it; this site counts its revision on, so that it fetches its view"
                ),
            );
            self.adopt_revision(peer, config::next_revision(revision.max(ours.revision)));
            return;
        }
        if !unsent || !upstream.is_empty() {
            self.sync.push_first_since = None;
        }
        if let Some(peer) = push.filter(|_| {
            !self.pushing && upstream.is_empty() && Instant::now() >= self.sync.push_retry_at
        }) {
            self.push_to(peer, &ours.fingerprint);
        }
        // Not asked while the uplink decides on a push: its answer could be
        // older than its decision. A refusal is fetched right after it.
        if self.pushing {
            resync = None;
        }
        // Newer versions from servers or the uplink first, then changes of
        // a client, then the question whether the uplink refused ours.
        let chosen = sync::choose(&ours, upstream.iter().map(|(n, v)| (*n, v.clone())), |v| {
            rejects(&rejected, v)
        })
        .map(|(n, v)| (n, Some(v), FetchMode::Replace))
        .or_else(|| client_changes.map(|(n, v)| (n, Some(v), FetchMode::Merge)))
        .or_else(|| resync.map(|n| (n, None, FetchMode::Resync)))
        .or_else(|| records_from.map(|n| (n, None, FetchMode::Replace)))
        .or_else(|| {
            self.names_from(&tunnels, &table, now)
                .map(|n| (n, None, FetchMode::Names))
        });
        let Some((peer, version, mode)) = chosen else {
            return;
        };
        let Some(target) = self.control_target(peer) else {
            return;
        };
        // Its key proves this box in every exchange.
        let Some(me) = self.identity.clone() else {
            return;
        };
        let label = self.peer_label(peer);
        self.sync.fetch_announced = version
            .clone()
            .filter(|_| mode == FetchMode::Replace)
            .map(|v| (peer, v));
        self.sync.fetch_for = Some(ours.fingerprint.clone());
        match (&mode, version) {
            (FetchMode::Merge, Some(v)) => self.events.emit(
                Level::Info,
                Some(&label),
                format!(
                    "Client \"{label}\" has changes (revision {}, here: {}); fetching them",
                    v.revision, ours.revision
                ),
            ),
            (FetchMode::Resync, _) => {
                // Asked again only after another wait.
                self.sync.diverged_since = Some(now);
                debug!("Asking \"{label}\" whether it took over the change of this site");
            }
            (FetchMode::Names, _) => self.asked_names(peer, now),
            (_, Some(v)) => self.events.emit(
                Level::Info,
                Some(&label),
                format!(
                    "Peer \"{label}\" has network revision {} (here: {}); fetching it",
                    v.revision, ours.revision
                ),
            ),
            (_, None) => {}
        }
        // Authenticated with the key of the peer; one whose identity this
        // site does not know yet (named by hand) gives it (and serves this
        // site only if it knows this one's), and its network must give that
        // site this identity (see `trusted`). Taken only where a user
        // confirmed that identity, else only told.
        let keys = self.peer_keys.get(&peer).cloned();
        let confirmed = self.sync.confirmed_keys.get(&peer).copied();
        let Some(ours) = self.confirmed.as_ref().map(|c| c.network.clone()) else {
            return;
        };
        self.fetching = true;
        let inputs = self.inputs.clone();
        let local = self.own_address();
        tokio::spawn(async move {
            let result = match keys {
                Some(k) => sync_net::fetch_sync(target, local, &me, k.id, &k.keys).await,
                None => match fetch_trusting(target, local, &me, peer, &ours).await {
                    Ok((key, text)) if confirmed == Some(key) => Ok(text),
                    Ok((key, _)) => {
                        let _ = inputs.send(Input::Offered { peer, key }).await;
                        return;
                    }
                    Err(e) => Err(e),
                },
            }
            .map_err(|e| format!("{e:#}"));
            let _ = inputs.send(Input::Fetched { peer, mode, result }).await;
        });
    }

    /// Where the daemon of `peer` listens: the control port its probes say
    /// it uses now, else where its authenticated probes come from (it may
    /// just have moved to another port, which this site learns only with
    /// its network), else its control port in the network.
    pub(super) fn control_target(&self, peer: SiteId) -> Option<SocketAddr> {
        let cfg = self.confirmed.as_ref()?;
        let addr = *self.direct_peers().get(&peer)?;
        if let Some((control, _)) = self.runtime.peer_ports.get(&peer) {
            return Some(SocketAddr::new(addr, *control));
        }
        let seen = self
            .probes
            .read()
            .ok()
            .and_then(|t| t.get(&peer).and_then(|p| p.control_at))
            .filter(|at| at.ip() == addr);
        Some(seen.unwrap_or_else(|| SocketAddr::new(addr, cfg.network.control_port_of(peer))))
    }

    /// Sends this site's network to its uplink (`SYNC` with a body).
    pub(super) fn push_to(&mut self, peer: SiteId, fingerprint: &str) {
        let Some(target) = self.control_target(peer) else {
            return;
        };
        // Signed for a higher revision than it has: this site went back to
        // that of its uplink, which had the same content, and lacks it now
        // (put back from a backup). No network holds a signature numbered
        // after it: the uplink would refuse the change.
        let signed = self.signing.records.iter().map(|r| r.seq).max();
        if let Some(signed) = signed
            && self
                .confirmed
                .as_ref()
                .is_some_and(|c| c.network.revision < signed)
        {
            self.adopt_revision(peer, signed);
        }
        let Some(cfg) = &self.confirmed else { return };
        let (Some(me), Some(k)) = (self.identity.clone(), self.peer_keys.get(&peer).cloned())
        else {
            return;
        };
        let text = with_records(
            with_base(render_network(&cfg.network), &self.sync.ancestry),
            &self.signing.records,
        );
        // Longer than the uplink takes: not sent (the exchange would fail at
        // once, every few seconds), said once.
        if text.len() as u64 > sync_net::MAX_SIZE {
            self.sync.push_retry_at = Instant::now() + PUSH_TOO_LONG;
            if self.sync.push_too_long.as_deref() != Some(fingerprint) {
                self.sync.push_too_long = Some(fingerprint.to_string());
                let label = self.peer_label(peer);
                self.events.emit(
                    Level::Warn,
                    Some(&label),
                    format!(
                        "Cannot send the changes of this site to \"{label}\": with its signatures the network is {} KiB long, more than the {} KiB that sites take from each other",
                        text.len().div_ceil(1024),
                        sync_net::MAX_SIZE / 1024
                    ),
                );
            }
            return;
        }
        self.pushing = true;
        self.sync.pushed = Some(fingerprint.to_string());
        debug!(
            "Sending the changes of this site to \"{}\"",
            self.peer_label(peer)
        );
        let inputs = self.inputs.clone();
        let local = self.own_address();
        tokio::spawn(async move {
            let result = sync_net::push_sync(target, local, &me, k.id, &k.keys, &text)
                .await
                .map_err(|e| format!("{e:#}"));
            let _ = inputs.send(Input::Pushed { peer, result }).await;
        });
    }

    /// Remembers a fingerprint that is not fetched again for a while.
    pub(super) fn reject(&mut self, fingerprint: String) {
        self.sync
            .rejected
            .insert(fingerprint, Instant::now(), false);
    }

    /// The highest revision a server peer or the uplink announces (within a
    /// step of the confirmed one).
    pub(super) fn upstream_revision(&self) -> u64 {
        let Some(cfg) = &self.confirmed else {
            return 0;
        };
        let limit = cfg
            .network
            .revision
            .saturating_add(config::MAX_REVISION_STEP);
        let upstream: BTreeSet<SiteId> = topology::tunnels_for(&cfg.network, cfg.self_id())
            .into_iter()
            .filter(|t| matches!(t.kind, TunnelKind::Server | TunnelKind::Uplink))
            .map(|t| t.peer.id)
            .collect();
        self.probes.read().map_or(0, |t| {
            t.iter()
                .filter(|(id, p)| p.reachable && upstream.contains(*id))
                .filter_map(|(_, p)| p.announce.map(|a| a.revision))
                .filter(|r| *r <= limit)
                .max()
                .unwrap_or(0)
        })
    }

    /// True if a change made here waits for the network `theirs` that
    /// `peer`, a peer of the kind `kind` here, announces: one that
    /// [`Self::maybe_sync`] fetches. Not that of a client with a key (it
    /// sends its changes itself, which go onto the network here), nor one
    /// rejected here or beyond the revisions this site takes.
    pub(super) fn waits_for(&self, peer: SiteId, kind: TunnelKind, theirs: &Version) -> bool {
        let Some(cfg) = &self.confirmed else {
            return false;
        };
        let fetched = match kind {
            TunnelKind::Server | TunnelKind::Uplink => true,
            TunnelKind::Client => !self.peer_keys.contains_key(&peer),
        };
        fetched
            && within_step(cfg.network.revision, theirs.revision)
            && !self.sync.ahead.contains_key(&peer)
            && !rejects(&self.sync.rejected.active(Instant::now()), theirs)
    }

    /// Why the network of `peer` (which announces `announced`) is not taken
    /// here, for the status: its revision is too far ahead of this one
    /// (announced, or fetched as announced), or it came and cannot be
    /// applied here (changes here wait for it).
    pub(super) fn sync_error(&self, peer: SiteId, announced: Option<u64>) -> Option<String> {
        let ours = self.confirmed.as_ref()?.network.revision;
        let ahead = announced
            .filter(|r| !within_step(ours, *r))
            .or_else(|| self.sync.ahead.get(&peer).map(|(_, theirs)| *theirs));
        if let Some(theirs) = ahead {
            return Some(too_far_ahead(ours, theirs));
        }
        self.sync.sync_failed.get(&peer).map(|f| {
            format!(
                "its configuration (revision {}) cannot be applied here: {} (changes here wait for it)",
                f.revision, f.why
            )
        })
    }

    /// Takes over a newer revision number with the same content, without a
    /// fetch, an apply or a countdown.
    pub(super) fn adopt_revision(&mut self, peer: SiteId, revision: u64) {
        let Some(mut cfg) = self.confirmed.clone() else {
            return;
        };
        cfg.network.revision = revision;
        if let Err(e) = self.write_revision(&cfg) {
            let message = format!("cannot write the configuration files: {e:#}");
            if self.last_repeated.as_deref() != Some(message.as_str()) {
                warn!("{message}");
                self.last_repeated = Some(message);
            }
            return;
        }
        debug!(
            "Network revision {revision} with the same content, for \"{}\"",
            self.peer_label(peer)
        );
        self.follow_lineage(&cfg.network, None);
        self.confirmed = Some(cfg.clone());
        self.note_revision(Some(Origin {
            via: Some(self.peer_label(peer)),
            ..Origin::new(api::ChangeKind::Sync)
        }));
        self.set_config(Some(cfg));
    }

    /// `peer`, known by its name only, proved the identity `key` in a
    /// fetch that no user confirmed for it: nothing of its network is taken
    /// (no key is taken on trust). The key is shown in full (the status,
    /// once in the log) for a user to compare with the one its box shows;
    /// the site is asked again after the pause of a failed fetch.
    pub(super) async fn offered(&mut self, peer: SiteId, key: SiteId) {
        self.fetching = false;
        self.sync.fetch_announced = None;
        self.sync.fetch_for = None;
        self.sync.fetch_failed(peer);
        let label = self.peer_label(peer);
        let why = match self.sync.confirmed_keys.get(&peer) {
            Some(confirmed) => format!(
                "the box at its address offers identity {key}, not the one confirmed for it ({confirmed}); nothing is taken from it"
            ),
            None => format!(
                "it offers identity {key}, which is taken only once a user confirms it: compare it with the identity `wanderlan status` shows on that box, then `wanderlan online {label} --identity {key}`"
            ),
        };
        if self.sync.offered.insert(peer, key) != Some(key) {
            self.events.emit(
                Level::Warn,
                Some(&label),
                format!("Site \"{label}\": {why}"),
            );
        }
        // Only the sites known by their names keep theirs.
        if let Some(c) = &self.confirmed {
            let network = &c.network;
            self.sync
                .offered
                .retain(|id, _| network.site(*id).is_some_and(|s| !s.has_identity()));
        }
        self.retry_apply(Some((peer, &why))).await;
    }

    pub(super) async fn fetched(
        &mut self,
        peer: SiteId,
        mode: FetchMode,
        result: Result<String, String>,
    ) {
        self.fetching = false;
        let announced = self.sync.fetch_announced.take();
        let fetched_for = self.sync.fetch_for.take();
        let text = match result {
            Ok(t) => {
                self.sync.fetch_failures.remove(&peer);
                t
            }
            // (Asked again after a while, see `names_from`.)
            Err(e) if mode == FetchMode::Names => {
                debug!(
                    "Cannot ask \"{}\" for its name of the network: {e}",
                    self.peer_label(peer)
                );
                self.retry_apply(None).await;
                return;
            }
            Err(e) => {
                self.sync.fetch_failed(peer);
                let label = self.peer_label(peer);
                let e = self.with_version(peer, e);
                self.events.emit(
                    Level::Warn,
                    Some(&label),
                    format!("Cannot fetch the configuration from \"{label}\": {e}"),
                );
                // A change made here that waits for it learns why.
                self.retry_apply(Some((peer, &e))).await;
                return;
            }
        };
        // A change was applied here meanwhile: fetched again once it is
        // confirmed or rolled back (taking it over now would only fail, after
        // telling that it replaces that change).
        if self.pending.is_some() {
            return;
        }
        // The names of the network first: its signatures may have them.
        if mode != FetchMode::Merge {
            self.learn_names(peer, &text);
        }
        // This site changed its network meanwhile (its files were read again,
        // a site joined): its uplink gets that first, as if the fetch had
        // not begun (see `maybe_sync`).
        let ours = self.confirmed.as_ref().map(|c| &c.network);
        let changed =
            fetched_for.is_some_and(|f| ours.is_some_and(|n| f != config::fingerprint(n)));
        if mode == FetchMode::Replace && changed && self.sync.own_change_up && self.has_uplink() {
            self.retry_apply(None).await;
            return;
        }
        if mode != FetchMode::Names {
            self.take_over(peer, mode, text, announced.map(|(_, v)| v))
                .await;
        }
        // A change made here that waits for it goes on once it is
        // confirmed; it learns at once if it could not be applied here.
        self.retry_apply(None).await;
    }

    /// A client pushed its network: taken over like a fetched one (what the
    /// client may change), if nothing else is pending.
    pub(super) async fn pushed_to_us(
        &mut self,
        peer: SiteId,
        text: String,
    ) -> sync_net::PushAnswer {
        let now = Instant::now();
        // Busy (tried again later), or no client with a key: the text is not
        // read at all.
        if self.pending.is_some() || self.fetching {
            return sync_net::PushAnswer::Busy;
        }
        let kind = self.confirmed.as_ref().and_then(|cfg| {
            topology::tunnels_for(&cfg.network, cfg.self_id())
                .into_iter()
                .find(|t| t.peer.id == peer)
                .map(|t| t.kind)
        });
        match kind {
            Some(TunnelKind::Client) if self.peer_keys.contains_key(&peer) => {}
            // Still a server here (or the uplink): a client of this site in
            // a network this site does not have yet. Again shortly if this
            // site fetches that network (refused, it would take its change
            // back); else refused, or it would send it forever.
            Some(kind) if self.peer_keys.contains_key(&peer) => {
                return match self.fetches_from(peer, kind, &text) {
                    Ok(()) => sync_net::PushAnswer::Busy,
                    Err(why) => {
                        sync_net::PushAnswer::Refused(format!("not a client here, and {why}"))
                    }
                };
            }
            _ => return sync_net::PushAnswer::Refused("not a client with a key".into()),
        }
        // A refused change comes again every few seconds: the same answer
        // at once, without reading it, warning or publishing again.
        let hash = {
            use std::hash::{Hash as _, Hasher as _};
            let mut hasher = std::hash::DefaultHasher::new();
            text.hash(&mut hasher);
            hasher.finish()
        };
        let len = text.len();
        if let Some((h, l, reason, at)) = self.sync.refused_push.get(&peer)
            && (*h, *l) == (hash, len)
            && now.duration_since(*at) < REJECT_TTL
        {
            return sync_net::PushAnswer::Refused(reason.clone());
        }
        let answer = self.take_pushed(peer, text, now).await;
        if let sync_net::PushAnswer::Refused(reason) = &answer {
            self.sync
                .refused_push
                .insert(peer, (hash, len, reason.clone(), now));
        }
        answer
    }

    /// Whether this site fetches the network that `peer`, a server or the
    /// uplink here (`kind`), pushed (`text`) or announces, as
    /// [`Self::maybe_sync`] decides it (see [`fetches_pushed`]); else why
    /// not.
    fn fetches_from(&self, peer: SiteId, kind: TunnelKind, text: &str) -> Result<(), String> {
        let Some(confirmed) = &self.confirmed else {
            return Ok(());
        };
        // Its network, fetched, was too far ahead: not fetched again.
        if let Some((_, theirs)) = self.sync.ahead.get(&peer) {
            return Err(too_far_ahead(confirmed.network.revision, *theirs));
        }
        let announced = self
            .probes
            .read()
            .ok()
            .and_then(|t| t.get(&peer).and_then(|p| p.announce))
            .map(|a| Version {
                revision: a.revision,
                fingerprint: fingerprint_hex(&a.fingerprint),
            });
        let ours = self
            .derived()
            .confirmed
            .unwrap_or_else(|| Version::of(&confirmed.network));
        fetches_pushed(
            kind,
            &ours,
            text,
            self.limits(),
            announced,
            &self.sync.rejected.active(Instant::now()),
            self.sync.sync_failed.get(&peer),
        )
    }

    /// The rest of [`Self::pushed_to_us`]: the text is read.
    async fn take_pushed(
        &mut self,
        peer: SiteId,
        text: String,
        now: Instant,
    ) -> sync_net::PushAnswer {
        // Another change than the one that could not be applied: no pause.
        let pushed = config::parse_received(&text, None, self.limits())
            .ok()
            .and_then(|p| p.network);
        let other = match (self.sync.sync_failed.get(&peer), &pushed) {
            (Some(failed), Some(network)) => failed.revision != network.revision,
            _ => false,
        };
        if other {
            self.sync.sync_failed.remove(&peer);
            self.sync.fetch_backoff.remove(&peer);
        }
        // The last attempt failed a moment ago (tried again later).
        if self.sync.fetch_backoff.get(&peer).is_some_and(|t| *t > now) {
            return sync_net::PushAnswer::Busy;
        }
        // A change rolled back or refused here is not taken over again.
        if let Some(network) = &pushed
            && rejects(&self.sync.rejected.active(now), &Version::of(network))
        {
            let reason = self.sync.refused.get(&peer).map_or_else(
                || "it was rolled back or refused here".to_string(),
                |r| r.reason.clone(),
            );
            return sync_net::PushAnswer::Refused(reason);
        }
        let label = self.peer_label(peer);
        // A second address that a server of this network could not read: the
        // client learns it at once, and makes no network of it.
        if let (Some(ours), Some(theirs)) = (&self.confirmed, &pushed)
            && let Some(why) = self.second_unread_from(&ours.network, theirs)
        {
            let fingerprint = Some(Version::of(theirs).fingerprint);
            return match self.refuse_client(peer, fingerprint, why) {
                TakeOver::Refused(reason) => sync_net::PushAnswer::Refused(reason),
                _ => sync_net::PushAnswer::Busy,
            };
        }
        self.events.emit(
            Level::Info,
            Some(&label),
            format!("Client \"{label}\" sent changes"),
        );
        // It is not silent.
        self.sync.silent_clients.remove(&peer);
        match self.take_over(peer, FetchMode::Merge, text, None).await {
            TakeOver::Applied => sync_net::PushAnswer::Ok,
            TakeOver::Refused(reason) => sync_net::PushAnswer::Refused(reason),
            // Sent again soon.
            TakeOver::Failed(why) => {
                debug!("The change of client \"{label}\" is not applied now: {why}");
                sync_net::PushAnswer::Busy
            }
        }
    }

    /// A change of client `peer` is not taken over: the client learns why
    /// (in the answer to its push, with its next fetch).
    fn refuse_client(
        &mut self,
        peer: SiteId,
        fingerprint: Option<String>,
        reason: String,
    ) -> TakeOver {
        let reason = wanderlan_core::text::cut_bytes(&reason, wanderlan_core::text::REASON_BYTES);
        if let Some(fingerprint) = &fingerprint {
            self.reject(fingerprint.clone());
        }
        let label = self.peer_label(peer);
        self.events.emit(
            Level::Warn,
            Some(&label),
            format!("Not taking over the changes of client \"{label}\": {reason}"),
        );
        self.sync.refused.insert(
            peer,
            Refusal {
                reason: reason.clone(),
                fingerprint: fingerprint.clone(),
                at: std::time::Instant::now(),
            },
        );
        self.publish();
        TakeOver::Refused(reason)
    }

    /// `error` of an exchange with `peer`, which says that it runs an older
    /// version where it closed the connection at once and its probes say so
    /// ([`sync_net::with_version`]).
    pub(super) fn with_version(&self, peer: SiteId, error: String) -> String {
        let version = self.runtime.peer_versions.get(&peer);
        sync_net::with_version(error, version.map(String::as_str))
    }

    /// The uplink answered the push of this site's network.
    pub(super) fn push_answered(
        &mut self,
        peer: SiteId,
        result: Result<sync_net::PushAnswer, String>,
    ) {
        self.pushing = false;
        let id = peer;
        let result = result.map_err(|e| self.with_version(id, e));
        let peer = self.peer_label(peer);
        match result {
            Ok(sync_net::PushAnswer::Ok) => {
                debug!("\"{peer}\" took over the change of this site");
                // With the signatures signed here, unless this site changed
                // the network again while it was sent.
                let now = self.confirmed.as_ref();
                if self.sync.pushed == now.map(|c| config::fingerprint(&c.network)) {
                    self.signing.unsent = false;
                }
                let announced = self.probes.read().ok().and_then(|t| {
                    let a = t.get(&id)?.announce?;
                    Some(fingerprint_hex(&a.fingerprint))
                });
                self.sync.push_taken = announced.map(|fp| (fp, Instant::now()));
                self.sync.push_ok_at = Some(std::time::Instant::now());
                // It answers: the next change has its time to go first anew.
                self.sync.push_first_since = None;
                self.sync.push_busy = BusyPush::default();
                // Not sent unasked after a start: the uplink may have taken
                // it back by then.
                self.keep_ancestry();
            }
            // Pushed again in a moment (not every second while it is busy).
            // Busy for long, it is said once (e.g. an uplink that takes this
            // site for its server and does not fetch its network yet).
            Ok(sync_net::PushAnswer::Busy) => {
                let pushed = self.sync.pushed.take();
                self.sync.push_retry_at = Instant::now() + PUSH_RETRY;
                if self.sync.push_busy.busy(pushed, Instant::now()) {
                    self.events.emit(
                        Level::Warn,
                        Some(&peer),
                        format!(
                            "\"{peer}\" has answered busy to the change of this site for over a minute and not taken it over yet; it is sent again every few seconds"
                        ),
                    );
                }
            }
            // The uplink's view says why (`refused`): fetched at once, its
            // configuration applies again.
            Ok(sync_net::PushAnswer::Refused(reason)) => {
                debug!("\"{peer}\" refused the change of this site: {reason}");
                self.sync.push_busy = BusyPush::default();
                self.signing.unsent = false;
                self.sync.push_refused = self.sync.pushed.clone().map(|fp| (fp, reason.clone()));
                self.sync.diverged_since = Instant::now().checked_sub(RESYNC_AFTER);
            }
            // The busy answers after it count anew.
            Err(e) => {
                self.sync.pushed = None;
                self.sync.push_busy = BusyPush::default();
                self.sync.push_retry_at = Instant::now() + PUSH_RETRY;
                self.events.emit(
                    Level::Warn,
                    Some(&peer),
                    format!("Cannot send the changes of this site to \"{peer}\": {e}"),
                );
            }
        }
    }

    /// True if this site is a client (it has an uplink).
    pub(super) fn has_uplink(&self) -> bool {
        self.confirmed
            .as_ref()
            .and_then(Config::self_site)
            .is_some_and(|s| s.uplink.is_some())
    }

    /// Why the uplink refused this site's change (its view says so, or its
    /// answer to the push did): none if it refused another network than
    /// this site has now (it changed again since, that one is sent).
    fn refusal_of_ours(&self, text: &str) -> Option<String> {
        let ours = self
            .confirmed
            .as_ref()
            .map(|c| config::fingerprint(&c.network));
        // The answer to the push counts too.
        let answered = || {
            self.sync
                .push_refused
                .as_ref()
                .filter(|(fp, _)| Some(fp) == ours.as_ref())
                .map(|(_, reason)| reason.clone())
        };
        let Some(reason) = refusal(text) else {
            return answered();
        };
        match header(text, REFUSED_FP_MARKER) {
            Some(fp) if Some(fp.trim()) != ours.as_deref() => answered(),
            _ => Some(wanderlan_core::text::said(reason)),
        }
    }

    /// The uplink refused the change of this site: its configuration
    /// applies again.
    fn uplink_refused(&mut self, peer: &str, reason: &str) {
        self.events.emit(
            Level::Warn,
            Some(peer),
            format!(
                "The change of this site was not taken over by \"{peer}\": {reason}; its configuration applies again"
            ),
        );
        self.sync.sync_problem = Some(format!(
            "Your change was not taken over by \"{peer}\": {reason}"
        ));
        self.sync.diverged_since = None;
        self.sync.push_refused = None;
        // Only changes of its clients in it: refused here too, so they are
        // not merged and passed on again (they learn why). With a change of
        // its own in it the refusal may be about that one: the clients'
        // changes are passed on again by themselves.
        let relayed = std::mem::take(&mut self.sync.relayed);
        if !std::mem::take(&mut self.sync.own_change_up) {
            for (client, fingerprint) in relayed {
                self.refuse_client(
                    client,
                    Some(fingerprint),
                    format!("\"{peer}\" refused it: {reason}"),
                );
            }
        }
    }

    /// A newer network of the server `from` (`theirs`, made from `ancestry`)
    /// and a change of this site it lacks: put together (`Some`), or why not
    /// (`Err`: this site's change is lost). `None`: nothing of this site is
    /// lost. A client takes what its uplink has (it sent its changes first).
    ///
    /// So too a change that this site only took over, where the newer network
    /// would set it back: this site would refuse that, and both would stay
    /// apart until the site that made the change does it. As before where
    /// they cannot be put together.
    fn concurrent(
        &self,
        from: SiteId,
        theirs: &Network,
        ancestry: &Ancestry,
        local: &config::Local,
        received: &Records,
    ) -> Result<Option<Together>, String> {
        let Some(ours) = &self.confirmed else {
            return Ok(None);
        };
        if self.has_uplink() {
            return Ok(None);
        }
        let ours_fp = config::fingerprint(&ours.network);
        let own = self.sync.own(&ours_fp);
        let found = self.found_in(theirs, received, Takeback::None, false);
        let found = found.unwrap_or_default();
        // (Signatures that lack the name of the network this site vouches
        // for in no case.)
        let settles = found.unnamed.is_empty();
        let refused = self.signing.enforced && !found.problems.is_empty();
        let made_from_ours = ancestry.holds(&ours_fp, &self.sync.ancestry);
        let sent = (from, theirs, ancestry, received);
        let taken_over = own == Own::Nothing && refused && settles && !made_from_ours;
        let own = if taken_over { Own::Unshared } else { own };
        let why = match self.together(sent, local, own, settles) {
            Ok(Some(both)) => return Ok(Some(both)),
            Ok(None) => None,
            Err(why) => Some(why),
        };
        let known = why.as_ref().is_none_or(|w| matches!(w, Lost::Conflicts(_)));
        if refused && settles && known {
            let both = self.corrected(from, theirs, received, local);
            let both = both.filter(|b| !made_from_ours || b.merge.kept_ours.is_empty());
            if both.is_some() {
                return Ok(both);
            }
        }
        match why {
            Some(why) if !taken_over => Err(why.to_string()),
            _ => Ok(None),
        }
    }

    /// A newer network of the server `from` that lacks nothing of this site
    /// but has parts this site refuses ([`together::correct`]), where it can
    /// settle all of them (`None`: refused).
    fn corrected(
        &self,
        from: SiteId,
        theirs: &Network,
        received: &Records,
        local: &config::Local,
    ) -> Option<Together> {
        let ours = &self.confirmed.as_ref()?.network;
        let mut network = theirs.clone();
        network.revision = config::next_revision(ours.revision.max(theirs.revision));
        let (revision, sites) = (network.revision, (self.own_id()?, from));
        let records = &self.signing.records;
        let settled = together::correct(&mut network, (ours, records), received, sites)?;
        // (No higher than it takes: who may change the part for good may sign
        // it at the same time.)
        let above = |unit: &Unit| records.seq(unit).max(received.seq(unit)) + 1;
        let made = self.sign_units(&network, settled.sign, |u| above(u).min(revision));
        self.limits().check(&network).ok()?;
        let found = config::validate(&network, Some(local));
        let merge = merge3::Merge3 {
            network,
            conflicts: settled.kept_theirs,
            kept_ours: settled.kept_ours,
            took_ours: true,
        };
        (!found.iter().any(Diagnostic::is_error)).then_some(Together {
            merge,
            made,
            left_to: None,
        })
    }

    /// [`Self::concurrent`], where `own` tells whether this network holds a
    /// change of its own, and `settles` whether this site may sign what is
    /// put together.
    fn together(
        &self,
        (from, theirs, ancestry, received): (SiteId, &Network, &Ancestry, &Records),
        local: &config::Local,
        own: Own,
        settles: bool,
    ) -> Result<Option<Together>, Lost> {
        let Some(ours) = &self.confirmed else {
            return Ok(None);
        };
        let ours_fp = config::fingerprint(&ours.network);
        // Where both changed a unit, the newer signature wins.
        let ours_wins = |unit: &wanderlan_core::signed::Unit| {
            self.signing
                .records
                .get(unit)
                .is_some_and(|r| r.seq > received.seq(unit))
        };
        match merge3::on_replace_with(
            (&ours.network, &self.sync.ancestry),
            own,
            &self.sync.known,
            (theirs, ancestry),
            ours_wins,
        ) {
            merge3::Replace::Take => Ok(None),
            merge3::Replace::Loses => Err(Lost::Why(
                if ancestry.is_empty() {
                    "it does not tell what it was made from"
                } else if ancestry.holds(&ours_fp, &self.sync.ancestry) {
                    "it says it was made from this change, which no other site got from here"
                } else {
                    "where both started from is not known here (any more)"
                }
                .to_string(),
            )),
            merge3::Replace::Conflicts(what) => Err(Lost::Conflicts(what)),
            merge3::Replace::Merged(mut m) => {
                let (made, left_to) = match settles {
                    true => self.settle_together(&mut m, from, theirs, received),
                    false => (Records::default(), None),
                };
                // The change of this site (with what it took over from the
                // sites below it) must be one they may make in theirs too
                // (where only signed changes count, its signatures say so),
                // and both together must make a network.
                self.limits().check(&m.network).map_err(Lost::Why)?;
                if !self.signing.enforced {
                    let relayed = policy::check_relayed(theirs, &m.network, ours.self_id());
                    relayed.map_err(Lost::Why)?;
                }
                if let Some(e) = config::validate(&m.network, Some(local))
                    .into_iter()
                    .find(Diagnostic::is_error)
                {
                    let why = format!("together they are not valid: {}", e.message);
                    return Err(Lost::Why(why));
                }
                Ok(Some(Together {
                    merge: *m,
                    made,
                    left_to,
                }))
            }
        }
    }

    /// Settles `m`, this network and `theirs` (of the server `from`, with the
    /// signatures `received`) put together, so that the sites that have one or
    /// the other take it
    /// ([`together::settle`]): the parts signed anew here, and the server this
    /// is left to where this site may not sign them all. That for
    /// [`LEFT_FOR`] only for the same network: one that does not do it (an
    /// older version) is not waited for longer.
    fn settle_together(
        &self,
        m: &mut merge3::Merge3,
        from: SiteId,
        theirs: &Network,
        received: &Records,
    ) -> (Records, Option<SiteId>) {
        let (Some(ours), Some(me)) = (&self.confirmed, self.own_id()) else {
            return (Records::default(), None);
        };
        let ours = (&ours.network, &self.signing.records);
        let revision = m.network.revision;
        let left = self.sync.left.get(&config::fingerprint(theirs));
        let alone = left.is_some_and(|since| since.elapsed() >= LEFT_FOR);
        let theirs = (theirs, received);
        // Where changes count without a signature too, only what nobody can
        // have signed.
        let settled = if self.signing.enforced {
            together::settle(&mut m.network, ours, theirs, (me, from), alone)
        } else {
            together::mixed(&m.network, ours, theirs, me)
        };
        let made = self.sign_units(&m.network, settled.sign, |_| revision);
        m.kept_ours.extend(settled.kept_ours);
        m.conflicts.extend(settled.kept_theirs);
        (made, settled.left_to.filter(|_| !alone))
    }

    /// This network and the one of `peer` (`theirs`, at the revision
    /// `announced`) can be put together only by the server `by`: this site
    /// counts its revision on past that one, so that `by` gets this network
    /// and does it. Once, and where `by` itself announces the other one: two
    /// sites that both wait for `by` would count on past each other.
    fn leave_together(&mut self, peer: SiteId, by: SiteId, theirs: String, announced: u64) {
        let now = Instant::now();
        let waits = self.sync.left.contains_key(&theirs);
        if waits && peer != by {
            self.sync.fetch_backoff.insert(peer, now + LEFT_PAUSE);
            return;
        }
        if !waits {
            let (label, who) = (self.peer_label(peer), self.peer_label(by));
            self.events.emit(
                Level::Info,
                Some(&label),
                format!(
                    "\"{label}\" and this site changed the network at the same time, parts that this site may not sign: \"{who}\" puts both together"
                ),
            );
            if self.sync.left.len() >= LEFT {
                self.sync.left.clear();
            }
            self.sync.left.insert(theirs, now);
        }
        let ours = self.confirmed.as_ref().map_or(0, |c| c.network.revision);
        self.adopt_revision(peer, config::next_revision(ours.max(announced)));
    }

    /// The newer network `theirs` of the uplink `peer` (with the signatures
    /// `received`) replaces what this site passed on. True if it must not
    /// yet: the uplink took the change and lost it before it was confirmed
    /// there (it waits there in memory only: a restart, a crash), so it goes
    /// there first, once more; the uplink puts it onto its network. Once
    /// only: the change may be what the uplink does not survive. A change it
    /// does not have otherwise is kept aside, one it had and changed since
    /// is the uplink's.
    fn lost_there(&mut self, peer: &str, theirs: &Network, received: &Records) -> bool {
        let Some(ours) = &self.confirmed else {
            return false;
        };
        let fp = config::fingerprint(&ours.network);
        let found = merge3::sent_change(
            (&ours.network, &self.signing.records),
            self.signing.changed.keys(),
            (theirs, received),
        );
        let sent = self.sync.pushed.as_deref() == Some(fp.as_str());
        let why = match found {
            SentChange::Had => return false,
            _ if !sent => format!("\"{peer}\" did not take it in time"),
            SentChange::Lost if self.sync.sent_again.as_deref() != Some(fp.as_str()) => {
                self.events.emit(
                    Level::Info,
                    Some(peer),
                    format!(
                        "\"{peer}\" took the change of this site, but its newer configuration lacks it (it may have stopped before the change was confirmed there); it is sent again"
                    ),
                );
                self.sync.sent_again = Some(fp);
                self.sync.pushed = None;
                return true;
            }
            SentChange::Lost => format!("\"{peer}\" took it twice and lost it again"),
            SentChange::Unknown => {
                format!("\"{peer}\" took it, and lost it or changed the same since")
            }
        };
        self.keep_lost(peer, &why);
        false
    }

    /// The revision up to which a push of client `peer` that changes nothing
    /// here counts the one here on, where `wanted` is what its view asks for:
    /// by one, and further (to get past what the client has) only once in
    /// [`COUNT_PAST_PAUSE`]. Else a client that sends such views one after
    /// the other would move the network out of reach of the sites that do not
    /// fetch in between (see [`view::CLIENT_AHEAD`]).
    fn counts_for_client(&mut self, peer: SiteId, wanted: u64) -> u64 {
        let ours = self.confirmed.as_ref().map_or(0, |c| c.network.revision);
        let next = config::next_revision(ours);
        if wanted <= next {
            return wanted;
        }
        let now = Instant::now();
        let last = self.sync.counted_past.get(&peer);
        if last.is_some_and(|at| now.duration_since(*at) < COUNT_PAST_PAUSE) {
            return next;
        }
        self.sync.counted_past.insert(peer, now);
        wanted
    }

    /// The change of this site that a newer network replaces: kept in a
    /// file next to `network.toml`, with a warning.
    fn keep_lost(&mut self, peer: &str, why: &str) {
        let Some(ours) = &self.confirmed else { return };
        let path = self
            .paths
            .network()
            .with_extension(format!("toml.lost-{}", ours.network.revision));
        let kept = match std::fs::write(&path, render_network(&ours.network)) {
            Ok(()) => format!("it is kept in {}", path.display()),
            Err(e) => format!("it could not be kept ({e})"),
        };
        self.events.emit(
            Level::Warn,
            Some(peer),
            format!(
                "The newer configuration from \"{peer}\" replaces a change made here that it does not have ({why}); {kept}"
            ),
        );
    }

    /// The size up to which this site takes a network from another one.
    fn limits(&self) -> config::Limits {
        config::Limits::for_site_with(self.confirmed.as_ref().map(|c| &c.network))
    }

    /// The network fetched from `peer`, a server or the uplink here, has the
    /// revision `theirs`, too far ahead of this one (`ours`): it counts as
    /// announced, not fetched again while the peer announces the same (see
    /// [`SyncState::ahead`]), and said once.
    fn fetched_ahead(&mut self, peer: SiteId, ours: u64, theirs: u64) -> TakeOver {
        let why = too_far_ahead(ours, theirs);
        let announced = self
            .probes
            .read()
            .ok()
            .and_then(|t| t.get(&peer).and_then(|p| p.announce))
            .map_or(theirs, |a| a.revision);
        if self.sync.ahead.insert(peer, (announced, theirs)).is_none() {
            let label = self.peer_label(peer);
            self.events.emit(
                Level::Warn,
                Some(&label),
                format!("Not using the configuration from \"{label}\": {why}"),
            );
        }
        TakeOver::Failed(why)
    }

    /// Takes over a network from `peer` (fetched, or pushed by a client);
    /// `announced_as` is the version it announced (fetched as newer).
    async fn take_over(
        &mut self,
        id: SiteId,
        mode: FetchMode,
        text: String,
        announced_as: Option<Version>,
    ) -> TakeOver {
        let Some(local) = self.confirmed.as_ref().map(|c| c.local.clone()) else {
            return TakeOver::Failed("this site is not configured".into());
        };
        let peer = self.peer_label(id);
        // A name the text does not have (the view of a client lacks the
        // sites it does not see) is one this site knows.
        let context = self.confirmed.as_ref().map(|c| c.network.clone());
        let parsed = match config::parse_received(&text, context.as_ref(), self.limits()) {
            Ok(p) => p.network,
            Err(e) => {
                let msg = e.to_string();
                if mode == FetchMode::Merge {
                    return self.refuse_client(id, None, msg);
                }
                self.events.emit(
                    Level::Warn,
                    Some(&peer),
                    format!("The configuration from \"{peer}\" is not used: {msg}"),
                );
                self.sync
                    .fetch_backoff
                    .insert(id, Instant::now() + FETCH_BACKOFF);
                return TakeOver::Failed(msg);
            }
        };
        let Some(network) = parsed else {
            if mode == FetchMode::Merge {
                return self.refuse_client(id, None, "it is empty".into());
            }
            // Nothing in it (e.g. only comments): not again every second.
            self.sync
                .fetch_backoff
                .insert(id, Instant::now() + FETCH_BACKOFF);
            return TakeOver::Failed("empty".into());
        };
        let fingerprint = config::fingerprint(&network);
        // As the peer announces it (a merge or an identity claimed here
        // gives the result another one).
        let announced = network.revision;
        // From a server or the uplink, a revision too far ahead of this one
        // counts as announced: not taken, whatever the content (a client's
        // view is held to the same, see `view::merge`).
        if let Some(ours) = self.confirmed.as_ref().map(|c| c.network.revision)
            && matches!(mode, FetchMode::Replace | FetchMode::Resync)
            && !within_step(ours, announced)
        {
            // The refusal of this site's change it tells all the same.
            if mode == FetchMode::Resync
                && let Some(reason) = self.refusal_of_ours(&text)
            {
                self.uplink_refused(&peer, &reason);
            }
            return self.fetched_ahead(id, ours, announced);
        }
        let mut received = Records::parse(&text);
        let mut lineage = None;
        // This site's change (or a part of it) was lost: what it signed may
        // go back.
        let mut lost = false;
        // What this site signed anew to put both networks together.
        let mut signed_here: BTreeSet<Unit> = BTreeSet::new();
        // The client gets another view back than the one it sent.
        let mut other_view = false;
        let sent = (mode == FetchMode::Merge).then(|| network.clone());
        let network = match mode {
            FetchMode::Merge => {
                let Some(own) = self.confirmed.as_ref().map(|c| c.network.clone()) else {
                    return TakeOver::Failed("this site is not configured".into());
                };
                // Changed from an older view than the client gets now: its
                // changes onto the current one.
                let network = match merge3::rebase_view(
                    &self.sync.known,
                    self.sync.client_views.get(&id),
                    &own,
                    id,
                    &network,
                    &ancestry_of(&text),
                ) {
                    Some(m) => {
                        if !m.conflicts.is_empty() {
                            self.events.emit(
                                Level::Warn,
                                Some(&peer),
                                format!(
                                    "Client \"{peer}\" changed an older state of the network; where it changed what was changed here meanwhile, this site's is kept: {}",
                                    some_of(&m.conflicts, ", ")
                                ),
                            );
                        }
                        m.network
                    }
                    None => network,
                };
                let merged = if self.signing.enforced {
                    view::merge_signed(&own, &network, id)
                } else {
                    view::merge(&own, &network, id)
                };
                match merged {
                    Ok(mut merged) => {
                        other_view = merged.count_past(id, &fingerprint, announced);
                        for (_, old, new) in wanderlan_core::rename::renames(&own, &merged.network)
                        {
                            self.events.emit(
                                Level::Info,
                                Some(&new),
                                format!("Site \"{old}\" is now called \"{new}\""),
                            );
                        }
                        merged.network
                    }
                    Err(e) => return self.refuse_client(id, Some(fingerprint), e),
                }
            }
            FetchMode::Resync => {
                let Some(reason) = self.refusal_of_ours(&text) else {
                    // Not refused: the uplink may still take it over. A
                    // change for an uplink with a key is sent again (it may
                    // have forgotten a refusal, e.g. by a restart).
                    self.sync.pushed = None;
                    return TakeOver::Applied;
                };
                self.uplink_refused(&peer, &reason);
                // Nothing of this site: once it is a server, a newer
                // network replaces it as any other (see `concurrent`).
                lineage = Some(Lineage {
                    source: fingerprint.clone(),
                    ancestry: ancestry_of(&text),
                    own: false,
                });
                network
            }
            // Only read for the names (see `fetched`).
            FetchMode::Names => return TakeOver::Applied,
            FetchMode::Replace => {
                // The same content (a higher revision, or fetched for its
                // signatures): only those, and the revision.
                if self
                    .confirmed
                    .as_ref()
                    .is_some_and(|c| config::fingerprint(&c.network) == fingerprint)
                {
                    let revision = network.revision;
                    // Announced with another fingerprint at this revision:
                    // the peer computes it otherwise (another version). The
                    // same content from now on, not fetched every second.
                    if let Some(v) = announced_as
                        && v.revision == revision
                        && v.fingerprint != fingerprint
                    {
                        debug!(
                            "\"{peer}\" announces fingerprint {} for the network this site has; taken as the same",
                            v.fingerprint
                        );
                        self.sync
                            .same_content
                            .insert(id, (fingerprint.clone(), v.fingerprint));
                    }
                    self.signing.fetched_same.retain(|(_, r)| *r >= revision);
                    self.signing.fetched_same.insert((id, revision));
                    self.take_records(id, network.revision, &received, true);
                    return TakeOver::Applied;
                }
                // Fetched because it was announced newer: what came must be.
                // What it announced does not come here: not fetched again
                // for a while, nor waited for (see `waits_for`).
                let ours = self.confirmed.as_ref().map(|c| Version::of(&c.network));
                if ours.is_some_and(|o| !Version::of(&network).is_newer_than(&o)) {
                    debug!("The configuration fetched from \"{peer}\" is not newer; not used");
                    let now = Instant::now();
                    self.sync.fetch_backoff.insert(id, now + FETCH_BACKOFF);
                    if let Some(v) = announced_as {
                        self.sync
                            .rejected
                            .insert_up_to(v.fingerprint, v.revision, now, false);
                    }
                    return TakeOver::Applied;
                }
                // The uplink refused what this site sent: it learns why.
                if self.has_uplink()
                    && let Some(reason) = self.refusal_of_ours(&text)
                {
                    self.uplink_refused(&peer, &reason);
                }
                // What the uplink has now replaces what this site passed on:
                // what it does not have is sent again or kept aside.
                let unsent = self.sync.own_change_up || !self.sync.relayed.is_empty();
                if unsent && self.has_uplink() && self.lost_there(&peer, &network, &received) {
                    return TakeOver::Applied;
                }
                self.sync.relayed.clear();
                self.sync.own_change_up = false;
                self.sync.push_first_since = None;
                // Sites it names by the provisional identity of a claim it
                // has not seen yet keep the identity they claimed.
                let mut network = network;
                if let Some(own) = &self.confirmed
                    && keep_claims(&own.network, &mut network, &received)
                {
                    network.revision = config::next_revision(network.revision);
                }
                let theirs = ancestry_of(&text);
                lineage = Some(Lineage {
                    source: fingerprint.clone(),
                    ancestry: theirs.clone(),
                    own: false,
                });
                // Another server changed it while this site did: both
                // changes, else this site's is kept aside.
                match self.concurrent(id, &network, &theirs, &local, &received) {
                    Ok(None) => network,
                    Ok(Some(Together {
                        left_to: Some(by), ..
                    })) => {
                        self.leave_together(id, by, fingerprint, announced);
                        return TakeOver::Applied;
                    }
                    Ok(Some(Together { merge: m, made, .. })) => {
                        for record in made.iter() {
                            signed_here.insert(record.unit);
                            received.insert(record.clone());
                        }
                        // It is never in effect here, but the next network
                        // of that server may be made from it.
                        self.sync.known.remember(&fingerprint, &network);
                        let ours_fp = self
                            .confirmed
                            .as_ref()
                            .map(|c| config::fingerprint(&c.network))
                            .unwrap_or_default();
                        lineage = Some(Lineage {
                            source: config::fingerprint(&m.network),
                            ancestry: Ancestry::joined(
                                (&fingerprint, &theirs),
                                (&ours_fp, &self.sync.ancestry),
                                m.network.revision,
                            ),
                            own: true,
                        });
                        let mut text = format!(
                            "\"{peer}\" and this site changed the network at the same time; both changes are kept"
                        );
                        if !m.conflicts.is_empty() {
                            lost = true;
                            text.push_str(&format!(
                                "; where both changed the same, \"{peer}\"'s is kept: {}",
                                some_of(&m.conflicts, ", ")
                            ));
                        }
                        if !m.kept_ours.is_empty() {
                            text.push_str(&format!(
                                "; where both changed the same, this site's newer one is kept: {}",
                                some_of(&m.kept_ours, ", ")
                            ));
                        }
                        // Nothing of the change of this site is left (what
                        // is there may be signed anew): kept aside.
                        let left = config::fingerprint(&m.network) != config::fingerprint(&network);
                        if left || self.sync.own(&ours_fp) == Own::Nothing {
                            self.events.emit(Level::Warn, Some(&peer), text);
                        } else {
                            let what = some_of(&m.conflicts, ", ");
                            self.keep_lost(&peer, &format!("both changed the same: {what}"));
                        }
                        m.network
                    }
                    Err(why) => {
                        self.keep_lost(&peer, &why);
                        lost = true;
                        network
                    }
                }
            }
        };
        // The changes of a client that change nothing here: its signatures
        // only, and its revision.
        if mode == FetchMode::Merge
            && self
                .confirmed
                .as_ref()
                .is_some_and(|c| config::fingerprint(&c.network) == config::fingerprint(&network))
        {
            self.sync.refused.remove(&id);
            let revision = self.counts_for_client(id, network.revision);
            self.take_records(id, revision, &received, false);
            // It has something else at the revision here or a higher one
            // (both counted on at the same time): it gets what is here only
            // with one above that.
            let ours = self.confirmed.as_ref().map(|c| c.network.revision);
            if other_view && ours.is_some_and(|ours| ours < revision) {
                self.adopt_revision(id, revision);
            }
            if let Some(sent) = sent {
                self.sync.took_view(id, sent, &network);
                if let Some(cfg) = &self.confirmed {
                    self.keep_views(&cfg.network);
                }
            }
            return TakeOver::Applied;
        }
        // Every change signed by a site that may make it (stage 2: else
        // refused). From the uplink, what this site and the sites below it
        // signed may go back: the uplink has the last word on what it knows.
        // A newer network that replaces this site's change sets back only
        // what that change changed.
        let from_uplink = self
            .confirmed
            .as_ref()
            .and_then(Config::self_site)
            .and_then(|s| s.uplink)
            == Some(id);
        let takeback = if mode == FetchMode::Resync || from_uplink {
            Takeback::All
        } else if lost {
            Takeback::Changed
        } else {
            Takeback::None
        };
        let incoming =
            match self.check_signed(id, &network, &received, takeback, mode == FetchMode::Merge) {
                Ok(mut incoming) => {
                    // (Also of parts that are as they were here.)
                    if let Some(checked) = &mut incoming.checked {
                        checked.extend(signed_here);
                    }
                    incoming
                }
                Err(why) if mode == FetchMode::Merge => {
                    return self.refuse_client(id, Some(fingerprint), why);
                }
                Err(why) => {
                    let now = Instant::now();
                    let news = self.refused_for_signatures(fingerprint.clone());
                    // A server here that another one made a client has only
                    // its view. It may be the client of this site, which
                    // does not know yet: then it sends the same as that.
                    // (Not one this site made a server since: that hears
                    // that it is refused, and asks for its new network.)
                    let role = Unit::Site(id);
                    let view = network.site(id).is_some_and(|s| s.uplink.is_some())
                        && received.seq(&role) > self.signing.records.seq(&role);
                    if view {
                        self.sync.fetch_backoff.insert(id, now + LEFT_PAUSE);
                    } else {
                        self.sync
                            .rejected
                            .insert_up_to(fingerprint, announced, now, true);
                    }
                    let text = format!("Not using the configuration from \"{peer}\": {why}");
                    if view && !news {
                        debug!("{text}");
                    } else {
                        self.events.emit(Level::Warn, Some(&peer), text);
                    }
                    return TakeOver::Failed(why);
                }
            };
        let previous = self.confirmed.as_ref().map(|c| c.network.clone());
        // This site's own name back: its change was refused (Resync), or the
        // uplink's newer network does not have the rename yet.
        let me = self.confirmed.as_ref().map(Config::self_id);
        let taken_back = mode == FetchMode::Resync
            || self.sync.renamed_from.as_deref().is_some_and(|old| {
                me.and_then(|me| network.site(me))
                    .is_some_and(|s| s.name == old)
            });
        match sync::accept(
            network,
            &local,
            previous.as_ref(),
            taken_back,
            self.own_id(),
        ) {
            Err(e) if mode == FetchMode::Merge => {
                self.refuse_client(id, Some(fingerprint), e.to_string())
            }
            Err(e) => {
                self.sync.rejected.insert(fingerprint, Instant::now(), true);
                self.events.emit(
                    Level::Warn,
                    Some(&peer),
                    format!("Not using the configuration from \"{peer}\": {e}"),
                );
                TakeOver::Failed(e.to_string())
            }
            Ok(cfg) => {
                if mode == FetchMode::Merge {
                    self.sync.refused.remove(&id);
                }
                let source = ChangeSource::Sync { peer: peer.clone() };
                self.sync.next_lineage = lineage;
                self.signing.incoming = Some(incoming);
                let revision = announced;
                let result = self.apply(cfg, source, Some(id), None, None, None).await;
                // What was announced is rejected too on a rollback (an
                // identity claimed here makes the result differ from it).
                if result.is_ok()
                    && let Some(p) = &mut self.pending
                {
                    p.announced = Some(fingerprint.clone());
                    p.sent = sent;
                }
                // A client's change this site passes on to its own uplink.
                let has_uplink = self
                    .confirmed
                    .as_ref()
                    .and_then(|c| c.self_site())
                    .is_some_and(|s| s.uplink.is_some());
                if result.is_ok() && mode == FetchMode::Merge && has_uplink {
                    self.sync.relayed.insert(id, fingerprint.clone());
                }
                if let Err(e) = result {
                    // Possibly transient (e.g. a busy kernel): again later,
                    // the same one less and less often (every try changes
                    // the box and takes it back).
                    let failed = self.sync.sync_failed.entry(id).or_insert(SyncFailed {
                        revision,
                        why: String::new(),
                        failures: 0,
                    });
                    if failed.revision != revision {
                        failed.revision = revision;
                        failed.failures = 0;
                    }
                    let news = failed.failures == 0 || failed.why != e.message;
                    failed.why.clone_from(&e.message);
                    failed.failures = failed.failures.saturating_add(1);
                    let pause = failed.pause();
                    self.sync.fetch_backoff.insert(id, Instant::now() + pause);
                    let text = format!(
                        "Cannot apply the configuration from \"{peer}\" (revision {revision}): {}; again in {} s",
                        e.message,
                        pause.as_secs()
                    );
                    if news {
                        self.events.emit(Level::Warn, Some(&peer), text);
                    } else {
                        debug!("{text}");
                    }
                    return TakeOver::Failed(e.message);
                }
                self.sync.sync_failed.remove(&id);
                TakeOver::Applied
            }
        }
    }
}

/// True if a site at revision `ours` takes the revision `theirs` of a peer:
/// one that `network.toml` can hold, at most [`config::MAX_REVISION_STEP`]
/// above its own (a jump far ahead would leave the sync only the
/// fingerprint to tell networks apart).
fn within_step(ours: u64, theirs: u64) -> bool {
    theirs <= config::MAX_REVISION && theirs <= ours.saturating_add(config::MAX_REVISION_STEP)
}

/// Why the revision `theirs` of a peer is not taken at a site at `ours`
/// (see [`within_step`]), and how to go on.
fn too_far_ahead(ours: u64, theirs: u64) -> String {
    format!(
        "its revision {theirs} is more than {} above the one here ({ours}) and is not taken; reset the site whose revision is wrong (`wanderlan reset`) and let it join again",
        config::MAX_REVISION_STEP
    )
}

/// Whether a site with `ours` fetches `theirs`, announced by a server or
/// its uplink (`kind`), by the rules of `maybe_sync`: newer (from the
/// uplink a higher revision: this site sends it its own changes), within
/// the revisions it takes, not rejected here and not one that could not be
/// applied here for long. Else why not. One that failed here (`failed`) is
/// tried again after a pause: it is fetched until it failed
/// [`FAILURES_LASTING`] times in a row (the failure lasts).
fn fetches(
    kind: TunnelKind,
    ours: &Version,
    theirs: &Version,
    rejected: &BTreeMap<String, u64>,
    failed: Option<&SyncFailed>,
) -> Result<(), String> {
    let revision = theirs.revision;
    if let Some(failed) = failed.filter(|f| {
        f.revision == revision
            && theirs.fingerprint != ours.fingerprint
            && f.failures >= FAILURES_LASTING
    }) {
        return Err(format!(
            "its network (revision {revision}) cannot be applied here: {}",
            failed.why
        ));
    }
    if rejects(rejected, theirs) {
        return Err(format!(
            "its network (revision {revision}) was rolled back or refused here"
        ));
    }
    let newer = match kind {
        TunnelKind::Uplink => revision > ours.revision,
        TunnelKind::Server | TunnelKind::Client => theirs.is_newer_than(ours),
    };
    if !newer || !within_step(ours.revision, revision) {
        return Err(format!(
            "its network (revision {revision}) does not replace the one here (revision {})",
            ours.revision
        ));
    }
    Ok(())
}

/// [`fetches`] for a server or the uplink here that pushed its network
/// (`text`; it takes this site for its server): that network or the one it
/// announced (`announced`), whichever is newer. Its last announce may be
/// from before the change it pushes (it made itself a client of this site
/// a moment ago, its next probe says so). One that announced nothing yet
/// and pushed nothing readable may still be fetched from.
fn fetches_pushed(
    kind: TunnelKind,
    ours: &Version,
    text: &str,
    limits: config::Limits,
    announced: Option<Version>,
    rejected: &BTreeMap<String, u64>,
    failed: Option<&SyncFailed>,
) -> Result<(), String> {
    let pushed = config::parse_received(text, None, limits)
        .ok()
        .and_then(|p| p.network)
        .map(|n| Version::of(&n));
    match pushed.into_iter().chain(announced).max() {
        Some(theirs) => fetches(kind, ours, &theirs, rejected, failed),
        None => Ok(()),
    }
}

/// How long the uplink has answered busy to the push of the same network
/// (its fingerprint, since when, the last such answer, and whether this
/// site warned).
#[derive(Debug, Default)]
pub(super) struct BusyPush(Option<(String, Instant, Instant, bool)>);

impl BusyPush {
    /// The longest time between two busy answers to pushes in a row: the
    /// pause before the next push and the longest exchange (an uplink
    /// whose controller is stuck answers busy only after
    /// `sync_net::JOIN_TIMEOUT`).
    const GAP: Duration = PUSH_RETRY.saturating_add(sync_net::EXCHANGE_TIMEOUT);

    /// Another busy answer to the push of `pushed` at `now`: true once
    /// (a warning) when they have lasted [`BUSY_WARN_AFTER`]. After a
    /// longer gap since the last one than [`Self::GAP`] (no answer, or
    /// nothing pushed) they count anew.
    fn busy(&mut self, pushed: Option<String>, now: Instant) -> bool {
        if let (Some((fingerprint, since, last, warned)), Some(pushed)) = (&mut self.0, &pushed)
            && fingerprint == pushed
            && now.duration_since(*last) <= Self::GAP
        {
            *last = now;
            let warn = !*warned && now.duration_since(*since) >= BUSY_WARN_AFTER;
            *warned |= warn;
            return warn;
        }
        self.0 = pushed.map(|fp| (fp, now, now, false));
        false
    }
}

/// Gives the sites of `network` that it names by a provisional identity
/// the identity they claimed in `old` (the same name and address): the
/// peer has not seen the claim yet, and nobody takes an identity away. Not
/// a site whose removal `received` signs (it was added anew by hand).
/// Returns true if it changed `network`.
fn keep_claims(old: &Network, network: &mut Network, received: &Records) -> bool {
    let mut changed = false;
    for (from, to) in wanderlan_core::rename::rekeys(old, network) {
        let removed = received
            .get(&wanderlan_core::signed::Unit::Site(from))
            .is_some_and(|r| r.verifies(network));
        if old.site(from).is_some_and(config::Site::has_identity)
            && to.is_provisional()
            && network.site(from).is_none()
            && !removed
        {
            network.rekey(to, from);
            changed = true;
        }
    }
    changed
}

/// [`sync_net::fetch_trusting`] from `peer` at `target`: the identity
/// that answered with its network, only if that gives the site this
/// identity (see [`trusted`]).
async fn fetch_trusting(
    target: SocketAddr,
    local: Option<IpAddr>,
    me: &Identity,
    peer: SiteId,
    ours: &Network,
) -> anyhow::Result<(SiteId, String)> {
    let (server, text) = sync_net::fetch_trusting(target, local, me).await?;
    // Its own network has it at its address in ours, not at the one this
    // box may reach it at (`local.toml`).
    let at = ours.site(peer).map_or(target.ip(), |s| s.address);
    trusted(ours, peer, server, at, &text)?;
    Ok((server, text))
}

/// Whether the network `text`, fetched from `peer` (a site whose identity
/// this site does not know yet), may be taken: the box that answered at the
/// address of that site (`at`) proved the key of `server`, and the network
/// must give that site exactly this identity (its entry, or the one that
/// claims it, see [`wanderlan_core::rename::rekeys`]), or have an entry
/// with this identity at that address (the site renamed meanwhile). Else
/// this site would take an identity for it that no box proved, or none. A
/// text that cannot be read is left to the takeover, which takes nothing of
/// it.
fn trusted(
    ours: &Network,
    peer: SiteId,
    server: SiteId,
    at: IpAddr,
    text: &str,
) -> anyhow::Result<()> {
    let limits = config::Limits::for_site_with(Some(ours));
    let Ok(Some(theirs)) = config::parse_received(text, Some(ours), limits).map(|p| p.network)
    else {
        return Ok(());
    };
    let entry = if theirs.site(peer).is_some() {
        Some(peer)
    } else {
        wanderlan_core::rename::rekeys(ours, &theirs)
            .into_iter()
            .find_map(|(from, to)| (from == peer).then_some(to))
    };
    let proved = server.fingerprint();
    match entry {
        Some(id) if id == server => Ok(()),
        None if theirs
            .site(server)
            .is_some_and(|s| s.addresses().any(|a| a == at)) =>
        {
            Ok(())
        }
        Some(id) if id.is_provisional() => anyhow::bail!(
            "the box there answers as identity {proved}, but its network gives that site no identity of its own; not used"
        ),
        Some(id) => anyhow::bail!(
            "the box there answers as identity {proved}, but its network gives that site identity {}; not used",
            id.fingerprint()
        ),
        None => anyhow::bail!(
            "the box there answers as identity {proved}, but its network has no entry of that site with it at {at}; not used"
        ),
    }
}

#[cfg(test)]
mod announce_tests;

#[cfg(test)]
mod join_tests;
#[cfg(test)]
mod lost_tests;

#[cfg(test)]
mod signed_tests;

#[cfg(test)]
mod together_tests;

#[cfg(test)]
mod tests {
    use super::*;

    /// What a network was made from and that it holds an unsent change
    /// outlast a start, with that network only.
    #[test]
    fn what_is_kept_of_the_sync_is_read_back() {
        let (fp, other) = ("ab".repeat(32), "cd".repeat(32));
        for (own, unsent, taken_up) in [
            (Own::Nothing, false, false),
            (Own::Shared, false, false),
            (Own::Unshared, false, false),
            (Own::Shared, true, false),
            (Own::Unshared, true, false),
            (Own::Unshared, true, true),
        ] {
            for ancestry in [Ancestry::default(), Ancestry::new(3).child(&other, 4)] {
                let kept = Kept {
                    ancestry,
                    own,
                    unsent,
                    taken_up,
                };
                let text = kept.render(&fp);
                assert_eq!(Kept::parse(&text, &fp), kept, "{text}");
                assert_eq!(Kept::parse(&text, &other), Kept::default());
            }
        }
        // As an older version kept it.
        let older = Kept::parse(&format!("{fp} @4 {other}:3\n"), &fp);
        assert_eq!(older.ancestry, Ancestry::new(3).child(&other, 4));
        assert_eq!((older.own, older.unsent), (Own::Nothing, false));
        // Nor whether another site had it: not known, so not that none has.
        let older = Kept::parse(&format!("{fp} @4 {other}:3 own unsent\n"), &fp);
        assert_eq!((older.own, older.unsent), (Own::Shared, true));
        // Nor whether the uplink took it: sent (again).
        assert!(!older.taken_up);
    }

    /// A change made here is only here until a peer has exactly the network
    /// that holds it; the next one is so anew.
    #[test]
    fn a_change_made_here_is_unshared_until_a_peer_has_it() {
        let (fp, other) = ("ab".repeat(32), "cd".repeat(32));
        let mut sync = SyncState::new(Instant::now());
        assert_eq!(sync.own(&fp), Own::Nothing);
        sync.set_own(&fp, Own::Unshared);
        assert_eq!(sync.own(&fp), Own::Unshared);
        assert_eq!(sync.own(&other), Own::Nothing);
        // The network before it, or the view of a client.
        assert!(!sync.shared(&other));
        assert_eq!(sync.own(&fp), Own::Unshared);
        assert!(sync.shared(&fp));
        assert!(!sync.shared(&fp), "said once");
        assert_eq!(sync.own(&fp), Own::Shared);
        // Another change, also one back to the same content.
        sync.set_own(&other, Own::Unshared);
        assert_eq!(sync.own(&other), Own::Unshared);
        sync.set_own(&fp, Own::Unshared);
        assert_eq!(sync.own(&fp), Own::Unshared);
        // Another site's network.
        sync.set_own(&other, Own::Nothing);
        assert!(!sync.shared(&fp));
        assert_eq!(sync.own(&fp), Own::Nothing);
    }

    #[test]
    fn a_network_fetched_trusting_must_give_the_site_the_identity_that_answered() {
        let text = "[network]\nvlans = \"10\"\nrevision = 3\n\n[site.a]\naddress = \"10.0.0.1\"\n\n[site.b]\naddress = \"10.0.0.2\"\nserver = \"a\"\n";
        let ours = config::parse_network(text).unwrap().network.unwrap();
        // b knows a only by its name.
        let a = SiteId::provisional("a");
        let proved = Identity::from_secret([1; 32]).id();
        let other = Identity::from_secret([2; 32]).id();
        let fetched = |id: Option<SiteId>| {
            let mut theirs = ours.clone();
            if let Some(id) = id {
                theirs.rekey(a, id);
            }
            theirs.revision += 1;
            render_network(&theirs)
        };
        // Fetched from the address of a.
        let at: IpAddr = "10.0.0.1".parse().unwrap();
        // a claimed the identity that answered: taken.
        trusted(&ours, a, proved, at, &fetched(Some(proved))).unwrap();
        // Another one, or none of its own: not taken.
        let err = trusted(&ours, a, proved, at, &fetched(Some(other))).unwrap_err();
        assert!(err.to_string().contains(&other.fingerprint()), "{err:#}");
        let err = trusted(&ours, a, proved, at, &fetched(None)).unwrap_err();
        assert!(
            err.to_string().contains("no identity of its own"),
            "{err:#}"
        );
        // a renamed meanwhile, with the identity that answered at its
        // address: taken.
        let mut renamed = ours.clone();
        renamed.rekey(a, proved);
        if let Some(site) = renamed.site_mut(proved) {
            site.name = "a2".into();
        }
        renamed.revision += 1;
        trusted(&ours, a, proved, at, &render_network(&renamed)).unwrap();
        // That identity at another address: not taken.
        if let Some(site) = renamed.site_mut(proved) {
            site.address = "10.0.0.9".parse().unwrap();
        }
        let err = trusted(&ours, a, proved, at, &render_network(&renamed)).unwrap_err();
        assert!(err.to_string().contains("no entry"), "{err:#}");
        // Nor without an entry of a.
        let gone = "[network]\nvlans = \"10\"\nrevision = 4\n\n[site.b]\naddress = \"10.0.0.2\"\n";
        let err = trusted(&ours, a, proved, at, gone).unwrap_err();
        assert!(err.to_string().contains("no entry"), "{err:#}");
    }

    #[test]
    fn files_edited_by_hand_give_a_site_added_by_hand_no_key() {
        let text = "[network]\nvlans = \"10\"\nrevision = 3\n\n[site.a]\naddress = \"10.0.0.1\"\n\n[site.b]\naddress = \"10.0.0.2\"\nserver = \"a\"\n";
        let old = config::parse_network(text).unwrap().network.unwrap();
        let (a, b) = (SiteId::provisional("a"), SiteId::provisional("b"));
        let mine = Identity::from_secret([1; 32]).id();
        let key = Identity::from_secret([2; 32]).id();
        let mut new = old.clone();
        new.rekey(a, mine);
        new.rekey(b, key);
        let mut local = config::Local::default();
        // This box claims its own; the key written for b is not taken.
        let undone = super::super::unconfirmed_keys(&old, &mut new, &mut local, Some(mine));
        assert_eq!(undone, vec![("b".to_string(), key)]);
        assert!(new.site(mine).is_some());
        assert!(new.site(b).is_some() && new.site(key).is_none());
    }

    /// A server here that pushes is a client of this site in its network:
    /// busy (it sends it again) only while this site fetches that network,
    /// else refused (it would send it forever).
    #[test]
    fn a_server_that_pushes_waits_only_for_a_network_fetched_here() {
        let version = |revision, fingerprint: &str| Version {
            revision,
            fingerprint: fingerprint.into(),
        };
        let ours = version(5, "bb");
        let none = BTreeMap::new();
        // Newer: fetched.
        fetches(TunnelKind::Server, &ours, &version(6, "aa"), &none, None).unwrap();
        fetches(TunnelKind::Server, &ours, &version(5, "cc"), &none, None).unwrap();
        fetches(TunnelKind::Uplink, &ours, &version(6, "aa"), &none, None).unwrap();
        // Rejected here (for its signatures, at revision 5): refused, with
        // the reason; the same content later is another network.
        let rejected: BTreeMap<String, u64> = [("cc".to_string(), 5)].into();
        let err = fetches(
            TunnelKind::Server,
            &ours,
            &version(5, "cc"),
            &rejected,
            None,
        )
        .unwrap_err();
        assert!(err.contains("rolled back or refused here"), "{err}");
        fetches(
            TunnelKind::Server,
            &ours,
            &version(6, "cc"),
            &rejected,
            None,
        )
        .unwrap();
        // One that could not be applied here: tried again after a pause,
        // refused from the third failure in a row on (the failure lasts).
        let mut failed = SyncFailed {
            revision: 6,
            why: "no such trunk".into(),
            failures: 1,
        };
        let theirs = version(6, "aa");
        for failures in [1, 2] {
            failed.failures = failures;
            fetches(TunnelKind::Server, &ours, &theirs, &none, Some(&failed)).unwrap();
        }
        failed.failures = 3;
        let err = fetches(TunnelKind::Server, &ours, &theirs, &none, Some(&failed)).unwrap_err();
        assert!(err.contains("no such trunk"), "{err}");
        // Not newer: the same revision with the smaller fingerprint, or
        // the same revision from the uplink (this site sends its own).
        for (kind, theirs) in [
            (TunnelKind::Server, version(5, "aa")),
            (TunnelKind::Server, version(4, "cc")),
            (TunnelKind::Uplink, version(5, "cc")),
        ] {
            let err = fetches(kind, &ours, &theirs, &none, None).unwrap_err();
            assert!(err.contains("does not replace"), "{err}");
        }
    }

    /// A server here that made itself a client of this site pushes before
    /// its next probe announces that network: what it pushed counts.
    #[test]
    fn a_server_that_pushes_is_judged_by_the_network_it_pushed() {
        // Each revision with another content (the fingerprint leaves the
        // revision out).
        let text = |revision: u64| {
            format!(
                "[network]\nvlans = \"{revision}\"\nrevision = {revision}\n\n[site.a]\naddress = \"10.0.0.1\"\n\n[site.b]\naddress = \"10.0.0.2\"\nserver = \"a\"\n"
            )
        };
        let version = |revision| {
            Version::of(
                &config::parse_network(&text(revision))
                    .unwrap()
                    .network
                    .unwrap(),
            )
        };
        let ours = version(5);
        assert_ne!(version(6).fingerprint, ours.fingerprint);
        let none = BTreeMap::new();
        let judged = |pushed, announced: &Version, failed: Option<&SyncFailed>| {
            fetches_pushed(
                TunnelKind::Server,
                &ours,
                &text(pushed),
                config::Limits::for_site_with(None),
                Some(announced.clone()),
                &none,
                failed,
            )
        };
        // It still announces the network both had: the newer one it
        // pushed is fetched here (busy, it sends it again).
        judged(6, &ours, None).unwrap();
        // One this site does not take: refused.
        let err = judged(4, &ours, None).unwrap_err();
        assert!(err.contains("does not replace"), "{err}");
        // It announces a newer one since: that one.
        judged(4, &version(7), None).unwrap();
        // The one it pushed cannot be applied here (the failure lasts),
        // while it still announces the old one: refused for the pushed
        // one alone.
        let failed = SyncFailed {
            revision: 6,
            why: "no such trunk".into(),
            failures: FAILURES_LASTING,
        };
        let err = judged(6, &ours, Some(&failed)).unwrap_err();
        assert!(err.contains("no such trunk"), "{err}");
    }

    #[test]
    fn a_push_answered_busy_for_long_is_warned_about_once() {
        let start = Instant::now();
        let mut busy = BusyPush::default();
        // Busy answers to the push of `fp` from `from` on, one every
        // `every`, for `long`: the times it warned.
        let mut answers = |fp: &str, from: Duration, every: Duration, long: Duration| {
            let mut warned = Vec::new();
            let mut at = from;
            while at <= from + long {
                if busy.busy(Some(fp.into()), start + at) {
                    warned.push(at - from);
                }
                at += every;
            }
            warned
        };
        let (minute, retry) = (BUSY_WARN_AFTER, PUSH_RETRY);
        assert_eq!(answers("aa", Duration::ZERO, retry, minute * 3), [minute]);
        // Another change: counted anew.
        assert_eq!(answers("bb", minute * 4, retry, minute * 3), [minute]);
        // The same change after a gap (no answer for a while): counted
        // anew, and warned again.
        assert_eq!(answers("bb", minute * 9, retry, minute * 3), [minute]);
        // An uplink whose controller is stuck answers busy after 30 s,
        // pushed again 5 s later: warned after a minute all the same.
        let every = Duration::from_secs(36);
        assert_eq!(answers("cc", minute * 14, every, minute * 3), [every * 2]);
    }

    #[test]
    fn a_rejected_configuration_gets_another_chance_later() {
        let start = Instant::now();
        let mut rejected = Rejected::default();
        rejected.insert("aa".into(), start, false);
        assert!(rejected.active(start).contains_key("aa"));
        assert!(rejected.active(start + REJECT_TTL / 2).contains_key("aa"));
        assert!(rejected.active(start + REJECT_TTL).is_empty());
        // Expired entries are dropped when the next one is added.
        rejected.insert("bb".into(), start + REJECT_TTL * 2, true);
        assert_eq!(rejected.0.len(), 1);
        // One that did not fit gets its chance with a change made here.
        rejected.insert("cc".into(), start + REJECT_TTL * 2, false);
        rejected.retry();
        assert_eq!(rejected.active(start + REJECT_TTL * 2).len(), 1);
    }
}
