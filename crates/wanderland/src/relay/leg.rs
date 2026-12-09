//! The legs of the relay: MPTCP connections between the inner addresses
//! of two boxes, opened to [`relay::PORT_FIRST`] over lane 0; the kernel
//! adds a subflow on every other lane ([`super::setup`]).
//!
//! - The listener at the box's inner address takes the relay's peers only
//!   (others: a reset). The first header of a leg is a hello in the
//!   network of the two ([`relay::network_id`]), answered ([`hello`]) with
//!   OK where this box serves the peer's splits now (its splits run, the
//!   peer's tunnel has the relay's blocks in the kernel:
//!   [`relay::attached`]), with [`Status::Busy`] where it runs them but
//!   the tunnel's blocks are not in place yet, else with
//!   [`Status::Policy`]. A leg answered with OK then waits for a split
//!   (and is reset when this box stops serving the peer); or a split at
//!   once (a leg dialed for it). A split goes to the splits
//!   ([`super::split::Splitter::begin_b`]).
//! - The pool keeps [`super::Settings::pool`] warm legs to every peer,
//!   each opened with a hello the peer answered with OK; one that ends
//!   (the keepalive finds a dead peer, the peer stopped serving) is dialed
//!   anew. A peer that answered with OK or busy relays ([`Legs::capable`]:
//!   its tunnel gets the relay's blocks here, so that it can serve this
//!   box's splits); a busy one is asked again after [`NOT_YET`]. A peer that
//!   does not answer (an older box, the relay off there) or refuses is
//!   tried again after a backoff of [`BACKOFF_MIN`] up to [`BACKOFF_MAX`]:
//!   nothing is relayed to it. A peer with a warm leg that has its
//!   subflows is ready for [`READY_HOLD`].
//! - A warm leg has its subflows where it has exactly one established
//!   subflow on every lane of the tunnel and none on a lane port beyond
//!   them (whose route ends in `unreachable`: it would stall), lane `L`
//!   being port [`relay::PORTS`]`[L]` at either end (the peer's where this
//!   box is the lane client, its own where it is the lane server), as
//!   `MPTCP_FULL_INFO` lists them on the leg's own socket
//!   ([`sock::subflows`]), looked at every tick and again when a split
//!   takes one ([`judge`]). A split takes such a leg; else it looks again
//!   for up to [`TAKE_PATIENCE`] at one whose joins may still come
//!   (younger than [`SETTLE`]); else the fallback below; else the young
//!   one ([`pick`]).
//! - A leg that lacks a lane [`SETTLE`] after its hello mostly lacks it
//!   for long: the lane client's kernel dropped an announcement of the
//!   peer's (`MPTcpExtAddAddrDrop`), and its path manager joins it only
//!   when the announcer sends it again, `net.mptcp.add_addr_timeout`
//!   later (120 s by default); or a lane's subflow ended. Such a leg is
//!   closed (a fast close, as every leg that goes) and dialed anew: at
//!   once after the first tick that found one, after [`BACKOFF_MIN`] up to
//!   [`BACKOFF_MAX`] after more in a row ([`replace_wait`]). From the
//!   [`LACKING_TOLD`]th tick in a row on, the pool is degraded: it keeps
//!   the leg that has the most lanes (and none twice) as its fallback,
//!   which splits take only where no leg has every lane and which keeps
//!   the peer ready, and dials on at the backoff; the first leg with every
//!   lane (the fallback too, once its join came) ends it ([`plan`]). A leg
//!   dialed for another count of lanes goes at once, uncounted. The status
//!   counts the legs closed so, the ticks in a row, the next dial, and a
//!   degraded pool's missing lanes. Where the kernel does not list the
//!   subflows, a leg counts as having them after [`SETTLE`]. Only the legs
//!   this box dialed are judged: they are the only ones it takes (those the
//!   peer dialed wait for the peer's splits; the peer judges them).
//! - Nothing listens or dials before the guards are in place
//!   ([`super::setup`]).

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout};
use tracing::{debug, info, warn};
use wanderlan_core::relay::{
    self, HEADER_LEN, Header, Kind, PORT_FIRST, REPLY_LEN, Reply, Status, network_id,
};

use super::split::Splitter;
use super::{NetInput, Settings, sock};

/// How long a header (and its reply) may take.
pub const HEADER_WAIT: Duration = Duration::from_secs(5);
/// How long a leg may take to connect.
pub const CONNECT_WAIT: Duration = Duration::from_secs(5);
/// The first and the longest wait before a peer is dialed again.
pub const BACKOFF_MIN: Duration = Duration::from_secs(5);
pub const BACKOFF_MAX: Duration = Duration::from_secs(60);
/// How long a peer stays ready after the tick saw a warm leg to it.
pub const READY_HOLD: Duration = Duration::from_secs(3);
/// How soon a peer that answered busy is asked again.
pub const NOT_YET: Duration = Duration::from_secs(1);
/// How long after its hello a warm leg may take for its joins (they come
/// within a round trip or two): one that lacks a lane then is closed and
/// dialed anew, or kept as the fallback of a degraded pool (where the
/// kernel does not list its subflows, it counts as having them then).
pub const SETTLE: Duration = Duration::from_secs(3);
/// The ticks in a row that found a leg lacking a lane from which on the
/// pool is degraded: it keeps the best such leg as its fallback (and the
/// log says so at info, once until a leg has every lane).
const LACKING_TOLD: u32 = 3;
/// How long a split looks again at a warm leg whose joins may still come
/// where no leg has every lane, and how often.
pub const TAKE_PATIENCE: Duration = Duration::from_millis(250);
const TAKE_LOOK: Duration = Duration::from_millis(25);
/// How often a leg waiting for a split checks that this box still serves
/// its peer.
const SERVE_CHECK: Duration = Duration::from_secs(1);

/// A warm leg: an MPTCP connection to `peer` whose hello it answered.
#[derive(Debug)]
pub struct Leg {
    pub stream: TcpStream,
    pub peer: Ipv4Addr,
    /// Since when it stands (its hello was answered with OK).
    pub since: Instant,
    /// It had its subflows at the last tick ([`Joins::Complete`], or
    /// [`Joins::Unknown`]).
    pub settled: bool,
    /// The lanes of the tunnel when it was dialed (its routes and joins
    /// are theirs).
    lanes: u8,
}

/// The legs of a run.
#[derive(Debug)]
pub struct Legs {
    state: Arc<Mutex<State>>,
    /// Ends every task of the legs of a claim (the listener's, the dials,
    /// the accepted legs) when it changes.
    epoch: watch::Sender<u64>,
}

#[derive(Debug, Default)]
struct State {
    /// The inner address the legs are at.
    own: Option<Ipv4Addr>,
    /// The listener's task.
    listener: Option<JoinHandle<()>>,
    /// Why the listener is not there (logged once).
    listener_told: Option<String>,
    /// The peers the listener takes.
    allowed: BTreeSet<Ipv4Addr>,
    /// The pools by peer.
    pools: BTreeMap<Ipv4Addr, Pool>,
    /// The legs accepted from each peer that wait for a split.
    waiting: BTreeMap<Ipv4Addr, usize>,
    /// The warm legs to each peer closed since the start because they
    /// lacked a lane (for the status).
    replaced: BTreeMap<Ipv4Addr, u64>,
    /// The splits, where they run.
    splitter: Option<Weak<Splitter>>,
}

#[derive(Debug)]
struct Pool {
    legs: Vec<Leg>,
    /// The lanes of the tunnel (lane 0 included), as the last tick had
    /// them.
    lanes: u8,
    /// The ticks in a row that found a leg lacking a lane (until one has
    /// every lane), and whether the log said the pool is degraded.
    lacking: u32,
    told_lacking: bool,
    /// The fallback of a degraded pool: the leg that lacks the fewest
    /// lanes, with its subflows per lane ([`plan`]). Not one of `legs`.
    fallback: Option<(Leg, Vec<usize>)>,
    /// Dials under way.
    dialing: usize,
    /// The wait after a failed dial, and when the next may start.
    backoff: Duration,
    next_dial: Instant,
    /// When the next may start after legs that lacked a lane
    /// ([`replace_wait`]; a dial that succeeds does not end it).
    replace_after: Instant,
    ready_until: Option<Instant>,
    /// The last failure (logged once until a dial succeeds).
    failed: Option<String>,
    /// The log said it is ready.
    told_ready: bool,
    /// The peer answered a hello with OK or busy: it relays.
    capable: bool,
}

impl Pool {
    fn new(now: Instant, lanes: u8) -> Self {
        Self {
            legs: Vec::new(),
            lanes,
            lacking: 0,
            told_lacking: false,
            fallback: None,
            dialing: 0,
            backoff: BACKOFF_MIN,
            next_dial: now,
            replace_after: now,
            ready_until: None,
            failed: None,
            told_ready: false,
            capable: false,
        }
    }

    /// Every leg of the pool closed, its fallback too.
    fn abort_all(&self) {
        for l in self
            .legs
            .iter()
            .chain(self.fallback.as_ref().map(|(l, _)| l))
        {
            sock::abort(&l.stream);
        }
    }

    /// A split may take a leg (one with its subflows, or the fallback).
    fn usable(&self) -> bool {
        self.fallback.is_some() || self.legs.iter().any(|l| l.settled)
    }

    /// Degraded: splits take only the fallback, which lacks these lanes.
    fn degraded(&self) -> Option<String> {
        if self.legs.iter().any(|l| l.settled) {
            return None;
        }
        self.fallback.as_ref().map(|(_, c)| lacks(c, self.lanes))
    }

    /// A look at the subflows of the warm legs to `peer` and of the
    /// fallback ([`judge`]), and what becomes of each ([`plan`]). How many
    /// went because they lacked a lane.
    fn check(&mut self, peer: Ipv4Addr, now: Instant) -> u32 {
        let lanes = self.lanes;
        // (Those that ended go first; the fallback, where it stands, last.)
        let mut legs = std::mem::take(&mut self.legs);
        legs.retain(|l| sock::alive(&l.stream));
        let fallback = self
            .fallback
            .take()
            .map(|(l, _)| l)
            .filter(|l| sock::alive(&l.stream));
        let had_fallback = fallback.is_some();
        legs.extend(fallback);
        let last = legs.len().saturating_sub(1);
        let seen: Vec<Seen> = legs
            .iter()
            .enumerate()
            .map(|(i, l)| Seen {
                lanes: l.lanes,
                found: judge(
                    sock::subflows(&l.stream).as_deref(),
                    lanes,
                    now.saturating_duration_since(l.since),
                ),
                settled: l.settled,
                fallback: had_fallback && i == last,
            })
            .collect();
        let plan = plan(&seen, lanes, self.lacking);
        if plan.completed {
            // (The wait was for legs lacking a lane.)
            self.replace_after = now;
        }
        if plan.counted {
            self.replace_after = self.replace_after.max(now + replace_wait(plan.lacking));
        }
        let wait = self.replace_after.saturating_duration_since(now);
        let anew = if wait.is_zero() {
            "dialed anew".to_string()
        } else {
            format!("dialed anew in {} s", wait.as_secs())
        };
        if plan.completed && self.told_lacking {
            info!(
                "Lane relay: a warm leg to {peer} has one subflow on every lane again: the pool is degraded no more"
            );
            self.told_lacking = false;
        }
        let mut gone = 0;
        for ((mut l, s), fate) in legs.into_iter().zip(seen).zip(&plan.fates) {
            let age = now.saturating_duration_since(l.since).as_secs_f64();
            let counts = match s.found {
                Joins::Lacking(c) => c,
                _ => Vec::new(),
            };
            match fate {
                Fate::Stays { settled } => {
                    l.settled = *settled;
                    self.legs.push(l);
                }
                Fate::Fallback => {
                    if !s.fallback {
                        debug!(
                            "Lane relay: a warm leg to {peer} does not have one subflow on every lane {age:.1} s after its hello ({}): the fallback of the splits until one has",
                            lacks(&counts, lanes)
                        );
                    }
                    self.fallback = Some((l, counts));
                }
                Fate::Lacks => {
                    sock::abort(&l.stream);
                    gone += 1;
                    debug!(
                        "Lane relay: a warm leg to {peer} does not have one subflow on every lane {age:.1} s after its hello ({}): closed, {anew}",
                        lacks(&counts, lanes)
                    );
                }
                Fate::Stale => {
                    sock::abort(&l.stream);
                    debug!(
                        "Lane relay: a warm leg to {peer} was dialed for {} lanes, the tunnel has {lanes} now: closed",
                        l.lanes
                    );
                }
                Fate::Spare => {
                    sock::abort(&l.stream);
                    debug!(
                        "Lane relay: the fallback leg to {peer} is closed: a leg has every lane again"
                    );
                }
            }
        }
        self.lacking = plan.lacking;
        if plan.counted && plan.lacking >= LACKING_TOLD && !self.told_lacking {
            info!(
                "Lane relay: the warm legs to {peer} keep coming without one subflow on every lane ({} ticks in a row): degraded, splits take {} until a leg has every lane; {anew}",
                plan.lacking,
                self.fallback.as_ref().map_or_else(
                    || "dialed legs of their own (none fit)".to_string(),
                    |(_, c)| format!("the leg with the most lanes ({})", lacks(c, lanes))
                ),
            );
            self.told_lacking = true;
        }
        gone
    }
}

/// Why a dial failed, and whether the peer relays all the same (it
/// answered busy).
struct DialError {
    why: String,
    busy: bool,
}

/// The ids of hellos (their low 4 bytes come back).
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// What a look at a warm leg's subflows finds ([`judge`]).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Joins {
    /// Exactly one established subflow on every lane, none beyond: a split
    /// takes it.
    Complete,
    /// Not yet, and younger than [`SETTLE`]: its joins may still come.
    Pending,
    /// [`SETTLE`] after its hello a lane has no subflow or more than one,
    /// or a lane port beyond the tunnel's lanes has one: the established
    /// subflows per lane port ([`per_lane`]).
    Lacking(Vec<usize>),
    /// The kernel does not list its subflows, and it stands for
    /// [`SETTLE`]: a split takes it all the same.
    Unknown,
}

impl Joins {
    /// A split may take the leg now.
    fn usable(&self) -> bool {
        matches!(self, Self::Complete | Self::Unknown)
    }
}

/// The lanes of a tunnel of `lanes` lanes the legs have ports for.
fn lane_count(lanes: u8) -> usize {
    usize::from(lanes).clamp(1, relay::PORTS.len())
}

/// The established subflows on each port of [`relay::PORTS`] (lane 0
/// first) among `subflows`: lane `L`'s is the one with port `PORTS[L]` at
/// either end (the peer's, where this box joined it; this box's, where the
/// peer did).
fn per_lane(subflows: &[sock::LegSubflow]) -> Vec<usize> {
    let mut counts = vec![0; relay::PORTS.len()];
    for s in subflows.iter().filter(|s| s.established) {
        let lane = relay::lane_of_port(s.remote).or_else(|| relay::lane_of_port(s.local));
        if let Some(n) = lane.and_then(|l| counts.get_mut(usize::from(l))) {
            *n += 1;
        }
    }
    counts
}

/// A leg with `counts` subflows per lane port has exactly one on each lane
/// of a tunnel of `lanes` lanes and none beyond them (where the route of a
/// lane port ends in `unreachable` after the tunnel lost lanes, its subflow
/// would stall).
fn complete(counts: &[usize], lanes: u8) -> bool {
    let have = lane_count(lanes);
    counts
        .iter()
        .enumerate()
        .all(|(lane, n)| *n == usize::from(lane < have))
}

/// What a warm leg `age` after its hello is, with `subflows` as the kernel
/// lists them now (`None`: it does not), in a tunnel of `lanes` lanes.
fn judge(subflows: Option<&[sock::LegSubflow]>, lanes: u8, age: Duration) -> Joins {
    let young = age < SETTLE;
    let Some(subflows) = subflows else {
        return if young {
            Joins::Pending
        } else {
            Joins::Unknown
        };
    };
    let counts = per_lane(subflows);
    if complete(&counts, lanes) {
        Joins::Complete
    } else if young {
        Joins::Pending
    } else {
        Joins::Lacking(counts)
    }
}

/// The lanes of a tunnel of `lanes` lanes that a leg lacking some has
/// (`counts` per lane port), where it may be the fallback: none twice and
/// none beyond the tunnel's lanes (`None` else, or where it has none).
fn covered(counts: &[usize], lanes: u8) -> Option<usize> {
    let (within, beyond) = counts.split_at(lane_count(lanes).min(counts.len()));
    if within.iter().any(|n| *n > 1) || beyond.iter().any(|n| *n > 0) {
        return None;
    }
    let n = within.iter().filter(|n| **n == 1).count();
    (n > 0).then_some(n)
}

/// A warm leg as a tick finds it ([`plan`]).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Seen {
    /// The lanes of the tunnel when it was dialed.
    lanes: u8,
    found: Joins,
    /// It had its subflows at the tick before.
    settled: bool,
    /// It is the pool's fallback.
    fallback: bool,
}

/// What becomes of a warm leg at a tick ([`plan`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fate {
    /// It stays in the pool; a split may take it now (`settled`) or not
    /// yet.
    Stays { settled: bool },
    /// It is (or stays) the fallback of the degraded pool.
    Fallback,
    /// It lacks a lane: closed and replaced (counted).
    Lacks,
    /// It was dialed for another count of lanes: closed, uncounted.
    Stale,
    /// A fallback the pool needs no more: closed, uncounted.
    Spare,
}

/// What a tick does with the warm legs of a pool ([`plan`]).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Plan {
    /// The fate of each leg seen, in their order.
    fates: Vec<Fate>,
    /// The ticks in a row that found a leg lacking a lane, now.
    lacking: u32,
    /// This tick found one (the wait before the next dial grows).
    counted: bool,
    /// A leg got every lane (the count starts anew).
    completed: bool,
}

/// What a tick does with the warm legs `seen` of a pool (its fallback
/// among them) of a tunnel of `lanes` lanes, after `lacking` ticks in a
/// row that found one lacking a lane:
/// - one dialed for another count of lanes goes, uncounted;
/// - one with its subflows, or whose joins may still come, stays; one that
///   got every lane (newly, or the fallback) starts the count anew;
/// - the tick raises the count by one where legs other than the fallback
///   lack a lane, however many;
/// - those that lack a lane go, but from [`LACKING_TOLD`] ticks in a row
///   on the pool is degraded and the one with the most lanes ([`covered`];
///   the fallback there was, where none has more; else the oldest) is its
///   fallback; a fallback the pool needs no more goes, uncounted.
fn plan(seen: &[Seen], lanes: u8, lacking: u32) -> Plan {
    let current = |s: &Seen| s.lanes == lanes;
    let completed = seen
        .iter()
        .any(|s| current(s) && s.found == Joins::Complete && (!s.settled || s.fallback));
    let counted = seen
        .iter()
        .any(|s| current(s) && !s.fallback && matches!(s.found, Joins::Lacking(_)));
    let mut now = if completed { 0 } else { lacking };
    if counted {
        now = now.saturating_add(1);
    }
    let degraded = now >= LACKING_TOLD;
    let best = seen
        .iter()
        .enumerate()
        .filter(|(_, s)| degraded && current(s))
        .filter_map(|(i, s)| match &s.found {
            Joins::Lacking(c) => covered(c, lanes).map(|n| ((n, s.fallback, Reverse(i)), i)),
            _ => None,
        })
        .max_by_key(|(key, _)| *key)
        .map(|(_, i)| i);
    let fates = seen
        .iter()
        .enumerate()
        .map(|(i, s)| match &s.found {
            _ if !current(s) => Fate::Stale,
            Joins::Lacking(_) if Some(i) == best => Fate::Fallback,
            Joins::Lacking(_) if s.fallback && !degraded => Fate::Spare,
            Joins::Lacking(_) => Fate::Lacks,
            found => Fate::Stays {
                settled: found.usable(),
            },
        })
        .collect();
    Plan {
        fates,
        lacking: now,
        counted,
        completed,
    }
}

/// What a split takes ([`pick`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Choice {
    /// The leg at this place of the pool.
    Leg(usize),
    /// The fallback of the degraded pool.
    Fallback,
    /// Nothing yet: it looks again (a leg's joins may still come).
    Wait,
    /// Nothing: the split dials a leg of its own.
    Nothing,
}

/// What a split takes among the legs found so (in the pool's order, oldest
/// first), where the pool has a fallback (`fallback`) and the split may
/// still wait (`patient`): the newest leg with its subflows; else, while
/// patient, nothing yet where a leg's joins may still come; else the
/// fallback; else the oldest leg whose joins may still come; never one
/// that lacks a lane.
fn pick(found: &[Joins], fallback: bool, patient: bool) -> Choice {
    if let Some(i) = found.iter().rposition(Joins::usable) {
        return Choice::Leg(i);
    }
    match found.iter().position(|j| *j == Joins::Pending) {
        Some(_) if patient => Choice::Wait,
        _ if fallback => Choice::Fallback,
        Some(i) => Choice::Leg(i),
        None => Choice::Nothing,
    }
}

/// How long the pool waits before it dials anew after the `lacking`-th
/// tick in a row that found a leg lacking a lane: not at all after the
/// first (an announcement the kernel dropped), then [`BACKOFF_MIN`]
/// doubling up to [`BACKOFF_MAX`] (something keeps a lane from its
/// subflow).
fn replace_wait(lacking: u32) -> Duration {
    match lacking {
        0 | 1 => Duration::ZERO,
        n => BACKOFF_MIN
            .saturating_mul(1 << (n - 2).min(16))
            .min(BACKOFF_MAX),
    }
}

/// What a leg with `counts` subflows per lane port lacks in a tunnel of
/// `lanes` lanes, in words ("lane 1 has no subflow, lane 2 has 2
/// subflows").
fn lacks(counts: &[usize], lanes: u8) -> String {
    let have = lane_count(lanes);
    let parts: Vec<String> = (0u8..)
        .zip(counts)
        .filter_map(|(lane, n)| {
            let within = usize::from(lane) < have;
            match *n {
                1 if within => None,
                0 if within => Some(format!("lane {lane} has no subflow")),
                0 => None,
                n if within => Some(format!("lane {lane} has {n} subflows")),
                n => Some(format!(
                    "lane {lane} has {n} subflow{} though the tunnel has {have} lanes",
                    if n == 1 { "" } else { "s" }
                )),
            }
        })
        .collect();
    parts.join(", ")
}

impl Legs {
    pub fn new() -> Self {
        Self {
            state: Arc::default(),
            epoch: watch::Sender::new(0),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        lock(&self.state)
    }

    /// The splits that take the split headers of the legs the peers open.
    pub fn set_splitter(&self, splitter: Weak<Splitter>) {
        self.lock().splitter = Some(splitter);
    }

    /// The legs as `input` wants them (`None`: none at all); `guarded`:
    /// the guards are in place (else nothing new listens or dials).
    pub fn tick(&self, input: Option<&NetInput>, settings: Settings, guarded: bool) {
        let own = input.map(|i| i.own);
        let mut s = self.lock();
        if s.own != own {
            // Another claim, another address, or none: everything of the
            // old goes (its legs reset, while their routes are there).
            if let Some(l) = s.listener.take() {
                l.abort();
            }
            for pool in std::mem::take(&mut s.pools).into_values() {
                pool.abort_all();
            }
            s.waiting.clear();
            s.listener_told = None;
            s.own = own;
            self.epoch.send_modify(|e| *e += 1);
        }
        let Some(input) = input else {
            s.allowed.clear();
            return;
        };
        s.allowed = input.peers.iter().map(|p| p.inner).collect();
        if s.listener.is_none() && guarded {
            let at = SocketAddrV4::new(input.own, PORT_FIRST);
            match sock::listen(at, settings.nodelay.msk) {
                Ok(listener) => {
                    info!("Lane relay: legs are taken at {at}");
                    s.listener_told = None;
                    s.listener = Some(tokio::spawn(accept(
                        listener,
                        self.state.clone(),
                        input.own,
                        settings,
                        self.epoch.subscribe(),
                    )));
                }
                Err(e) => {
                    // (The inner address may not be there yet.)
                    let why = e.to_string();
                    if s.listener_told.as_ref() != Some(&why) {
                        warn!("Lane relay: no listener at {at} yet: {why}");
                        s.listener_told = Some(why);
                    }
                }
            }
        }
        let now = Instant::now();
        let allowed = s.allowed.clone();
        s.pools.retain(|peer, pool| {
            let stays = allowed.contains(peer);
            if !stays {
                pool.abort_all();
            }
            stays
        });
        let State {
            pools, replaced, ..
        } = &mut *s;
        for p in &input.peers {
            let peer = p.inner;
            let pool = pools.entry(peer).or_insert_with(|| Pool::new(now, p.lanes));
            if pool.lanes != p.lanes {
                // Another count of lanes: the legs dialed for the old one
                // go at the check (uncounted), the count of those lacking a
                // lane starts anew, no wait.
                pool.lanes = p.lanes;
                pool.lacking = 0;
                pool.told_lacking = false;
                pool.replace_after = now;
            }
            let lacking = pool.check(peer, now);
            if lacking > 0 {
                *replaced.entry(peer).or_default() += u64::from(lacking);
            }
            if !pool.usable() {
                if pool.told_ready && pool.ready_until.is_none_or(|u| u <= now) {
                    info!("Lane relay: {peer} is not ready (no warm leg with its subflows)");
                    pool.told_ready = false;
                }
            } else {
                pool.ready_until = Some(now + READY_HOLD);
                if !pool.told_ready {
                    let subflows = pool
                        .legs
                        .iter()
                        .find(|l| l.settled)
                        .or(pool.fallback.as_ref().map(|(l, _)| l))
                        .and_then(|l| sock::info(&l.stream));
                    info!(
                        "Lane relay: {peer} is ready ({} warm legs{}){}",
                        pool.legs.len() + usize::from(pool.fallback.is_some()),
                        subflows
                            .map(|(n, token)| format!(
                                ", one with {} subflows, token {token:08x}",
                                n + 1
                            ))
                            .unwrap_or_default(),
                        pool.degraded()
                            .map(|d| format!(", degraded: {d}"))
                            .unwrap_or_default()
                    );
                    pool.told_ready = true;
                }
            }
            // (The fallback is not one of the pool's legs: the pool dials
            // on for one with every lane.)
            if guarded
                && pool.legs.len() + pool.dialing < settings.pool
                && now >= pool.next_dial
                && now >= pool.replace_after
            {
                pool.dialing += 1;
                tokio::spawn(dial(
                    self.state.clone(),
                    input.own,
                    peer,
                    pool.lanes,
                    settings,
                    self.epoch.subscribe(),
                ));
            }
        }
    }

    /// The peer relays: it answered a hello with OK or busy (since the
    /// claim).
    pub fn capable(&self, peer: Ipv4Addr) -> bool {
        self.lock().pools.get(&peer).is_some_and(|p| p.capable)
    }

    /// The peer has a warm leg with its subflows, or the fallback of a
    /// degraded pool (seen within [`READY_HOLD`]).
    pub fn ready(&self, peer: Ipv4Addr) -> bool {
        let now = Instant::now();
        self.lock()
            .pools
            .get(&peer)
            .and_then(|p| p.ready_until)
            .is_some_and(|u| u > now)
    }

    /// The pool of `peer` for the status.
    pub fn pool_of(&self, peer: Ipv4Addr) -> PoolView {
        let s = self.lock();
        let now = Instant::now();
        let mut view = s
            .pools
            .get(&peer)
            .map(|p| {
                let next = p.next_dial.max(p.replace_after);
                PoolView {
                    warm: p.legs.len() + usize::from(p.fallback.is_some()),
                    settled: p.legs.iter().filter(|l| l.settled).count(),
                    failed: p.failed.clone(),
                    replaced: 0,
                    lacking: p.lacking,
                    next_dial: (next > now).then(|| next - now),
                    degraded: p.degraded(),
                }
            })
            .unwrap_or_default();
        view.replaced = s.replaced.get(&peer).copied().unwrap_or_default();
        view
    }

    /// A warm leg to `peer`, out of its pool ([`pick`]; its subflows looked
    /// at now: one whose joins came since the tick is taken, one that lost
    /// a subflow is not; where no leg has every lane, one whose joins may
    /// still come is looked at again for up to [`TAKE_PATIENCE`]).
    pub async fn take(&self, peer: Ipv4Addr) -> Option<Leg> {
        let start = Instant::now();
        loop {
            if let Some(taken) = self.take_now(peer, start.elapsed() < TAKE_PATIENCE) {
                return taken;
            }
            tokio::time::sleep(TAKE_LOOK).await;
        }
    }

    /// One look of [`Legs::take`]: what it takes (`None`: it looks again).
    fn take_now(&self, peer: Ipv4Addr, patient: bool) -> Option<Option<Leg>> {
        let mut s = self.lock();
        let Some(pool) = s.pools.get_mut(&peer) else {
            return Some(None);
        };
        let lanes = pool.lanes;
        pool.legs.retain(|l| sock::alive(&l.stream));
        if pool
            .fallback
            .as_ref()
            .is_some_and(|(l, _)| l.lanes != lanes || !sock::alive(&l.stream))
        {
            // (The tick closes one of another count of lanes.)
            if let Some((l, _)) = pool.fallback.take() {
                sock::abort(&l.stream);
            }
        }
        let now = Instant::now();
        let found: Vec<Joins> = pool
            .legs
            .iter()
            .map(|l| {
                if l.lanes != lanes {
                    // (Dialed for another count of lanes: never taken, the
                    // tick closes it.)
                    return Joins::Lacking(Vec::new());
                }
                let age = now.saturating_duration_since(l.since);
                judge(sock::subflows(&l.stream).as_deref(), lanes, age)
            })
            .collect();
        match pick(&found, pool.fallback.is_some(), patient) {
            Choice::Leg(i) => Some(Some(pool.legs.remove(i))),
            Choice::Fallback => Some(pool.fallback.take().map(|(l, _)| l)),
            Choice::Nothing => Some(None),
            Choice::Wait => None,
        }
    }
}

/// The pool of a peer as the status shows it ([`Legs::pool_of`]).
#[derive(Debug, Default)]
pub struct PoolView {
    /// The warm legs now (the fallback included), and those of them that
    /// had every lane at the last tick.
    pub warm: usize,
    pub settled: usize,
    /// Why the last dial failed (until one succeeds).
    pub failed: Option<String>,
    /// The warm legs closed since the start because they lacked a lane.
    pub replaced: u64,
    /// The ticks in a row that found a leg lacking a lane.
    pub lacking: u32,
    /// How long until the pool may dial again, where it waits.
    pub next_dial: Option<Duration>,
    /// Degraded: splits take the fallback, which lacks these lanes.
    pub degraded: Option<String>,
}

fn lock(state: &Mutex<State>) -> std::sync::MutexGuard<'_, State> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Dials a warm leg to `peer` (whose tunnel has `lanes` lanes now) and
/// puts it into its pool (where the claim is still the same).
async fn dial(
    state: Arc<Mutex<State>>,
    own: Ipv4Addr,
    peer: Ipv4Addr,
    lanes: u8,
    settings: Settings,
    mut epoch: watch::Receiver<u64>,
) {
    let at = *epoch.borrow_and_update();
    let result = tokio::select! {
        r = open(own, peer, settings) => r,
        _ = epoch.changed() => return,
    };
    let mut s = lock(&state);
    if *epoch.borrow() != at {
        return;
    }
    let Some(pool) = s.pools.get_mut(&peer) else {
        return;
    };
    pool.dialing = pool.dialing.saturating_sub(1);
    let now = Instant::now();
    match result {
        Ok(stream) => {
            if let Some(why) = pool.failed.take() {
                info!("Lane relay: {peer} answers again (it did not: {why})");
            }
            debug!(
                "Lane relay: a warm leg to {peer} ({:?})",
                sock::info(&stream)
            );
            pool.legs.push(Leg {
                stream,
                peer,
                since: now,
                settled: false,
                lanes,
            });
            pool.capable = true;
            pool.backoff = BACKOFF_MIN;
            pool.next_dial = now;
        }
        Err(DialError { why, busy: true }) => {
            // It relays, but does not serve this box's splits yet (the
            // relay's blocks are not yet in its tunnel's programs).
            if !pool.capable {
                debug!("Lane relay: {peer} relays, not yet for this box: {why}");
            }
            pool.capable = true;
            pool.failed = Some(why);
            pool.backoff = BACKOFF_MIN;
            pool.next_dial = now + NOT_YET;
        }
        Err(DialError { why, busy: false }) => {
            if pool.failed.as_ref() != Some(&why) {
                info!(
                    "Lane relay: no leg to {peer}: {why}; nothing is relayed to it, tried again in {} s",
                    pool.backoff.as_secs()
                );
                pool.failed = Some(why);
            }
            pool.next_dial = now + pool.backoff;
            pool.backoff = (pool.backoff * 2).min(BACKOFF_MAX);
        }
    }
}

/// A leg to `peer` whose hello it answered with OK.
async fn open(own: Ipv4Addr, peer: Ipv4Addr, settings: Settings) -> Result<TcpStream, DialError> {
    let fail = |why: String| DialError { why, busy: false };
    let to = SocketAddrV4::new(peer, PORT_FIRST);
    let mut stream = timeout(CONNECT_WAIT, sock::connect(to, settings.nodelay.msk))
        .await
        .map_err(|_| {
            fail(format!(
                "{to} did not answer within {} s",
                CONNECT_WAIT.as_secs()
            ))
        })?
        .map_err(|e| fail(format!("{to}: {e}")))?;
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let hello = Header::hello(id, network_id(own, peer)).encode();
    let reply = timeout(HEADER_WAIT, async {
        stream.write_all(&hello).await?;
        let mut b = [0u8; REPLY_LEN];
        stream.read_exact(&mut b).await?;
        Ok::<_, std::io::Error>(Reply::decode(&b))
    })
    .await
    .map_err(|_| {
        fail(format!(
            "no answer to the hello within {} s",
            HEADER_WAIT.as_secs()
        ))
    })?
    .map_err(|e| fail(format!("the hello: {e}")))?;
    if !reply.ok_for(id) {
        sock::abort(&stream);
        return Err(DialError {
            why: format!(
                "it answered the hello with \"{}\" (version {})",
                reply.status.as_str(),
                reply.version
            ),
            busy: reply.version == relay::VERSION && reply.status == Status::Busy,
        });
    }
    Ok(stream)
}

/// The listener's task: the legs of the relay's peers, each served apart.
async fn accept(
    listener: TcpListener,
    state: Arc<Mutex<State>>,
    own: Ipv4Addr,
    settings: Settings,
    mut epoch: watch::Receiver<u64>,
) {
    loop {
        let accepted = tokio::select! {
            r = listener.accept() => r,
            _ = epoch.changed() => return,
        };
        let (stream, from) = match accepted {
            Ok(a) => a,
            Err(e) => {
                warn!("Lane relay: accept: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let SocketAddr::V4(from) = from else {
            continue;
        };
        let peer = *from.ip();
        if !lock(&state).allowed.contains(&peer) {
            debug!("Lane relay: a leg from {from}, not a peer of the relay: reset");
            sock::reset_on_close(&stream);
            continue;
        }
        // (What the listener had may not all have come with it: set on the
        // connection, the kernel puts it on every subflow.)
        if let Err(e) = sock::leg_options(&stream, settings.nodelay.msk) {
            debug!("Lane relay: the options of a leg from {from}: {e}");
        }
        let mut epoch = epoch.clone();
        let state = state.clone();
        tokio::spawn(async move {
            tokio::select! {
                () = serve(stream, peer, own, &state) => {}
                _ = epoch.changed() => {}
            }
        });
    }
}

/// A leg a peer opened: its hello answered, then the split it waits for.
async fn serve(mut stream: TcpStream, peer: Ipv4Addr, own: Ipv4Addr, state: &Mutex<State>) {
    let mut b = [0u8; HEADER_LEN];
    match timeout(HEADER_WAIT, stream.read_exact(&mut b)).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => {
            debug!("Lane relay: a leg from {peer} ended before its header: {e}");
            return;
        }
        Err(_) => {
            debug!("Lane relay: a leg from {peer} sent no header in time");
            sock::reset_on_close(&stream);
            return;
        }
    }
    let header = match check(&b, peer, own) {
        Ok(h) => h,
        Err((status, id)) => {
            answer(&mut stream, status, id).await;
            sock::reset_on_close(&stream);
            return;
        }
    };
    if header.kind == Kind::Split {
        split(stream, header, peer, state).await;
        return;
    }
    let status = hello(state, peer);
    answer(&mut stream, status, header.split_id).await;
    if status != Status::Ok {
        debug!("Lane relay: a hello of {peer} answered {}", status.as_str());
        sock::abort(&stream);
        return;
    }
    debug!(
        "Lane relay: a warm leg from {peer} ({:?})",
        sock::info(&stream)
    );
    // (Dropped, it resets, while its routes are there.)
    sock::reset_on_close(&stream);
    *lock(state).waiting.entry(peer).or_default() += 1;
    // The split it waits for (or its end); reset where this box stops
    // serving the peer meanwhile (its pool dials anew and hears why).
    let serving = loop {
        tokio::select! {
            r = stream.readable() => break r.is_ok(),
            () = tokio::time::sleep(SERVE_CHECK) => {
                if hello(state, peer) != Status::Ok {
                    break false;
                }
            }
        }
    };
    let r = if serving {
        stream.read_exact(&mut b).await.map(drop)
    } else {
        debug!("Lane relay: a warm leg from {peer} reset: this box no longer serves it");
        sock::abort(&stream);
        Err(std::io::ErrorKind::ConnectionAborted.into())
    };
    if let Some(n) = lock(state).waiting.get_mut(&peer) {
        *n = n.saturating_sub(1);
    }
    if r.is_ok() {
        let (status, id) = match check(&b, peer, own) {
            Ok(h) if h.kind == Kind::Split => {
                split(stream, h, peer, state).await;
                return;
            }
            Ok(h) => (Status::Version, h.split_id),
            Err(e) => e,
        };
        answer(&mut stream, status, id).await;
    }
}

/// A split header on a leg of `peer`: to the splits, in a task of its own
/// (a change of the claim does not cut it); without them, busy.
async fn split(mut stream: TcpStream, header: Header, peer: Ipv4Addr, state: &Mutex<State>) {
    let splitter = lock(state).splitter.as_ref().and_then(Weak::upgrade);
    match splitter {
        Some(s) => {
            tokio::spawn(s.begin_b(stream, header, peer));
        }
        None => answer(&mut stream, Status::Busy, header.split_id).await,
    }
}

/// The answer to a hello of `peer`: OK where this box serves its splits
/// now (its splits run, the peer's tunnel has the relay's blocks in the
/// kernel), busy where only the blocks are missing, else policy.
fn hello(state: &Mutex<State>, peer: Ipv4Addr) -> Status {
    if lock(state)
        .splitter
        .as_ref()
        .and_then(Weak::upgrade)
        .is_none()
    {
        Status::Policy
    } else if relay::attached().contains(&peer) {
        Status::Ok
    } else {
        Status::Busy
    }
}

/// The header of `b` from `peer`, or the status that refuses it (with its
/// split id where it has one).
fn check(b: &[u8; HEADER_LEN], peer: Ipv4Addr, own: Ipv4Addr) -> Result<Header, (Status, u64)> {
    let header = Header::decode(b).map_err(|s| (s, 0))?;
    if header.network != network_id(peer, own) {
        return Err((Status::Policy, header.split_id));
    }
    Ok(header)
}

/// Writes the reply with `status` to the header with `id`.
async fn answer(stream: &mut TcpStream, status: Status, id: u64) {
    let reply = Reply::new(status, id).encode();
    let _ = timeout(HEADER_WAIT, stream.write_all(&reply)).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_header_of_another_network_or_version_is_refused() {
        let a = Ipv4Addr::new(240, 0, 0, 1);
        let b = Ipv4Addr::new(240, 0, 0, 2);
        let hello = Header::hello(7, network_id(a, b)).encode();
        // At b, from a.
        assert_eq!(check(&hello, a, b).map(|h| h.kind), Ok(Kind::Hello));
        // The same at another box, or from another.
        let c = Ipv4Addr::new(240, 0, 0, 3);
        assert_eq!(check(&hello, a, c).err(), Some((Status::Policy, 7)));
        assert_eq!(check(&hello, c, b).err(), Some((Status::Policy, 7)));
        let mut other = hello;
        other[4] = relay::VERSION + 1;
        assert_eq!(check(&other, a, b).err(), Some((Status::Version, 0)));
    }

    /// A subflow from port `local` to port `remote`.
    fn sf(local: u16, remote: u16, established: bool) -> sock::LegSubflow {
        sock::LegSubflow {
            local,
            remote,
            established,
        }
    }

    #[test]
    fn a_leg_is_complete_with_one_established_subflow_on_every_lane() {
        let [p0, p1, p2, p3] = relay::PORTS;
        let young = SETTLE / 2;
        // Dialed by the lane client: it joined the peer's ports (and the
        // peer's joins to its own were refused: not established).
        let client = [
            sf(40000, p0, true),
            sf(40001, p1, true),
            sf(40002, p2, true),
            sf(40003, p3, true),
            sf(40004, p1, false),
        ];
        assert_eq!(judge(Some(&client[..]), 4, young), Joins::Complete);
        assert_eq!(judge(Some(&client[..]), 4, SETTLE * 10), Joins::Complete);
        // Dialed by the lane server: the peer joined its own ports.
        let server = [
            sf(40000, p0, true),
            sf(p1, 50001, true),
            sf(p2, 50002, true),
        ];
        assert_eq!(judge(Some(&server[..]), 3, SETTLE), Joins::Complete);
        // A subflow on no port of the leg is not looked at; more lanes than
        // ports count as the ports.
        let other = [
            sf(40000, p0, true),
            sf(40001, p1, true),
            sf(40005, 443, true),
        ];
        assert_eq!(judge(Some(&other[..]), 2, SETTLE), Joins::Complete);
        assert_eq!(per_lane(&other), vec![1, 1, 0, 0]);
        assert_eq!(judge(Some(&client[..4]), 9, SETTLE), Joins::Complete);
        assert!(complete(&[1, 0, 0, 0], 0));
    }

    #[test]
    fn a_leg_that_lacks_a_lane_after_settle_does_not_have_its_subflows() {
        let [p0, p1, p2, p3] = relay::PORTS;
        // An announcement the kernel dropped: no join to lane 1's port.
        let dropped = [
            sf(40000, p0, true),
            sf(40002, p2, true),
            sf(40003, p3, true),
        ];
        assert_eq!(judge(Some(&dropped[..]), 4, SETTLE / 2), Joins::Pending);
        assert_eq!(
            judge(Some(&dropped[..]), 4, SETTLE),
            Joins::Lacking(vec![1, 0, 1, 1])
        );
        assert_eq!(lacks(&[1, 0, 1, 1], 4), "lane 1 has no subflow");
        // A join still on its way, or refused: not established.
        let joining = [
            sf(40000, p0, true),
            sf(40001, p1, false),
            sf(40002, p2, true),
        ];
        assert_eq!(judge(Some(&joining[..]), 3, SETTLE / 3), Joins::Pending);
        assert_eq!(
            judge(Some(&joining[..]), 3, SETTLE),
            Joins::Lacking(vec![1, 0, 1, 0])
        );
        // Two on a lane: not one per lane either.
        let twice = [
            sf(40000, p0, true),
            sf(40001, p1, true),
            sf(p1, 50001, true),
        ];
        assert_eq!(
            judge(Some(&twice[..]), 2, SETTLE),
            Joins::Lacking(vec![1, 2, 0, 0])
        );
        // The tunnel lost a lane: the subflow on its port leads to
        // `unreachable` and would stall.
        let beyond = [
            sf(40000, p0, true),
            sf(40001, p1, true),
            sf(40003, p3, true),
        ];
        assert_eq!(
            judge(Some(&beyond[..]), 2, SETTLE),
            Joins::Lacking(vec![1, 1, 0, 1])
        );
        assert_eq!(
            lacks(&[1, 0, 2, 1], 3),
            "lane 1 has no subflow, lane 2 has 2 subflows, lane 3 has 1 subflow though the tunnel has 3 lanes"
        );
        // A leg that fell back to TCP: its one connection, on lane 0.
        assert_eq!(
            judge(Some(&[sf(40000, p0, true)][..]), 2, SETTLE),
            Joins::Lacking(vec![1, 0, 0, 0])
        );
        // The kernel does not list them: a split takes it after SETTLE.
        assert_eq!(judge(None, 4, SETTLE / 2), Joins::Pending);
        assert_eq!(judge(None, 4, SETTLE), Joins::Unknown);
    }

    #[test]
    fn the_fallback_has_the_most_lanes_and_none_twice() {
        assert_eq!(covered(&[1, 0, 1, 1], 4), Some(3));
        assert_eq!(covered(&[1, 0, 1, 0], 3), Some(2));
        assert_eq!(covered(&[1, 2, 1, 0], 3), None);
        assert_eq!(covered(&[1, 1, 0, 1], 3), None);
        assert_eq!(covered(&[0, 0, 0, 0], 4), None);
    }

    /// A leg of a tunnel of `lanes` lanes, as a tick finds it.
    fn seen(lanes: u8, found: Joins, settled: bool, fallback: bool) -> Seen {
        Seen {
            lanes,
            found,
            settled,
            fallback,
        }
    }

    #[test]
    fn legs_lacking_a_lane_go_until_the_pool_is_degraded() {
        use Fate::{Fallback, Lacks, Spare, Stale, Stays};
        let lack1 = || Joins::Lacking(vec![1, 0, 1, 1]);
        let lack12 = || Joins::Lacking(vec![1, 0, 0, 1]);
        // The first tick that finds two: both go, the count rises once.
        let p = plan(
            &[
                seen(4, lack1(), false, false),
                seen(4, lack1(), false, false),
            ],
            4,
            0,
        );
        assert_eq!(p.fates, vec![Lacks, Lacks]);
        assert_eq!((p.lacking, p.counted, p.completed), (1, true, false));
        // One with every lane at the same tick: the count starts anew
        // first.
        let p = plan(
            &[
                seen(4, Joins::Complete, false, false),
                seen(4, lack1(), false, false),
            ],
            4,
            5,
        );
        assert_eq!(p.fates, vec![Stays { settled: true }, Lacks]);
        assert_eq!((p.lacking, p.completed), (1, true));
        // One that had them already does not start it anew; a young one
        // stays, unsettled.
        let p = plan(
            &[
                seen(4, Joins::Complete, true, false),
                seen(4, Joins::Pending, false, false),
            ],
            4,
            2,
        );
        assert_eq!(
            p.fates,
            vec![Stays { settled: true }, Stays { settled: false }]
        );
        assert_eq!((p.lacking, p.counted, p.completed), (2, false, false));
        // The third tick in a row: degraded, the one with the most lanes is
        // the fallback, the other goes.
        let p = plan(
            &[
                seen(4, lack12(), false, false),
                seen(4, lack1(), false, false),
            ],
            4,
            2,
        );
        assert_eq!(p.fates, vec![Lacks, Fallback]);
        assert_eq!(p.lacking, 3);
        // The fallback stays where none has more lanes; one with more
        // takes its place.
        let p = plan(
            &[
                seen(4, lack1(), false, false),
                seen(4, lack1(), false, true),
            ],
            4,
            3,
        );
        assert_eq!(p.fates, vec![Lacks, Fallback]);
        assert_eq!(p.lacking, 4);
        let p = plan(
            &[
                seen(4, lack1(), false, false),
                seen(4, lack12(), false, true),
            ],
            4,
            4,
        );
        assert_eq!(p.fates, vec![Fallback, Lacks]);
        // A tick that finds only the fallback lacking does not count.
        let p = plan(&[seen(4, lack1(), false, true)], 4, 6);
        assert_eq!(p.fates, vec![Fallback]);
        assert_eq!((p.lacking, p.counted), (6, false));
        // The fallback got its join (the announcer sent it again): it is a
        // leg like the others, the pool is degraded no more.
        let p = plan(&[seen(4, Joins::Complete, false, true)], 4, 6);
        assert_eq!(p.fates, vec![Stays { settled: true }]);
        assert_eq!((p.lacking, p.completed), (0, true));
        // A leg got every lane: the fallback goes, uncounted.
        let p = plan(
            &[
                seen(4, Joins::Complete, false, false),
                seen(4, lack1(), false, true),
            ],
            4,
            6,
        );
        assert_eq!(p.fates, vec![Stays { settled: true }, Spare]);
        assert_eq!((p.lacking, p.counted), (0, false));
        // None fit to be the fallback (a lane twice): all go.
        let p = plan(
            &[seen(4, Joins::Lacking(vec![1, 2, 1, 0]), false, false)],
            4,
            5,
        );
        assert_eq!(p.fates, vec![Lacks]);
        // Legs (the fallback too) dialed for another count of lanes go
        // uncounted, whatever they have.
        let p = plan(
            &[
                seen(4, Joins::Complete, true, false),
                seen(4, lack1(), false, true),
                seen(3, Joins::Lacking(vec![1, 0, 1, 0]), false, false),
            ],
            3,
            0,
        );
        assert_eq!(p.fates, vec![Stale, Stale, Lacks]);
        assert_eq!((p.lacking, p.counted, p.completed), (1, true, false));
    }

    #[test]
    fn a_split_takes_a_complete_leg_else_waits_for_a_young_one_else_the_fallback() {
        use Choice::{Fallback, Leg, Nothing, Wait};
        use Joins::{Complete, Lacking, Pending, Unknown};
        let lacking = || Lacking(vec![1, 0]);
        assert_eq!(pick(&[], false, true), Nothing);
        assert_eq!(pick(&[], true, true), Fallback);
        assert_eq!(
            pick(&[Complete, Pending, Complete, lacking()], true, true),
            Leg(2)
        );
        assert_eq!(pick(&[Unknown, Pending], false, true), Leg(0));
        // A young one: looked at again while patient, then taken where
        // there is no fallback.
        assert_eq!(pick(&[lacking(), Pending, Pending], true, true), Wait);
        assert_eq!(pick(&[lacking(), Pending, Pending], false, true), Wait);
        assert_eq!(pick(&[lacking(), Pending, Pending], false, false), Leg(1));
        assert_eq!(pick(&[lacking(), Pending], true, false), Fallback);
        // Never one that lacks a lane.
        assert_eq!(pick(&[lacking(), lacking()], false, true), Nothing);
    }

    #[test]
    fn legs_that_keep_lacking_a_lane_are_replaced_ever_later() {
        assert_eq!(replace_wait(0), Duration::ZERO);
        assert_eq!(replace_wait(1), Duration::ZERO);
        assert_eq!(replace_wait(2), BACKOFF_MIN);
        assert_eq!(replace_wait(3), BACKOFF_MIN * 2);
        assert_eq!(replace_wait(5), BACKOFF_MAX.min(BACKOFF_MIN * 8));
        assert_eq!(replace_wait(40), BACKOFF_MAX);
        assert_eq!(replace_wait(u32::MAX), BACKOFF_MAX);
    }
}
