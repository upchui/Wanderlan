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
//!   subflow on every lane of the tunnel (lane `L`: port
//!   [`relay::PORTS`]`[L]` at either end, the peer's where this box is the
//!   lane client, its own where it is the lane server), as `MPTCP_FULL_INFO`
//!   lists them on the leg's own socket ([`sock::subflows`]), looked at
//!   every tick and again when a split takes one ([`judge`]). A split
//!   takes such a leg, else one whose joins may still come (younger than
//!   [`SETTLE`]), never one that lacks a lane after that. One that lacks a
//!   lane [`SETTLE`] after its hello is closed (a fast close, as every leg
//!   that goes) and dialed anew: the kernel dropped an announcement of the
//!   peer's (`MPTcpExtAddAddrDrop`) and its path manager never joins it
//!   later, or a lane's subflow ended. The first such leg is replaced at
//!   once, more in a row after [`BACKOFF_MIN`] up to [`BACKOFF_MAX`]
//!   ([`replace_wait`]); the status counts them. Where the kernel does not
//!   list the subflows, a leg counts as having them after [`SETTLE`].
//!   Only the legs this box dialed are judged: they are the only ones it
//!   takes (those the peer dialed wait for the peer's splits; the peer
//!   judges them).
//! - Nothing listens or dials before the guards are in place
//!   ([`super::setup`]).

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
/// dialed anew (where the kernel does not list its subflows, it counts as
/// having them then).
pub const SETTLE: Duration = Duration::from_secs(3);
/// Legs lacking a lane in a row from which on the log says it at info
/// (once until a leg has every lane).
const LACKING_TOLD: u32 = 3;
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
    /// Legs that lacked a lane in a row (until one has every lane), and
    /// whether the log said so.
    lacking: u32,
    told_lacking: bool,
    /// Dials under way.
    dialing: usize,
    backoff: Duration,
    next_dial: Instant,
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
            dialing: 0,
            backoff: BACKOFF_MIN,
            next_dial: now,
            ready_until: None,
            failed: None,
            told_ready: false,
            capable: false,
        }
    }

    /// A look at the subflows of the warm legs to `peer` ([`judge`]): one
    /// that lacks a lane goes (a fast close; the pool dials anew after
    /// [`replace_wait`]), the others are settled where a split may take
    /// them. How many went.
    fn check(&mut self, peer: Ipv4Addr, now: Instant) -> u32 {
        let lanes = self.lanes;
        let mut gone = 0;
        self.legs.retain_mut(|l| {
            let age = now.saturating_duration_since(l.since);
            let found = judge(sock::subflows(&l.stream).as_deref(), lanes, age);
            let Joins::Lacking(counts) = &found else {
                if found == Joins::Complete && !l.settled {
                    if self.told_lacking {
                        info!("Lane relay: a warm leg to {peer} has one subflow on every lane again");
                    }
                    self.lacking = 0;
                    self.told_lacking = false;
                }
                l.settled = found.usable();
                return true;
            };
            sock::abort(&l.stream);
            gone += 1;
            self.lacking = self.lacking.saturating_add(1);
            let wait = replace_wait(self.lacking);
            self.next_dial = self.next_dial.max(now + wait);
            let anew = if wait.is_zero() {
                "dialed anew".to_string()
            } else {
                format!("dialed anew in {} s", wait.as_secs())
            };
            debug!(
                "Lane relay: a warm leg to {peer} does not have one subflow on every lane {:.1} s after its hello ({}): closed, {anew}",
                age.as_secs_f64(),
                lacks(counts)
            );
            if self.lacking >= LACKING_TOLD && !self.told_lacking {
                info!(
                    "Lane relay: the warm legs to {peer} come without one subflow on every lane ({}, {} in a row): each is closed and {anew}",
                    lacks(counts),
                    self.lacking
                );
                self.told_lacking = true;
            }
            false
        });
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
    /// Exactly one established subflow on every lane: a split takes it.
    Complete,
    /// Not yet, and younger than [`SETTLE`]: its joins may still come.
    Pending,
    /// [`SETTLE`] after its hello a lane has no subflow, or more than one:
    /// the established subflows per lane (0 first). It goes.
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

/// The established subflows of each lane `0..lanes` (those the leg has
/// ports for, [`relay::PORTS`]) among `subflows`: lane `L`'s is the one
/// with port `PORTS[L]` at either end (the peer's, where this box joined
/// it; this box's, where the peer did).
fn per_lane(subflows: &[sock::LegSubflow], lanes: u8) -> Vec<usize> {
    let mut counts = vec![0; usize::from(lanes).clamp(1, relay::PORTS.len())];
    for s in subflows.iter().filter(|s| s.established) {
        let lane = relay::lane_of_port(s.remote).or_else(|| relay::lane_of_port(s.local));
        if let Some(n) = lane.and_then(|l| counts.get_mut(usize::from(l))) {
            *n += 1;
        }
    }
    counts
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
    let counts = per_lane(subflows, lanes);
    if counts.iter().all(|n| *n == 1) {
        Joins::Complete
    } else if young {
        Joins::Pending
    } else {
        Joins::Lacking(counts)
    }
}

/// The leg a split takes among those found so (in the pool's order,
/// oldest first): the newest that has its subflows, else the oldest whose
/// joins may still come; never one that lacks a lane.
fn pick(found: &[Joins]) -> Option<usize> {
    found
        .iter()
        .rposition(Joins::usable)
        .or_else(|| found.iter().position(|j| *j == Joins::Pending))
}

/// How long the pool waits before it dials anew after the `lacking`-th leg
/// in a row that lacked a lane: not at all after the first (an
/// announcement the kernel dropped), then [`BACKOFF_MIN`] doubling up to
/// [`BACKOFF_MAX`] (something keeps a lane from its subflow).
fn replace_wait(lacking: u32) -> Duration {
    match lacking {
        0 | 1 => Duration::ZERO,
        n => BACKOFF_MIN
            .saturating_mul(1 << (n - 2).min(16))
            .min(BACKOFF_MAX),
    }
}

/// What a leg lacks, in words ("no subflow on lane 1, 2 on lane 3").
fn lacks(counts: &[usize]) -> String {
    let parts: Vec<String> = (0u8..)
        .zip(counts)
        .filter(|(_, n)| **n != 1)
        .map(|(lane, n)| match n {
            0 => format!("no subflow on lane {lane}"),
            n => format!("{n} on lane {lane}"),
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
                for l in &pool.legs {
                    sock::abort(&l.stream);
                }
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
                for l in &pool.legs {
                    sock::abort(&l.stream);
                }
            }
            stays
        });
        let State {
            pools, replaced, ..
        } = &mut *s;
        for p in &input.peers {
            let peer = p.inner;
            let pool = pools.entry(peer).or_insert_with(|| Pool::new(now, p.lanes));
            pool.lanes = p.lanes;
            pool.legs.retain(|l| sock::alive(&l.stream));
            let lacking = pool.check(peer, now);
            if lacking > 0 {
                *replaced.entry(peer).or_default() += u64::from(lacking);
            }
            if !pool.legs.iter().any(|l| l.settled) {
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
                        .and_then(|l| sock::info(&l.stream));
                    info!(
                        "Lane relay: {peer} is ready ({} warm legs{})",
                        pool.legs.len(),
                        subflows
                            .map(|(n, token)| format!(
                                ", one with {} subflows, token {token:08x}",
                                n + 1
                            ))
                            .unwrap_or_default()
                    );
                    pool.told_ready = true;
                }
            }
            if guarded && pool.legs.len() + pool.dialing < settings.pool && now >= pool.next_dial {
                pool.dialing += 1;
                tokio::spawn(dial(
                    self.state.clone(),
                    input.own,
                    peer,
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

    /// The peer has a warm leg with its subflows (seen within
    /// [`READY_HOLD`]).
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
        let mut view = s
            .pools
            .get(&peer)
            .map(|p| PoolView {
                warm: p.legs.len(),
                settled: p.legs.iter().filter(|l| l.settled).count(),
                failed: p.failed.clone(),
                replaced: 0,
            })
            .unwrap_or_default();
        view.replaced = s.replaced.get(&peer).copied().unwrap_or_default();
        view
    }

    /// A warm leg to `peer`, out of its pool ([`pick`], its subflows
    /// looked at now: one whose joins came since the tick is taken, one
    /// that lost a subflow is not).
    pub fn take(&self, peer: Ipv4Addr) -> Option<Leg> {
        let mut s = self.lock();
        let pool = s.pools.get_mut(&peer)?;
        pool.legs.retain(|l| sock::alive(&l.stream));
        let now = Instant::now();
        let found: Vec<Joins> = pool
            .legs
            .iter()
            .map(|l| {
                let age = now.saturating_duration_since(l.since);
                judge(sock::subflows(&l.stream).as_deref(), pool.lanes, age)
            })
            .collect();
        Some(pool.legs.remove(pick(&found)?))
    }
}

/// The pool of a peer as the status shows it ([`Legs::pool_of`]).
#[derive(Debug, Default)]
pub struct PoolView {
    /// The warm legs now, and those of them that had their subflows at the
    /// last tick.
    pub warm: usize,
    pub settled: usize,
    /// Why the last dial failed (until one succeeds).
    pub failed: Option<String>,
    /// The warm legs closed since the start because they lacked a lane.
    pub replaced: u64,
}

fn lock(state: &Mutex<State>) -> std::sync::MutexGuard<'_, State> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Dials a warm leg to `peer` and puts it into its pool (where the claim
/// is still the same).
async fn dial(
    state: Arc<Mutex<State>>,
    own: Ipv4Addr,
    peer: Ipv4Addr,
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
        // Only the lanes the tunnel has count: a subflow on another (or on
        // no port of the leg) is not looked at.
        let more = [
            sf(40000, p0, true),
            sf(40001, p1, true),
            sf(40003, p3, true),
            sf(40005, 443, true),
        ];
        assert_eq!(judge(Some(&more[..]), 2, SETTLE), Joins::Complete);
        assert_eq!(per_lane(&more, 4), vec![1, 1, 0, 1]);
        assert_eq!(per_lane(&more, 9), vec![1, 1, 0, 1]);
        assert_eq!(per_lane(&more, 0), vec![1]);
    }

    #[test]
    fn a_leg_that_lacks_a_lane_after_settle_goes() {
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
        // A join still on its way, or refused: not established.
        let joining = [
            sf(40000, p0, true),
            sf(40001, p1, false),
            sf(40002, p2, true),
        ];
        assert_eq!(judge(Some(&joining[..]), 3, SETTLE / 3), Joins::Pending);
        assert_eq!(
            judge(Some(&joining[..]), 3, SETTLE),
            Joins::Lacking(vec![1, 0, 1])
        );
        // Two on a lane: not one per lane either.
        let twice = [
            sf(40000, p0, true),
            sf(40001, p1, true),
            sf(p1, 50001, true),
        ];
        assert_eq!(
            judge(Some(&twice[..]), 2, SETTLE),
            Joins::Lacking(vec![1, 2])
        );
        assert_eq!(lacks(&[1, 0, 1, 2]), "no subflow on lane 1, 2 on lane 3");
        // A leg that fell back to TCP: its one connection, on lane 0.
        assert_eq!(
            judge(Some(&[sf(40000, p0, true)][..]), 2, SETTLE),
            Joins::Lacking(vec![1, 0])
        );
        // The kernel does not list them: a split takes it after SETTLE.
        assert_eq!(judge(None, 4, SETTLE / 2), Joins::Pending);
        assert_eq!(judge(None, 4, SETTLE), Joins::Unknown);
    }

    #[test]
    fn a_split_takes_a_complete_leg_else_a_young_one_never_one_that_lacks_a_lane() {
        use Joins::{Complete, Lacking, Pending, Unknown};
        let lacking = || Lacking(vec![1, 0]);
        assert_eq!(pick(&[]), None);
        assert_eq!(pick(&[Complete, Pending, Complete, lacking()]), Some(2));
        assert_eq!(pick(&[Unknown, Pending]), Some(0));
        assert_eq!(pick(&[lacking(), Pending, Pending]), Some(1));
        assert_eq!(pick(&[lacking(), lacking()]), None);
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
