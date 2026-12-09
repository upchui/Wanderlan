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
//!   subflows (or stands for [`SETTLE`]) is ready for [`READY_HOLD`].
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
/// How long a warm leg may take for its joins before it counts as ready
/// all the same.
pub const SETTLE: Duration = Duration::from_secs(2);
/// How often a leg waiting for a split checks that this box still serves
/// its peer.
const SERVE_CHECK: Duration = Duration::from_secs(1);

/// A warm leg: an MPTCP connection to `peer` whose hello it answered.
#[derive(Debug)]
pub struct Leg {
    pub stream: TcpStream,
    pub peer: Ipv4Addr,
    /// Since when it stands.
    pub since: Instant,
    /// It has its subflows (or stands for [`SETTLE`]).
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
    /// The splits, where they run.
    splitter: Option<Weak<Splitter>>,
}

#[derive(Debug)]
struct Pool {
    legs: Vec<Leg>,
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
    fn new(now: Instant) -> Self {
        Self {
            legs: Vec::new(),
            dialing: 0,
            backoff: BACKOFF_MIN,
            next_dial: now,
            ready_until: None,
            failed: None,
            told_ready: false,
            capable: false,
        }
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
        for p in &input.peers {
            let peer = p.inner;
            // The subflows of a leg that has them all: one per lane but
            // the first (of the lanes the leg has ports for).
            let joins = usize::from(p.lanes)
                .min(relay::PORTS.len())
                .saturating_sub(1);
            let pool = s.pools.entry(peer).or_insert_with(|| Pool::new(now));
            pool.legs.retain(|l| sock::alive(&l.stream));
            for l in &mut pool.legs {
                if !l.settled {
                    l.settled = l.since.elapsed() >= SETTLE
                        || sock::info(&l.stream).is_some_and(|(n, _)| usize::from(n) >= joins);
                }
            }
            if !pool.legs.iter().any(|l| l.settled) {
                if pool.told_ready && pool.ready_until.is_none_or(|u| u <= now) {
                    info!("Lane relay: {peer} is not ready (no warm leg)");
                    pool.told_ready = false;
                }
            } else {
                pool.ready_until = Some(now + READY_HOLD);
                if !pool.told_ready {
                    let subflows = pool.legs.first().and_then(|l| sock::info(&l.stream));
                    info!(
                        "Lane relay: {peer} is ready ({} warm legs{})",
                        pool.legs.len(),
                        subflows
                            .map(|(n, token)| format!(
                                ", the first with {} subflows, token {token:08x}",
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

    /// The warm legs to `peer` now, and why the last dial failed (until
    /// one succeeds).
    pub fn pool_of(&self, peer: Ipv4Addr) -> (usize, Option<String>) {
        self.lock()
            .pools
            .get(&peer)
            .map(|p| (p.legs.len(), p.failed.clone()))
            .unwrap_or_default()
    }

    /// A warm leg to `peer`, out of its pool (one with its subflows
    /// first).
    pub fn take(&self, peer: Ipv4Addr) -> Option<Leg> {
        let mut s = self.lock();
        let pool = s.pools.get_mut(&peer)?;
        pool.legs.retain(|l| sock::alive(&l.stream));
        let at = pool
            .legs
            .iter()
            .rposition(|l| l.settled)
            .or_else(|| pool.legs.len().checked_sub(1))?;
        Some(pool.legs.remove(at))
    }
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
}
