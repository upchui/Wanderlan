//! The legs of the relay: MPTCP connections between the inner addresses
//! of two boxes, opened to [`relay::PORT_FIRST`] over lane 0; the kernel
//! adds a subflow on every other lane ([`super::setup`]).
//!
//! - The listener at the box's inner address takes the relay's peers only
//!   (others: a reset). The first header of a leg is a hello in the
//!   network of the two ([`relay::network_id`]), answered ([`hello`]) with
//!   OK where this box serves the peer's splits now (its splits run, the
//!   network VLANs have their veths ([`Legs::made`]), the peer's tunnel has
//!   the relay's blocks in the kernel: [`relay::attached`]), with
//!   [`Status::Busy`] where it runs them but the veths or the tunnel's
//!   blocks are not in place yet, else with [`Status::Policy`]. A leg
//!   answered with OK then waits for a split (and is reset when this box
//!   stops serving the peer); or a split at once (a leg dialed for it). A
//!   split goes to the splits
//!   ([`super::split::Splitter::begin_b`]). Each header comes within
//!   [`HEADER_WAIT`] once its first byte did.
//! - A peer with as many splits and legs with this box as it may
//!   ([`super::split::Splitter::leg_cap`]: those of both ends, and the
//!   warm legs to it) has the legs it opens beyond them reset at once; the
//!   status counts them. Its legs count from the accept until their split
//!   runs or they go ([`Held`]). The OK to a hello tells the peer how many
//!   splits it may have ([`Takes::share`], fewer than that), so that it
//!   lets new connections pass unsplit before a leg is reset.
//! - The pool keeps warm legs to every peer: as many as the environment
//!   sets ([`super::Settings::pool`]), else as many as splits to the peer
//!   began within a second at most over the last [`relay::POOL_HOLD`]
//!   ([`Demand`]), [`relay::POOL_MIN`] to [`relay::POOL_MAX`]
//!   ([`relay::POOL_DEFAULT`] at the start). Where it holds more legs with
//!   their subflows than that (the most fell), the tick closes the oldest
//!   while no split waits. Each leg is opened with a hello the peer
//!   answered with OK; one that ends
//!   (the keepalive finds a dead peer, the peer stopped serving) is dialed
//!   anew. A peer that answered with OK or busy, or whose own hello came
//!   here, relays ([`Legs::capable`]: its tunnel gets the relay's blocks
//!   here, so that this box can serve its splits); a busy one is asked
//!   again soon ([`NOT_YET`]). A peer that does not answer (an
//!   older box, the relay off there) or refuses is tried again after a
//!   backoff of [`BACKOFF_MIN`] up to [`BACKOFF_MAX`]: nothing is relayed
//!   to it. Two signs of the peer end that wait: its own hello
//!   ([`Pool::heard`]; a box listens before it dials, so the peer takes
//!   legs by then: both boxes restarted, the first one up finds no
//!   listener at the other, whose hello comes some seconds later), and an
//!   answer to the daemon's probes after a silence ([`Pool::probed`]: the
//!   path is back, and both boxes wait). A client whose legs to a peer all
//!   ended at once has it asked by such probes at once and soon again, until
//!   it started again or answers a hello, for [`LOST_FOR`] at most
//!   ([`Legs::lost`]): a server that starts again knows where a client is
//!   only from those. To a peer that does not answer
//!   the pool dials one leg at a time, after an OK every leg it lacks. A
//!   peer with a warm leg that has its subflows is ready for
//!   [`READY_HOLD`].
//! - A warm leg rests while the peer answers the daemon's probes and
//!   nothing says that it may be another one ([`Pool::rests`]): its
//!   keepalive then asks a quarter as often ([`sock::KEEPALIVE_REST`]).
//!   Where the probes go unanswered, are answered after a [`SILENCE`] or by
//!   a daemon that started again, a hello of the peer comes or other lanes
//!   are live, all of them ask at once and for [`WARY`] as often as before: a
//!   leg whose peer is gone ends within a minute, one whose peer started
//!   anew with the first answer, as without the rest. The legs that wait
//!   here for the peer's splits do the same ([`serve`]).
//! - A warm leg has its subflows where it has exactly one established
//!   subflow on every lane of the tunnel and none on a lane port beyond
//!   them (whose route ends in `unreachable`: it would stall), lane `L`
//!   being port [`relay::PORTS`]`[L]` at either end (the peer's where this
//!   box is the lane client, its own where it is the lane server), as
//!   `MPTCP_FULL_INFO` lists them on the leg's own socket
//!   ([`sock::subflows`]), looked at every tick and again when a split
//!   takes one ([`judge`]). A split takes such a leg; else it looks again
//!   for up to [`TAKE_PATIENCE`] at one whose joins may still come
//!   (younger than [`SETTLE`]); else a fallback (below); else the young
//!   one ([`pick`]). It looks again when something changed: a dial
//!   ended, a tick judged the legs, or the path manager told of an event
//!   (a join established, [`super::pm_events`]), at the latest after
//!   [`TAKE_BACKSTOP`]; where the kernel does not tell its events, every
//!   [`TAKE_LOOK`].
//! - A split has the pool dial what it lacks at once (the leg it takes,
//!   or the one it finds missing), not at the next tick: every leg it
//!   lacks in parallel, and one more for each split that waits for a leg
//!   (a burst larger than the pool; [`dials`]). Where no leg is left, the
//!   split of a lane client dials its own and uses it once its hello is
//!   answered ([`open`]), without waiting for its joins: this box
//!   is the leg's active end and joins the peer's announcements as they
//!   come. The split of a lane server waits for the pool's refill
//!   instead, for up to [`TAKE_PATIENCE`] as for a young leg, and takes it
//!   once it has every lane; only where no dial is under way (a failed
//!   dial's backoff) or the refill is too late does it take a leg whose
//!   joins may still come, or dial its own. A leg the lane server dials is
//!   passive at the lane client, whose kernel echoes every announcement of
//!   the peer's but may fail to join it (`MPTcpExtMPJoinSynTxCreatSkErr`:
//!   the kernel refuses subflows of a server socket not accepted yet;
//!   seen on legs a split dialed and filled at once); an echoed
//!   announcement never comes again, so such a leg would ride fewer lanes
//!   for its life. The pool's legs take their joins idle, and a split
//!   takes them only with every lane; and the listener is a thread of its
//!   own that accepts a leg at once, not a task of the busy runtime
//!   ([`accept`]).
//! - A leg that lacks a lane [`SETTLE`] after its hello lacks it for
//!   longer: the lane client's kernel dropped an announcement of the
//!   peer's (`MPTcpExtAddAddrDrop`) and the announcer's resends (every
//!   second where the relay runs, [`MptcpSysctl::AddAddrTimeout`], at
//!   most three) did not come through either; or a lane's subflow ended;
//!   or it is no MPTCP connection at all (its first SYNs got no answer,
//!   the kernel sent the next one without `MP_CAPABLE`:
//!   [`MptcpSysctl::BlackholeTimeout`]). The
//!   pool keeps such legs as fallbacks where it has room ([`plan`]): the legs with
//!   every lane leave room for those with the most lanes (none twice, none
//!   on a lane the tunnel does not have); the others are closed (a fast
//!   close, as every leg that goes). A split takes a fallback only where
//!   no leg has every lane: the pool is degraded, and the peer stays
//!   ready. The fallbacks count for the pool's size: it refills what
//!   splits took at once (after a failed dial, at its backoff); while
//!   fallbacks fill it, it dials one leg more to look for one with every
//!   lane, at once after the first tick that found a leg lacking a lane,
//!   then after [`BACKOFF_MIN`] up to [`BACKOFF_MAX`] ([`replace_wait`],
//!   [`dial_for`]). A leg with every lane (that one, or a fallback once
//!   its join came) starts that wait anew and takes the place of the
//!   fallback with the fewest lanes; where the fallbacks got every lane
//!   themselves meanwhile, the one that was to replace them goes. A leg dialed for another count of
//!   lanes goes at once, uncounted. The status counts the legs closed for
//!   a missing lane, the ticks in a row that found one, the next dial,
//!   and a degraded pool's missing lanes. Where the kernel does not list
//!   the subflows, a leg counts as having them after [`SETTLE`]. Only the
//!   legs this box dialed are judged: they are the only ones it takes
//!   (those the peer dialed wait for the peer's splits; the peer judges
//!   them).
//! - Nothing listens or dials before the guards are in place
//!   ([`super::setup`]).
//!
//! [`MptcpSysctl::AddAddrTimeout`]: wanderlan_core::sys::mptcp_sysctl::MptcpSysctl::AddAddrTimeout
//! [`MptcpSysctl::BlackholeTimeout`]: wanderlan_core::sys::mptcp_sysctl::MptcpSysctl::BlackholeTimeout

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, Interest};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::{Instant, timeout};
use tracing::{debug, info, warn};
use wanderlan_core::lanes::Role;
use wanderlan_core::relay::{
    self, HEADER_LEN, Header, Kind, PORT_FIRST, REPLY_LEN, Reply, Status, Takes, network_id,
};

use super::pm_events::Stir;
use super::split::{BEYOND_MIN, SHARE_MIN, Splitter};
use super::{NetInput, Settings, sock};

/// How long a header (and its reply) may take.
pub const HEADER_WAIT: Duration = Duration::from_secs(5);
/// How long a leg may take to connect.
pub const CONNECT_WAIT: Duration = Duration::from_secs(5);
/// How many legs in a row may become plain TCP before the dial fails
/// ([`open`]).
const PLAIN_TRIES: u32 = 3;
/// The first and the longest wait before a peer is dialed again.
pub const BACKOFF_MIN: Duration = Duration::from_secs(5);
pub const BACKOFF_MAX: Duration = Duration::from_secs(60);
/// How long a peer stays ready after the tick saw a warm leg to it.
pub const READY_HOLD: Duration = Duration::from_secs(3);
/// How soon a peer that answered busy is asked again (while it is not ready
/// the relay's task looks then, else at its next tick).
pub const NOT_YET: Duration = Duration::from_millis(500);
/// The same for its first busy answers in a row, [`SOON`] of them: a box that
/// starts is ready within a second or two, and until this box knows it every
/// new connection to its devices passes unsplit to its end.
const NOT_YET_SOON: Duration = Duration::from_millis(100);
const SOON: u32 = 50;
/// A peer whose legs all ended at once is asked by the daemon's probes this
/// often, for so long, until it started again or answers a hello
/// ([`Legs::lost`]): a server that starts again knows where a client is only
/// from the client's requests, and without them its tunnel stays down until
/// the next one is due. (An answer alone ends nothing: a daemon that stops
/// closes its legs first, and answers probes for most of a second after
/// that.)
const LOST_ASK: Duration = Duration::from_millis(400);
const LOST_FOR: Duration = Duration::from_secs(20);
/// The daemon's probes of a peer went unanswered for a while where two
/// answers are this far apart: two in a row were lost (one every
/// [`crate::probe::RTT_INTERVAL`]).
const SILENCE: Duration = Duration::from_millis(12_500);
/// How long after its hello a warm leg may take for its joins (they come
/// within a round trip or two): one that lacks a lane then is a fallback
/// or goes (where the kernel does not list its subflows, it counts as
/// having them then).
pub const SETTLE: Duration = Duration::from_secs(3);
/// How long a split looks again at a warm leg whose joins may still come
/// where no leg has every lane (or, at a lane server, for the pool's
/// refill), and how often.
pub const TAKE_PATIENCE: Duration = Duration::from_millis(250);
const TAKE_LOOK: Duration = Duration::from_millis(10);
/// How long a split that waits for a leg waits at most for a change
/// before it looks again, where the path manager's events wake it (in case
/// an event does not come).
const TAKE_BACKSTOP: Duration = Duration::from_millis(50);
/// How long the warm legs of a peer do not rest ([`Pool::rests`]) after a
/// sign that it may be gone or started anew: until their keepalive found out
/// (idle for [`sock::KEEPALIVE`], then its count of intervals).
const WARY: Duration = Duration::from_secs(60);
/// How often a leg waiting for a split checks that this box still serves
/// its peer.
const SERVE_CHECK: Duration = Duration::from_secs(1);
/// How often the listener's thread looks whether its claim ended.
const LISTEN_LOOK: Duration = Duration::from_millis(250);

/// A warm leg: an MPTCP connection to `peer` whose hello it answered.
#[derive(Debug)]
pub struct Leg {
    pub stream: TcpStream,
    pub peer: Ipv4Addr,
    /// Since when it stands (its hello was answered with OK).
    pub since: Instant,
    /// Since when its congestion control goes by the round trip it has:
    /// since it stands, or since its split took it where it began anew then
    /// ([`begin_rested`]).
    pub measured: std::time::Instant,
    /// It had its subflows at the last tick ([`Joins::Complete`], or
    /// [`Joins::Unknown`]).
    pub settled: bool,
    /// The lanes of the tunnel when it was dialed (its routes and joins
    /// are theirs).
    lanes: u8,
    /// It was dialed beyond a pool full of fallbacks ([`Dial::Probe`]),
    /// and the pool has not taken it as one of its own yet.
    probe: bool,
    /// Its keepalive is that of a leg at rest ([`Pool::rests`]).
    rests: bool,
}

/// The legs of a run.
#[derive(Debug)]
pub struct Legs {
    state: Arc<Mutex<State>>,
    /// Ends every task of the legs of a claim (the listener's, the dials,
    /// the accepted legs) when it changes.
    epoch: watch::Sender<u64>,
    /// The path manager's events wake the splits that wait for a leg
    /// ([`Self::watch_events`]).
    events: Arc<AtomicBool>,
}

#[derive(Debug, Default)]
struct State {
    /// The inner address the legs are at.
    own: Option<Ipv4Addr>,
    /// The listener's thread runs ([`accept`]; it ends with the epoch).
    listening: bool,
    /// Why the listener is not there (logged once).
    listener_told: Option<String>,
    /// The peers the listener takes.
    allowed: BTreeSet<Ipv4Addr>,
    /// The pools by peer.
    pools: BTreeMap<Ipv4Addr, Pool>,
    /// The legs each peer opened that this box holds, until their split
    /// runs or they go ([`Held`]).
    held: BTreeMap<Ipv4Addr, usize>,
    /// The legs of each peer reset since the start because it had as many
    /// splits and legs with this box as it may (for the status).
    capped: BTreeMap<Ipv4Addr, u64>,
    /// The warm legs to each peer closed since the start because they
    /// lacked a lane (for the status).
    replaced: BTreeMap<Ipv4Addr, u64>,
    /// The splits, where they run.
    splitter: Option<Weak<Splitter>>,
    /// Every network VLAN has its veth: splits are taken
    /// ([`Legs::made`]).
    made: bool,
    /// The settings of the last tick, and whether its guards were in place
    /// (for the dials of a split's refill).
    settings: Option<Settings>,
    guarded: bool,
    /// Wakes the splits that wait for a leg ([`Legs::take`]): a dial
    /// ended, a tick judged the legs, the path manager told of an event.
    /// And the relay's task, where a peer that is not ready waits for its
    /// tick ([`super::spawn`]).
    changed: Arc<Stir>,
}

#[derive(Debug)]
struct Pool {
    legs: Vec<Leg>,
    /// The lanes of the tunnel (lane 0 included), as the last tick had
    /// them.
    lanes: u8,
    /// This box is the peer's lane client (it joins the peer's
    /// announcements; the peer's joins are refused here).
    client: bool,
    /// The ticks in a row that found a leg lacking a lane (until one has
    /// every lane).
    lacking: u32,
    /// The legs that lack a lane kept for splits where no leg has every
    /// lane, the one with the most lanes first, each with its subflows per
    /// lane port ([`plan`]). They count for the pool's size.
    fallbacks: Vec<(Leg, Vec<usize>)>,
    /// The log said the pool is degraded.
    told_degraded: bool,
    /// Dials under way.
    dialing: usize,
    /// Splits that wait for a leg ([`Legs::take`]): the pool dials one
    /// more for each.
    waiting: usize,
    /// The wait after a failed dial, and when the next may start.
    backoff: Duration,
    next_dial: Instant,
    /// The last dial that told something of the peer was answered with OK,
    /// and nothing says since that it is away ([`Self::drop_ended`],
    /// [`Self::probed`]): the pool dials every leg it lacks at once, else
    /// one at a time.
    answers: bool,
    /// When it answered so after it had not: it is there (again).
    back: Option<Instant>,
    /// It answered a hello since it was last away ([`Self::gone`]).
    there: bool,
    /// When no leg to it was left while it was `there` (it restarts,
    /// mostly), until it started again or its relay is heard; and when it was
    /// asked last ([`Legs::lost`]).
    lost: Option<Instant>,
    lost_asked: Option<Instant>,
    /// How often in a row it was busy since it last did.
    busy: u32,
    /// When the last such dial ended ([`Self::refused`]).
    told: Option<Instant>,
    /// When the peer's last hello came, and until when none ends a wait
    /// ([`Self::heard`]).
    heard: Option<Instant>,
    heard_until: Instant,
    /// When the daemon's probes of the peer were last answered
    /// ([`Self::probed`]).
    probed: Option<std::time::Instant>,
    /// The starts of the peer's daemon at the last tick
    /// ([`Self::started`]).
    starts: Option<u32>,
    /// When it saw a new one.
    began: Option<Instant>,
    /// Until when the warm legs do not rest ([`Self::rests`]).
    wary: Instant,
    /// The lanes beyond 0 that were live at the last tick.
    live: BTreeSet<u8>,
    /// When the next leg that looks for one with every lane may be dialed
    /// beyond a pool full of fallbacks ([`replace_wait`]).
    replace_after: Instant,
    ready_until: Option<Instant>,
    /// The last failure (logged once until a dial succeeds).
    failed: Option<String>,
    /// The log said it is ready.
    told_ready: bool,
    /// The peer answered a hello with OK or busy, or its own came: it
    /// relays.
    capable: bool,
    /// What the peer takes, as its last OK to a hello said (`None`: no OK
    /// yet).
    takes: Option<Takes>,
    /// The splits to the peer begun lately: the pool's size where the
    /// environment sets none.
    demand: Demand,
}

/// The splits to a peer begun lately ([`Demand::size`]).
#[derive(Debug)]
struct Demand {
    /// When the splits of the last second began ([`relay::POOL_MAX`] of
    /// them at most: more do not count).
    recent: VecDeque<Instant>,
    /// Per minute (its start, the oldest first, within
    /// [`relay::POOL_HOLD`]): the most splits begun within a second.
    peaks: VecDeque<(Instant, usize)>,
}

/// The time a split counts among those begun within a second, and the
/// time a peak of [`Demand`] stands for.
const SECOND: Duration = Duration::from_secs(1);
const MINUTE: Duration = Duration::from_secs(60);

impl Demand {
    /// As if [`relay::POOL_DEFAULT`] splits had begun at once at `now`.
    fn new(now: Instant) -> Self {
        Self {
            recent: VecDeque::new(),
            peaks: VecDeque::from([(now, relay::POOL_DEFAULT)]),
        }
    }

    /// A split began at `now`.
    fn begun(&mut self, now: Instant) {
        while self
            .recent
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= SECOND)
            || self.recent.len() >= relay::POOL_MAX
        {
            self.recent.pop_front();
        }
        self.recent.push_back(now);
        let n = self.recent.len();
        match self.peaks.back_mut() {
            Some((start, peak)) if now.saturating_duration_since(*start) < MINUTE => {
                *peak = (*peak).max(n);
            }
            _ => self.peaks.push_back((now, n)),
        }
        while self
            .peaks
            .front()
            .is_some_and(|(start, _)| now.saturating_duration_since(*start) >= relay::POOL_HOLD)
        {
            self.peaks.pop_front();
        }
    }

    /// The warm legs the pool keeps at `now`: the most splits begun within
    /// a second over the last [`relay::POOL_HOLD`], [`relay::POOL_MIN`] to
    /// [`relay::POOL_MAX`].
    fn size(&self, now: Instant) -> usize {
        self.peaks
            .iter()
            .filter(|(start, _)| now.saturating_duration_since(*start) < relay::POOL_HOLD)
            .map(|(_, peak)| *peak)
            .max()
            .unwrap_or(0)
            .clamp(relay::POOL_MIN, relay::POOL_MAX)
    }
}

impl Pool {
    fn new(now: Instant, lanes: u8, client: bool) -> Self {
        Self {
            legs: Vec::new(),
            lanes,
            client,
            lacking: 0,
            fallbacks: Vec::new(),
            told_degraded: false,
            dialing: 0,
            waiting: 0,
            backoff: BACKOFF_MIN,
            next_dial: now,
            answers: false,
            back: None,
            there: false,
            lost: None,
            lost_asked: None,
            busy: 0,
            told: None,
            heard: None,
            heard_until: now,
            probed: None,
            starts: None,
            began: None,
            wary: now + WARY,
            live: BTreeSet::new(),
            replace_after: now,
            ready_until: None,
            failed: None,
            told_ready: false,
            capable: false,
            takes: None,
            demand: Demand::new(now),
        }
    }

    /// The warm legs it keeps at `now` with `settings`: as the environment
    /// sets, else by the splits begun lately ([`Demand::size`]).
    fn size(&self, settings: Settings, now: Instant) -> usize {
        settings.pool.unwrap_or_else(|| self.demand.size(now))
    }

    /// Closes the oldest legs with their subflows beyond `size` (with the
    /// fallbacks), while no split waits: the pool needs fewer now. (Young
    /// legs, probes and fallbacks are [`plan`]'s.)
    fn trim(&mut self, peer: Ipv4Addr, size: usize) {
        if self.waiting > 0 {
            return;
        }
        let mut settled = self.legs.iter().filter(|l| l.settled).count();
        while settled + self.fallbacks.len() > size {
            let Some(i) = self.legs.iter().position(|l| l.settled) else {
                break;
            };
            let l = self.legs.remove(i);
            sock::abort(&l.stream);
            settled -= 1;
            debug!(
                "Lane relay: a warm leg to {peer} is closed: the pool keeps {size} now (its splits began fewer at once lately)"
            );
        }
    }

    /// Every leg of the pool closed, its fallbacks too.
    fn abort_all(&self) {
        for l in self
            .legs
            .iter()
            .chain(self.fallbacks.iter().map(|(l, _)| l))
        {
            sock::abort(&l.stream);
        }
    }

    /// This box's role toward `peer`. Where it changed, the warm legs go
    /// (the pool dials them anew): their lanes are at the ports of the box
    /// that was the lane server, which gives them up once no leg has one
    /// there ([`super::setup`]). The legs of the splits that run stay.
    fn turn(&mut self, peer: Ipv4Addr, client: bool) {
        if self.client == client {
            return;
        }
        self.client = client;
        self.abort_all();
        let gone = self.legs.len() + self.fallbacks.len();
        self.legs.clear();
        self.fallbacks.clear();
        debug!(
            "Lane relay: this box is the lane {} of {peer} now: {gone} warm legs dialed anew",
            if client { "client" } else { "server" }
        );
    }

    /// A split may take a leg (one with its subflows, or a fallback).
    fn usable(&self) -> bool {
        !self.fallbacks.is_empty() || self.legs.iter().any(|l| l.settled)
    }

    /// The peer is not ready, and a leg to it may still get its joins.
    fn joining(&self) -> bool {
        !self.told_ready && self.legs.iter().any(|l| !l.settled)
    }

    /// Its legs: the warm ones, the fallbacks, the dials under way.
    fn legs(&self) -> usize {
        self.legs.len() + self.fallbacks.len() + self.dialing
    }

    /// Degraded: splits take only fallbacks, the best of which lacks these
    /// lanes.
    fn degraded(&self) -> Option<String> {
        if self.legs.iter().any(|l| l.settled) {
            return None;
        }
        self.fallbacks.first().map(|(_, c)| lacks(c, self.lanes))
    }

    /// What the pool holds, for [`dial_for`].
    fn shape(&self) -> Shape {
        Shape {
            legs: self.legs.len(),
            young: self.legs.iter().filter(|l| !l.settled).count(),
            fallbacks: self.fallbacks.len(),
            dialing: self.dialing,
            waiting: self.waiting,
        }
    }

    /// What the pool dials at `now`: what it lacks ([`dials`]), but one leg
    /// at a time while the peer does not answer (one that is away costs one
    /// try per wait, not one per leg).
    fn wants(&self, settings: Settings, now: Instant) -> Vec<Dial> {
        let mut wanted = dials(
            self.shape(),
            self.size(settings, now),
            now < self.next_dial,
            now < self.replace_after,
        );
        if !self.answers {
            wanted.truncate(1usize.saturating_sub(self.dialing));
        }
        wanted
    }

    /// The legs of the pool that ended go. Where none is left the peer may
    /// be gone (it restarts): one dial asks first.
    fn drop_ended(&mut self, now: Instant) {
        let before = self.legs.len() + self.fallbacks.len();
        self.legs.retain(|l| sock::alive(&l.stream));
        self.fallbacks.retain(|(l, _)| sock::alive(&l.stream));
        let left = self.legs.len() + self.fallbacks.len();
        if left == 0 && before > 0 {
            self.answers = false;
            self.gone(now);
        }
    }

    /// The peer may be away at `now`: its legs ended, or it refused a dial
    /// (of a pool that refills, a moment before its legs count as ended).
    /// Where none is left it is asked on ([`Self::is_lost`]).
    fn gone(&mut self, now: Instant) {
        let left = !self.legs.is_empty() || !self.fallbacks.is_empty();
        if !left && std::mem::take(&mut self.there) {
            (self.lost, self.lost_asked) = (Some(now), None);
        }
    }

    /// It is asked on at `now` ([`Legs::lost`]): only a client asks (a server's own requests do not
    /// find a client that is somewhere else now, and a client that starts
    /// asks by itself).
    fn is_lost(&self, now: Instant) -> bool {
        self.client
            && self
                .lost
                .is_some_and(|at| now.saturating_duration_since(at) < LOST_FOR)
    }

    /// The peer answered a hello with OK.
    fn answered(&mut self, now: Instant) {
        self.told = Some(now);
        self.capable = true;
        if !self.answers {
            self.back = Some(now);
        }
        self.answers = true;
        (self.there, self.lost) = (true, None);
        self.busy = 0;
        self.backoff = BACKOFF_MIN;
        self.next_dial = now;
        self.heard_until = now;
    }

    /// The peer answered a hello with busy: it relays, but does not serve
    /// this box's splits yet (the relay's blocks are not yet in its
    /// tunnel's programs).
    fn busy(&mut self, now: Instant) {
        self.told = Some(now);
        self.capable = true;
        self.answers = false;
        (self.there, self.lost) = (true, None);
        self.backoff = BACKOFF_MIN;
        self.busy = self.busy.saturating_add(1);
        let soon = self.busy <= SOON;
        let next = now + if soon { NOT_YET_SOON } else { NOT_YET };
        // (Its answers to the splits' own dials do not put off the pool's.)
        self.next_dial = if self.next_dial > now {
            self.next_dial.min(next)
        } else {
            next
        };
        self.heard_until = now;
    }

    /// A dial that began at `began` got no answer, or was refused: how long
    /// the next waits. `None` where another dial ended since it began: those
    /// of a round all say the same, and each would double the wait.
    fn refused(&mut self, began: Instant, now: Instant) -> Option<Duration> {
        if self.told.is_some_and(|t| began < t) {
            return None;
        }
        self.told = Some(now);
        self.answers = false;
        self.gone(now);
        let wait = self.backoff;
        self.next_dial = now + wait;
        self.backoff = (wait * 2).min(BACKOFF_MAX);
        // (Its hello came while this dial waited for an answer.)
        if self.heard.is_some_and(|h| h >= began) {
            self.end_wait(now);
        }
        Some(self.next_dial.saturating_duration_since(now))
    }

    /// A hello of the peer came: it relays, and its listener runs (a box
    /// listens before it dials). So a wait after a failed dial ends
    /// ([`Self::end_wait`]).
    fn heard(&mut self, now: Instant) {
        self.capable = true;
        self.lost = None;
        self.heard = Some(now);
        self.wary = now + WARY;
        self.end_wait(now);
    }

    /// The last answer to the daemon's probes of the peer came at `at`:
    /// after a [`SILENCE`] the path is back (or the peer), and a wait after
    /// a failed dial ends. (A box that starts answers them some seconds
    /// before it takes legs: this does not keep its hello from ending the
    /// wait once more.) In a silence the peer is away: its legs end one by
    /// one, and the pool asks with one dial at a time.
    fn probed(&mut self, at: std::time::Instant, now: Instant) {
        let last = self.probed.replace(at);
        if last.is_some_and(|last| at.saturating_duration_since(last) >= SILENCE) {
            self.next_dial = self.next_dial.min(now);
            self.wary = now + WARY;
        }
        if now.into_std().saturating_duration_since(at) >= SILENCE {
            (self.answers, self.there) = (false, false);
            self.wary = now + WARY;
        }
    }

    /// The daemon's probes saw the peer's daemon start `starts` times: one
    /// more, and the legs of before have no other end any more. (Mostly its
    /// hello says so first. But it may start without the relay, or without
    /// reaching this box for a while, and be back before a [`SILENCE`].)
    fn started(&mut self, starts: u32, now: Instant) {
        if self.starts.replace(starts).is_some_and(|s| s != starts) {
            // (It knows from that probe where this box is.)
            self.lost = None;
            self.began = Some(now);
            self.wary = now + WARY;
        }
    }

    /// Whether the warm legs of the peer rest at `now`: it answers the
    /// daemon's probes, and for [`WARY`] there was no sign that it was away
    /// or that it is another one now (a running one sends hellos too, with
    /// every leg it dials).
    fn rests(&self, now: Instant) -> bool {
        now >= self.wary
            && self
                .probed
                .is_some_and(|at| now.into_std().saturating_duration_since(at) < SILENCE)
    }

    /// The warm legs rest, or no longer do ([`Self::rests`]).
    fn rest(&mut self, now: Instant) {
        let rests = self.rests(now);
        let fallbacks = self.fallbacks.iter_mut().map(|(l, _)| l);
        for l in self.legs.iter_mut().chain(fallbacks) {
            rest(&l.stream, &mut l.rests, rests);
        }
    }

    /// The wait after a failed dial ends at `now`: the next tick dials. Only
    /// once per wait: where the peer reaches this box but not the other way
    /// round, its hellos (one for every split of its own) must not have this
    /// box dial every second. (A wait of [`NOT_YET`] at most ends by itself
    /// and does not count: that after busy.)
    fn end_wait(&mut self, now: Instant) {
        if now + NOT_YET < self.next_dial && now >= self.heard_until {
            self.next_dial = now;
            self.heard_until = now + self.backoff;
        }
    }

    /// A leg got every lane (a tick saw it, or a split took it first): the
    /// count of ticks that found legs lacking a lane, and its wait, start
    /// anew.
    fn completed(&mut self, now: Instant) {
        self.lacking = 0;
        self.replace_after = now;
    }

    /// A look at the subflows of the warm legs to `peer` and of the
    /// fallbacks ([`judge`]), and what becomes of each in a pool of `size`
    /// legs ([`plan`]). How many went because they lacked a lane.
    fn check(&mut self, peer: Ipv4Addr, now: Instant, size: usize) -> u32 {
        let lanes = self.lanes;
        // (Those that ended go first; the fallbacks come after the legs.)
        self.drop_ended(now);
        let mut legs = std::mem::take(&mut self.legs);
        let first_fallback = legs.len();
        legs.extend(
            std::mem::take(&mut self.fallbacks)
                .into_iter()
                .map(|(l, _)| l),
        );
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
                fallback: i >= first_fallback,
                probe: l.probe,
            })
            .collect();
        let plan = plan(&seen, lanes, self.lacking, size);
        if plan.completed {
            self.completed(now);
        }
        self.lacking = plan.lacking;
        if plan.counted {
            self.replace_after = self.replace_after.max(now + replace_wait(plan.lacking));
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
                    l.probe &= !settled;
                    self.legs.push(l);
                }
                Fate::Fallback => {
                    l.probe = false;
                    if !s.fallback {
                        debug!(
                            "Lane relay: a warm leg to {peer} does not have one subflow on every lane {age:.1} s after its hello ({}): kept as a fallback",
                            lacks(&counts, lanes)
                        );
                    }
                    self.fallbacks.push((l, counts));
                }
                Fate::Lacks => {
                    sock::abort(&l.stream);
                    gone += 1;
                    debug!(
                        "Lane relay: a warm leg to {peer} does not have one subflow on every lane {age:.1} s after its hello ({}): closed",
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
                        "Lane relay: a fallback leg to {peer} is closed ({}): a better leg takes its place",
                        lacks(&counts, lanes)
                    );
                }
                Fate::Surplus => {
                    sock::abort(&l.stream);
                    debug!(
                        "Lane relay: a warm leg to {peer} is closed: those it was to replace have every lane themselves now"
                    );
                }
            }
        }
        // (A stable sort: among equals, the order of the plan.)
        self.fallbacks
            .sort_by_key(|(_, c)| Reverse(covered(c, lanes).unwrap_or(0)));
        gone
    }
}

/// The keepalive of a warm leg where it changes ([`Pool::rests`]).
fn rest(stream: &TcpStream, was: &mut bool, rests: bool) {
    if *was == rests {
        return;
    }
    *was = rests;
    let keepalive = if rests {
        sock::KEEPALIVE_REST
    } else {
        sock::KEEPALIVE
    };
    if let Err(e) = sock::keepalive(stream, keepalive) {
        debug!("Lane relay: the keepalive of a warm leg: {e}");
    }
}

/// Waits until there is something to read on a waiting leg, or its end. Not
/// [`TcpStream::readable`]: that only says what the last read left behind,
/// and a read that filled its buffer (the hello's) leaves "readable" there
/// with nothing more to read, so that it returns at once.
async fn something_to_read(stream: &TcpStream) {
    let _ = stream
        .async_io(Interest::READABLE, || {
            if sock::alive(stream) {
                Err(std::io::ErrorKind::WouldBlock.into())
            } else {
                Ok(())
            }
        })
        .await;
}

/// Why a dial failed, and whether the peer relays all the same (it
/// answered busy).
pub(super) struct DialError {
    pub why: String,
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
        let lane = relay::subflow_of_ports(s.local, s.remote);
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
/// (`counts` per lane port), where it may be a fallback: none twice and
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
    /// It is one of the pool's fallbacks.
    fallback: bool,
    /// It was dialed to replace one ([`Leg::probe`]).
    probe: bool,
}

/// What becomes of a warm leg at a tick ([`plan`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fate {
    /// It stays in the pool; a split may take it now (`settled`) or not
    /// yet.
    Stays { settled: bool },
    /// It is (or stays) a fallback.
    Fallback,
    /// It lacks a lane and finds no room among the fallbacks: closed
    /// (counted).
    Lacks,
    /// It was dialed for another count of lanes: closed, uncounted.
    Stale,
    /// A fallback that finds no room any more: closed, uncounted.
    Spare,
    /// It has every lane, and so have as many others as the pool holds,
    /// without it: closed, uncounted.
    Surplus,
}

/// What a tick does with the warm legs of a pool ([`plan`]).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Plan {
    /// The fate of each leg seen, in their order.
    fates: Vec<Fate>,
    /// The ticks in a row that found a leg lacking a lane, now.
    lacking: u32,
    /// This tick found one (the wait before the next probe grows).
    counted: bool,
    /// A leg got every lane (the count and its wait start anew).
    completed: bool,
}

/// A leg found so got every lane since the pool last looked (`settled`:
/// it had them then).
fn completes(found: &Joins, settled: bool) -> bool {
    *found == Joins::Complete && !settled
}

/// What a tick does with the warm legs `seen` of a pool of `size` legs
/// (its fallbacks among them) of a tunnel of `lanes` lanes, after `lacking`
/// ticks in a row that found one lacking a lane:
/// - one dialed for another count of lanes goes, uncounted;
/// - one with its subflows, or whose joins may still come, stays; one that
///   got every lane (newly, or a fallback) starts the count anew. One
///   dialed to replace a fallback goes instead where it has its subflows
///   and the pool is full of such legs without it (the fallback got its
///   joins as well);
/// - the tick raises the count by one where legs other than the fallbacks
///   lack a lane, however many;
/// - of those that lack a lane, the ones with the most lanes ([`covered`];
///   among equals the fallbacks there were, then the oldest) are the
///   fallbacks, as many as the legs with their subflows leave room for
///   (legs whose joins may still come take none); the other fallbacks go
///   uncounted, the other legs counted.
fn plan(seen: &[Seen], lanes: u8, lacking: u32, size: usize) -> Plan {
    let current = |s: &Seen| s.lanes == lanes;
    let completed = seen.iter().any(|s| {
        current(s) && (completes(&s.found, s.settled) || (s.fallback && s.found == Joins::Complete))
    });
    let counted = seen
        .iter()
        .any(|s| current(s) && !s.fallback && matches!(s.found, Joins::Lacking(_)));
    let mut now = if completed { 0 } else { lacking };
    if counted {
        now = now.saturating_add(1);
    }
    let whole = seen
        .iter()
        .filter(|s| current(s) && s.found.usable())
        .count();
    let mut ranked: Vec<_> = seen
        .iter()
        .enumerate()
        .filter(|(_, s)| current(s))
        .filter_map(|(i, s)| match &s.found {
            Joins::Lacking(c) => covered(c, lanes).map(|n| ((n, s.fallback, Reverse(i)), i)),
            _ => None,
        })
        .collect();
    ranked.sort_by_key(|(key, _)| Reverse(*key));
    let kept: BTreeSet<usize> = ranked
        .iter()
        .take(size.saturating_sub(whole))
        .map(|(_, i)| *i)
        .collect();
    let fates = seen
        .iter()
        .enumerate()
        .map(|(i, s)| match &s.found {
            _ if !current(s) => Fate::Stale,
            Joins::Lacking(_) if kept.contains(&i) => Fate::Fallback,
            Joins::Lacking(_) if s.fallback => Fate::Spare,
            Joins::Lacking(_) => Fate::Lacks,
            found if s.probe && found.usable() && whole > size => Fate::Surplus,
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

/// What a pool holds ([`dial_for`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Shape {
    /// Its legs (not the fallbacks), and those of them not judged yet.
    legs: usize,
    young: usize,
    /// Its fallbacks.
    fallbacks: usize,
    /// Its dials under way.
    dialing: usize,
    /// The splits that wait for a leg of it.
    waiting: usize,
}

/// Why a pool dials ([`dial_for`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Dial {
    /// It holds fewer legs than its size (splits took them), or splits
    /// wait for one.
    Refill,
    /// It is full, but of fallbacks: one leg more looks for one with every
    /// lane.
    Probe,
}

/// Whether a pool of `size` legs that holds `shape` dials now: to refill
/// it (one leg more for each split that waits for one), unless the backoff
/// of a failed dial waits (`backoff`); else, where it is full but holds
/// fallbacks, no dial is under way and every leg of it is judged, to probe,
/// unless the wait after legs lacking a lane waits too (`probe_wait`).
fn dial_for(shape: Shape, size: usize, backoff: bool, probe_wait: bool) -> Option<Dial> {
    if backoff {
        return None;
    }
    if shape.legs + shape.fallbacks + shape.dialing < size + shape.waiting {
        return Some(Dial::Refill);
    }
    (shape.fallbacks > 0 && shape.dialing == 0 && shape.young == 0 && !probe_wait)
        .then_some(Dial::Probe)
}

/// The dials a pool of `size` legs that holds `shape` starts now
/// ([`dial_for`] until it wants none): every leg it lacks at once, else
/// the one probe.
fn dials(mut shape: Shape, size: usize, backoff: bool, probe_wait: bool) -> Vec<Dial> {
    let mut started = Vec::new();
    while let Some(why) = dial_for(shape, size, backoff, probe_wait) {
        started.push(why);
        shape.dialing += 1;
    }
    started
}

/// What a split takes ([`pick`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Choice {
    /// The leg at this place of the pool.
    Leg(usize),
    /// The best fallback of the degraded pool.
    Fallback,
    /// Nothing yet: it looks again (a leg's joins may still come, or the
    /// pool's refill).
    Wait,
    /// Nothing: the split dials a leg of its own.
    Nothing,
}

/// What a split takes among the legs found so (in the pool's order, oldest
/// first), where the pool has a fallback (`fallback`), it may wait for the
/// pool's refill (`refill`: a dial is under way and this box is the lane
/// server, the passive end of a leg it dials) and the split may still wait
/// (`patient`): the newest leg with its subflows; else, while patient,
/// nothing yet where a leg's joins may still come; else the fallback; else
/// the oldest leg whose joins may still come; else, while patient, nothing
/// yet where it may wait for the refill; never one that lacks a lane.
fn pick(found: &[Joins], fallback: bool, refill: bool, patient: bool) -> Choice {
    if let Some(i) = found.iter().rposition(Joins::usable) {
        return Choice::Leg(i);
    }
    match found.iter().position(|j| *j == Joins::Pending) {
        Some(_) if patient => Choice::Wait,
        _ if fallback => Choice::Fallback,
        Some(i) => Choice::Leg(i),
        None if refill && patient => Choice::Wait,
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
/// `lanes` lanes, in words, the lanes counted from 1 ("lane 2 has no
/// subflow, lane 3 has 2 subflows").
fn lacks(counts: &[usize], lanes: u8) -> String {
    let have = lane_count(lanes);
    let parts: Vec<String> = (0u8..)
        .zip(counts)
        .filter_map(|(lane, n)| {
            let within = usize::from(lane) < have;
            let lane = wanderlan_core::lanes::number(lane);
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
            events: Arc::default(),
        }
    }

    /// Wakes the splits that wait for a leg at every event of the path
    /// manager (its multicast group `group`), in a thread of its own while
    /// the legs are there; an error where it cannot (they look every
    /// [`TAKE_LOOK`] then).
    pub fn watch_events(&self, group: u32) -> std::io::Result<()> {
        let fd = super::pm_events::subscribe(group)?;
        let changed = Arc::downgrade(&self.lock().changed);
        let on = self.events.clone();
        on.store(true, Ordering::Relaxed);
        let started = std::thread::Builder::new()
            .name("wl-relay-pm".into())
            .spawn(move || {
                if let Err(e) = super::pm_events::run(&fd, &changed) {
                    debug!(
                        "Lane relay: the path manager's events: {e}; a split that waits for a leg looks every {} ms",
                        TAKE_LOOK.as_millis()
                    );
                }
                on.store(false, Ordering::Relaxed);
            });
        if let Err(e) = started {
            self.events.store(false, Ordering::Relaxed);
            return Err(e);
        }
        Ok(())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        lock(&self.state)
    }

    /// What wakes the relay's task before its next tick.
    pub fn stir(&self) -> Arc<Stir> {
        self.lock().changed.clone()
    }

    /// The splits that take the split headers of the legs the peers open.
    pub fn set_splitter(&self, splitter: Weak<Splitter>) {
        self.lock().splitter = Some(splitter);
    }

    /// The network VLANs of `peers` have their veths, or not all of them yet:
    /// until then a hello is answered busy, though the peer's tunnel has the
    /// relay's blocks already. (A VLAN that comes later is no reason: the
    /// splits of the others run.)
    pub fn made(&self, made: bool) {
        self.lock().made = made;
    }

    /// The legs as `input` wants them (`None`: none at all); `guarded`:
    /// the guards are in place (else nothing new listens or dials).
    pub fn tick(&self, input: Option<&NetInput>, settings: Settings, guarded: bool) {
        let own = input.map(|i| i.own);
        let mut s = self.lock();
        if s.own != own {
            // Another claim, another address, or none: everything of the
            // old goes (its legs reset, while their routes are there).
            // (The listener's thread ends within a look.)
            s.listening = false;
            for pool in std::mem::take(&mut s.pools).into_values() {
                pool.abort_all();
            }
            s.listener_told = None;
            s.own = own;
            s.made = false;
            self.epoch.send_modify(|e| *e += 1);
        }
        s.settings = Some(settings);
        s.guarded = guarded && input.is_some();
        let Some(input) = input else {
            s.allowed.clear();
            return;
        };
        s.allowed = input.peers.iter().map(|p| p.inner).collect();
        if !s.listening && guarded {
            let at = SocketAddrV4::new(input.own, PORT_FIRST);
            let started = sock::listen(at, settings.nodelay.msk)
                .and_then(TcpListener::into_std)
                .and_then(|listener| {
                    let (state, own, epoch) =
                        (self.state.clone(), input.own, self.epoch.subscribe());
                    let rt = tokio::runtime::Handle::current();
                    std::thread::Builder::new()
                        .name("wl-relay-legs".into())
                        .spawn(move || accept(&listener, &state, own, settings, &epoch, &rt))
                });
            match started {
                Ok(_) => {
                    info!("Lane relay: legs are taken at {at}");
                    s.listener_told = None;
                    s.listening = true;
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
            let client = p.role == Role::Client;
            let pool = pools
                .entry(peer)
                .or_insert_with(|| Pool::new(now, p.subflows, client));
            pool.turn(peer, client);
            if pool.lanes != p.subflows {
                // Another count of lanes: the legs dialed for the old one
                // go at the check (uncounted), the count of ticks with legs
                // lacking a lane and its wait start anew.
                pool.lanes = p.subflows;
                pool.completed(now);
            }
            if let Some((at, _)) = p.probed {
                pool.probed(at, now);
            }
            pool.started(p.starts, now);
            if pool.live != p.live {
                // (A lane that came or went: the subflows on it too.)
                pool.live.clone_from(&p.live);
                pool.wary = now + WARY;
            }
            let size = pool.size(settings, now);
            let lacking = pool.check(peer, now, size);
            pool.trim(peer, size);
            pool.rest(now);
            if lacking > 0 {
                *replaced.entry(peer).or_default() += u64::from(lacking);
            }
            match (pool.degraded(), pool.told_degraded) {
                (Some(d), false) => {
                    info!(
                        "Lane relay: {peer} is degraded: no warm leg has one subflow on every lane, splits take the one with the most ({d}) while the pool looks for one"
                    );
                    pool.told_degraded = true;
                }
                (None, true) => {
                    info!("Lane relay: {peer} is degraded no more");
                    pool.told_degraded = false;
                }
                _ => {}
            }
            // Ready with a leg that has its subflows, or a fallback; a leg
            // whose joins may still come keeps it so (one that refills what
            // a split took).
            let young = pool.legs.iter().any(|l| !l.settled);
            let held = pool.ready_until.is_some_and(|u| u > now);
            if !(pool.usable() || (held && young)) {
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
                        .or(pool.fallbacks.first().map(|(l, _)| l))
                        .and_then(|l| sock::info(&l.stream));
                    info!(
                        "Lane relay: {peer} is ready ({} warm legs{}){}",
                        pool.legs.len() + pool.fallbacks.len(),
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
            if guarded {
                self.refill(pool, input.own, peer, settings, now);
            }
        }
        // (A leg judged complete, one gone.)
        s.changed.joins(s.pools.values().any(Pool::joining));
        s.changed.looked();
    }

    /// Dials what the pool of `peer` lacks now ([`Pool::wants`]), each dial
    /// in a task of its own that puts its leg into the pool.
    fn refill(
        &self,
        pool: &mut Pool,
        own: Ipv4Addr,
        peer: Ipv4Addr,
        settings: Settings,
        now: Instant,
    ) {
        for why in pool.wants(settings, now) {
            if why == Dial::Probe {
                debug!(
                    "Lane relay: a leg more to {peer} looks for one with every lane ({} fallbacks)",
                    pool.fallbacks.len()
                );
            }
            pool.dialing += 1;
            tokio::spawn(dial(
                self.state.clone(),
                own,
                peer,
                pool.lanes,
                why == Dial::Probe,
                settings,
                self.epoch.subscribe(),
            ));
        }
    }

    /// The peer relays: it answered a hello with OK or busy, or its own
    /// came (since the claim).
    pub fn capable(&self, peer: Ipv4Addr) -> bool {
        self.lock().pools.get(&peer).is_some_and(|p| p.capable)
    }

    /// Whether the peer takes the splits of IPv6 connections, as its last
    /// OK to a hello said (`None`: none came yet; one of 1.3.28 or older
    /// says no).
    pub fn takes_ipv6(&self, peer: Ipv4Addr) -> Option<bool> {
        self.takes(peer).map(|t| t.ipv6)
    }

    /// Whether the peer restores the packets of the legs without their
    /// MPTCP option, as its last OK to a hello said (`None`: none came yet;
    /// one of 1.3.31 or older says no).
    pub fn takes_headers(&self, peer: Ipv4Addr) -> Option<bool> {
        self.takes(peer).map(|t| t.headers)
    }

    /// Whether the peer tells the receive buffer of the leg of each split
    /// (it told that of its legs in its last OK to a hello; `None`: none
    /// came yet; one of 1.4.0 or older does not).
    pub fn tells_receive(&self, peer: Ipv4Addr) -> Option<bool> {
        self.takes(peer).map(|t| t.receive.is_some())
    }

    /// How many splits the peer runs with this box at once, as its last OK
    /// to a hello said (`None`: none came yet; one of 1.5.1 or older does
    /// not say it).
    pub fn share(&self, peer: Ipv4Addr) -> Option<u32> {
        self.takes(peer).and_then(|t| t.share)
    }

    fn takes(&self, peer: Ipv4Addr) -> Option<Takes> {
        self.lock().pools.get(&peer).and_then(|p| p.takes)
    }

    /// Closes the warm legs to the peers with a subflow of `stale` (by its
    /// port here and at the peer; [`super::headers::Follow::stale`]): the
    /// pool dials them anew.
    pub fn renew(&self, stale: &BTreeMap<Ipv4Addr, BTreeSet<(u16, u16)>>) {
        let mut s = self.lock();
        for (peer, ports) in stale {
            let Some(pool) = s.pools.get_mut(peer) else {
                continue;
            };
            let before = pool.legs.len();
            pool.legs.retain(|l| {
                let stays = !sock::subflows(&l.stream)
                    .is_some_and(|all| all.iter().any(|f| ports.contains(&(f.local, f.remote))));
                if !stays {
                    sock::abort(&l.stream);
                }
                stays
            });
            let closed = before - pool.legs.len();
            if closed > 0 {
                debug!(
                    "Lane relay: {closed} warm legs to {peer} began before its packets went without the MPTCP option, or before the path got smaller: dialed anew"
                );
            }
        }
    }

    /// The legs this box holds outside the splits: the warm ones and those
    /// dialed (its pools), and those the peers opened ([`Held`]).
    pub fn held(&self) -> usize {
        let s = self.lock();
        s.pools
            .values()
            .map(Pool::legs)
            .chain(s.held.values().copied())
            .sum()
    }

    /// The peer has a warm leg with its subflows, or a fallback of a
    /// degraded pool (seen within [`READY_HOLD`]).
    pub fn ready(&self, peer: Ipv4Addr) -> bool {
        let now = Instant::now();
        self.lock()
            .pools
            .get(&peer)
            .and_then(|p| p.ready_until)
            .is_some_and(|u| u > now)
    }

    /// When `peer` last answered a hello with OK after it had not (it
    /// started again, or its path is back), or for sure when it was seen to
    /// have started again (`surely`).
    pub fn back_at(&self, peer: Ipv4Addr, surely: bool) -> Option<Instant> {
        let s = self.lock();
        let pool = s.pools.get(&peer)?;
        if surely { pool.began } else { pool.back }
    }

    /// The peers whose legs all ended at once lately, and which did not start
    /// since: the daemon asks them on ([`super::split::Splitter::sample`]).
    /// While nothing is wrong there is none, and nobody is asked more often.
    pub fn any_lost(&self) -> bool {
        let now = Instant::now();
        self.lock().pools.values().any(|p| p.is_lost(now))
    }

    /// Those to ask now (each every [`LOST_ASK`]).
    pub fn lost(&self) -> Vec<Ipv4Addr> {
        let now = Instant::now();
        self.lock()
            .pools
            .iter_mut()
            .filter(|(_, p)| {
                p.is_lost(now)
                    && p.lost_asked
                        .is_none_or(|at| now.saturating_duration_since(at) >= LOST_ASK)
            })
            .map(|(peer, p)| {
                p.lost_asked = Some(now);
                *peer
            })
            .collect()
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
                    warm: p.legs.len() + p.fallbacks.len(),
                    settled: p.legs.iter().filter(|l| l.settled).count(),
                    failed: p.failed.clone(),
                    replaced: 0,
                    capped: 0,
                    lacking: p.lacking,
                    next_dial: (next > now).then(|| next - now),
                    degraded: p.degraded(),
                }
            })
            .unwrap_or_default();
        view.replaced = s.replaced.get(&peer).copied().unwrap_or_default();
        view.capped = s.capped.get(&peer).copied().unwrap_or_default();
        view
    }

    /// A warm leg to `peer`, out of its pool ([`pick`]; its subflows looked
    /// at now: one whose joins came since the tick is taken, one that lost
    /// a subflow is not; where no leg has every lane, one whose joins may
    /// still come, or at a lane server the pool's refill, is looked at
    /// again for up to [`TAKE_PATIENCE`]). The pool dials what it lacks at
    /// once.
    pub async fn take(&self, peer: Ipv4Addr) -> Option<Leg> {
        let start = Instant::now();
        if let Some(pool) = self.lock().pools.get_mut(&peer) {
            pool.demand.begun(start);
        }
        let mut waits = Waits {
            legs: self,
            peer,
            counted: false,
        };
        let changed = self.lock().changed.clone();
        loop {
            // (Woken by what changes from now on, also while it looks.)
            let changed = changed.split();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let patient = start.elapsed() < TAKE_PATIENCE;
            if let Some(mut taken) = self.take_now(peer, patient, &mut waits.counted) {
                if let Some(leg) = &mut taken {
                    let path = path(&self.state, peer);
                    leg.measured = begin_rested(&leg.stream, peer, leg.since, path);
                }
                return taken;
            }
            let look = if self.events.load(Ordering::Relaxed) {
                TAKE_BACKSTOP
            } else {
                TAKE_LOOK
            };
            let wait = TAKE_PATIENCE.saturating_sub(start.elapsed()).min(look);
            let _ = timeout(wait, changed).await;
        }
    }

    /// One look of [`Legs::take`]: what it takes (`None`: it looks again);
    /// `counted`: the split counts among the pool's waiting ones.
    fn take_now(&self, peer: Ipv4Addr, patient: bool, counted: &mut bool) -> Option<Option<Leg>> {
        let mut s = self.lock();
        // (As the tick would: not before the guards are in place.)
        let dial_as = if s.guarded {
            s.own.zip(s.settings)
        } else {
            None
        };
        let Some(pool) = s.pools.get_mut(&peer) else {
            return Some(None);
        };
        let lanes = pool.lanes;
        pool.drop_ended(Instant::now());
        pool.fallbacks.retain(|(l, _)| {
            // (The tick closes one of another count of lanes.)
            let stays = l.lanes == lanes;
            if !stays {
                sock::abort(&l.stream);
            }
            stays
        });
        let now = Instant::now();
        // What the pool lacks (a split took it, it ended) is dialed now,
        // not at the next tick.
        if let Some((own, settings)) = dial_as {
            self.refill(pool, own, peer, settings, now);
        }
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
        let refill = !pool.client && pool.dialing > 0;
        let taken = match pick(&found, !pool.fallbacks.is_empty(), refill, patient) {
            Choice::Leg(i) => {
                if completes(&found[i], pool.legs[i].settled) {
                    // (No tick saw it yet: a leg that got every lane all the
                    // same, lest a busy box count only those that lack one.)
                    pool.completed(now);
                }
                pool.legs.remove(i)
            }
            Choice::Fallback if !pool.fallbacks.is_empty() => pool.fallbacks.remove(0).0,
            Choice::Wait => {
                // (The pool dials one more for it, at once.)
                if !*counted {
                    *counted = true;
                    pool.waiting += 1;
                    if let Some((own, settings)) = dial_as {
                        self.refill(pool, own, peer, settings, now);
                    }
                }
                return None;
            }
            Choice::Fallback | Choice::Nothing => {
                if *counted {
                    *counted = false;
                    pool.waiting = pool.waiting.saturating_sub(1);
                }
                return Some(None);
            }
        };
        if *counted {
            *counted = false;
            pool.waiting = pool.waiting.saturating_sub(1);
        }
        if let Some((own, settings)) = dial_as {
            self.refill(pool, own, peer, settings, now);
        }
        Some(Some(taken))
    }
}

/// A split in [`Legs::take`]: where it counts among the waiting ones of
/// its peer's pool, it counts no more once it ends (however it ends).
struct Waits<'a> {
    legs: &'a Legs,
    peer: Ipv4Addr,
    counted: bool,
}

impl Drop for Waits<'_> {
    fn drop(&mut self) {
        if self.counted
            && let Some(pool) = self.legs.lock().pools.get_mut(&self.peer)
        {
            pool.waiting = pool.waiting.saturating_sub(1);
        }
    }
}

/// The pool of a peer as the status shows it ([`Legs::pool_of`]).
#[derive(Debug, Default)]
pub struct PoolView {
    /// The warm legs now (the fallbacks included), and those of them that
    /// had every lane at the last tick.
    pub warm: usize,
    pub settled: usize,
    /// Why the last dial failed (until one succeeds).
    pub failed: Option<String>,
    /// The warm legs closed since the start because they lacked a lane.
    pub replaced: u64,
    /// The legs of the peer reset since the start because it had as many
    /// splits and legs with this box as it may.
    pub capped: u64,
    /// The ticks in a row that found a leg lacking a lane.
    pub lacking: u32,
    /// How long until the pool may dial again, where it waits.
    pub next_dial: Option<Duration>,
    /// Degraded: splits take fallbacks, the best of which lacks these
    /// lanes.
    pub degraded: Option<String>,
}

fn lock(state: &Mutex<State>) -> std::sync::MutexGuard<'_, State> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Of the legs this box holds outside the splits ([`Legs::held`]), those
/// with `peer`.
fn held_with(s: &State, peer: Ipv4Addr) -> usize {
    s.pools.get(&peer).map_or(0, Pool::legs) + s.held.get(&peer).copied().unwrap_or(0)
}

/// A leg a peer opened: it counts for the peer ([`State::held`]) until
/// this drops (its split runs, or it goes).
#[derive(Debug)]
pub struct Held {
    state: Arc<Mutex<State>>,
    peer: Ipv4Addr,
    /// [`Leg::measured`], once its split came.
    pub measured: std::time::Instant,
}

impl Held {
    fn new(state: &Arc<Mutex<State>>, peer: Ipv4Addr) -> Self {
        *lock(state).held.entry(peer).or_default() += 1;
        Self {
            state: state.clone(),
            peer,
            measured: std::time::Instant::now(),
        }
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        let mut s = lock(&self.state);
        if let Some(n) = s.held.get_mut(&self.peer) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                s.held.remove(&self.peer);
            }
        }
    }
}

/// Dials a warm leg to `peer` (whose tunnel has `lanes` lanes now; `probe`:
/// [`Leg::probe`]) and puts it into its pool (where the claim is still the
/// same); wakes the splits that wait for a leg once it ends.
async fn dial(
    state: Arc<Mutex<State>>,
    own: Ipv4Addr,
    peer: Ipv4Addr,
    lanes: u8,
    probe: bool,
    settings: Settings,
    mut epoch: watch::Receiver<u64>,
) {
    let began = Instant::now();
    let at = *epoch.borrow_and_update();
    let result = tokio::select! {
        r = open(own, peer, settings) => r,
        _ = epoch.changed() => return,
    };
    let mut s = lock(&state);
    if *epoch.borrow() != at {
        return;
    }
    let State { pools, changed, .. } = &mut *s;
    let Some(pool) = pools.get_mut(&peer) else {
        return;
    };
    pool.dialing = pool.dialing.saturating_sub(1);
    // (They look once the pool took what came of it: the lock is held
    // until then.)
    changed.looked();
    let now = Instant::now();
    match result {
        Ok((stream, takes)) => {
            if let Some(why) = pool.failed.take() {
                info!("Lane relay: {peer} answers again (it did not: {why})");
            }
            if pool.takes.map(|t| t.ipv6) != Some(takes.ipv6) {
                info!(
                    "Lane relay: {peer} {} the splits of IPv6 connections",
                    if takes.ipv6 { "takes" } else { "does not take" }
                );
            }
            if pool.takes.map(|t| t.headers) != Some(takes.headers) {
                info!(
                    "Lane relay: {peer} {} the legs' packets without the MPTCP option",
                    if takes.headers {
                        "takes"
                    } else {
                        "does not take"
                    }
                );
            }
            if pool.takes.and_then(|t| t.share) != takes.share {
                debug!(
                    "Lane relay: {peer} runs {} splits with this box at once at most",
                    takes
                        .share
                        .map_or_else(|| "any number of".into(), |n| n.to_string())
                );
            }
            pool.takes = Some(takes);
            debug!(
                "Lane relay: a warm leg to {peer} ({:?}), dialed for {} ms",
                sock::info(&stream),
                now.saturating_duration_since(began).as_millis()
            );
            pool.legs.push(Leg {
                stream,
                peer,
                since: now,
                measured: now.into_std(),
                settled: false,
                lanes,
                probe,
                rests: false,
            });
            pool.answered(now);
            // (Its joins come within a round trip: the relay's task sees the
            // peer ready with them.)
            if pool.joining() {
                changed.joins(true);
                changed.now();
            }
        }
        Err(DialError { why, busy: true }) => {
            if pool.failed.as_ref() != Some(&why) {
                debug!("Lane relay: {peer} relays, not yet for this box: {why}");
            }
            pool.failed = Some(why);
            pool.busy(now);
            // (It takes legs a moment after its start.)
            if !pool.told_ready {
                let (changed, next) = (changed.clone(), pool.next_dial);
                tokio::spawn(async move {
                    tokio::time::sleep_until(next).await;
                    changed.now();
                });
            }
        }
        Err(DialError { why, busy: false }) => {
            let Some(wait) = pool.refused(began, now) else {
                return;
            };
            if pool.failed.as_ref() != Some(&why) {
                info!(
                    "Lane relay: no leg to {peer}: {why}; nothing is relayed to it, tried again in {} s",
                    wait.as_secs()
                );
                pool.failed = Some(why);
            }
        }
    }
}

/// A leg to `peer` whose hello it answered with OK, and what its OK said it
/// takes.
///
/// Every leg begins with the hello, and nothing follows before its answer:
/// the peer's kernel learns from the third packet of the handshake or the
/// first one with data that the connection is MPTCP. Where a later one
/// comes first (those two lost, or overtaken), it falls back to plain TCP
/// for good (`subflow_syn_recv_sock`), and this end with it. With a single
/// small packet out, there is no later one; where the kernel falls back all
/// the same (a pure ACK came first), the leg is closed and another dialed,
/// up to [`PLAIN_TRIES`] times.
///
/// A leg that fell back is never used: it has one lane, and on a kernel of
/// 7.3 some transfers over such legs lacked bytes without an error, where
/// segments that were sent again overlapped. (Not seen on 6.12 and 6.18 in
/// 114 of them.)
pub(super) async fn open(
    own: Ipv4Addr,
    peer: Ipv4Addr,
    settings: Settings,
) -> Result<(TcpStream, Takes), DialError> {
    for _ in 0..PLAIN_TRIES {
        let (stream, takes) = open_one(own, peer, settings).await?;
        if sock::info(&stream).is_some() {
            return Ok((stream, takes));
        }
        debug!(
            "Lane relay: a leg to {peer} became plain TCP (its first packets lost): dialed anew"
        );
        sock::abort(&stream);
    }
    Err(DialError {
        why: format!("{PLAIN_TRIES} legs in a row became plain TCP"),
        busy: false,
    })
}

/// One dial of [`open`].
async fn open_one(
    own: Ipv4Addr,
    peer: Ipv4Addr,
    settings: Settings,
) -> Result<(TcpStream, Takes), DialError> {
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
    let hello = Header::hello(id, network_id(own, peer), Some(own_receive())).encode();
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
    Ok((stream, reply.takes()))
}

/// The listener's thread: the legs of the relay's peers, each served apart
/// in a task of `rt`, until `epoch` changes or its sender is gone (the
/// listener closes within [`LISTEN_LOOK`]). A thread that waits in the
/// kernel takes a leg within microseconds, where a task of the busy
/// runtime may take milliseconds, and the kernel cannot join an
/// announcement of the peer's that comes to a leg not accepted yet
/// (`MPTcpExtMPJoinSynTxCreatSkErr`; it is echoed and never comes again):
/// the peer's announcements come a round trip or so after the leg's
/// start, well under a millisecond between boxes that are close.
fn accept(
    listener: &std::net::TcpListener,
    state: &Arc<Mutex<State>>,
    own: Ipv4Addr,
    settings: Settings,
    epoch: &watch::Receiver<u64>,
    rt: &tokio::runtime::Handle,
) {
    while matches!(epoch.has_changed(), Ok(false)) {
        if !sock::readable_within(listener, LISTEN_LOOK) {
            continue;
        }
        let (stream, from) = match listener.accept() {
            Ok(a) => a,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(e) => {
                warn!("Lane relay: accept: {e}");
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        let SocketAddr::V4(from) = from else {
            continue;
        };
        let peer = *from.ip();
        let (allowed, held, splitter) = {
            let s = lock(state);
            let splitter = s.splitter.as_ref().and_then(Weak::upgrade);
            (s.allowed.contains(&peer), held_with(&s, peer), splitter)
        };
        if !allowed {
            debug!("Lane relay: a leg from {from}, not a peer of the relay: reset");
            sock::reset_on_close(&stream);
            continue;
        }
        let (cap, splits) = splitter.map_or((SHARE_MIN + BEYOND_MIN, 0), |s| {
            (s.leg_cap(), s.splits_with(peer))
        });
        if held + splits >= cap {
            let first = {
                let mut s = lock(state);
                let n = s.capped.entry(peer).or_default();
                *n += 1;
                *n == 1
            };
            if first {
                info!(
                    "Lane relay: {peer} has {cap} splits and legs with this box, as many as a peer may: its legs beyond them are reset"
                );
            } else {
                debug!("Lane relay: a leg from {from} beyond its {cap} splits and legs: reset");
            }
            sock::reset_on_close(&stream);
            continue;
        }
        // (What the listener had may not all have come with it: set on the
        // connection, the kernel puts it on every subflow.)
        if let Err(e) = sock::leg_options(&stream, settings.nodelay.msk) {
            debug!("Lane relay: the options of a leg from {from}: {e}");
        }
        if let Err(e) = stream.set_nonblocking(true) {
            debug!("Lane relay: a leg from {from}: {e}");
            sock::reset_on_close(&stream);
            continue;
        }
        let held = Held::new(state, peer);
        let mut epoch = epoch.clone();
        let state = state.clone();
        rt.spawn(async move {
            let stream = match TcpStream::from_std(stream) {
                Ok(s) => s,
                Err(e) => {
                    debug!("Lane relay: a leg from {from}: {e}");
                    return;
                }
            };
            tokio::select! {
                () = serve(stream, peer, own, &state, held) => {}
                _ = epoch.changed() => {}
            }
        });
    }
}

/// The receive buffer of this box's legs as a hello or its OK says it
/// ([`relay::Takes::receive`]): what they are made with, as a power of two.
fn own_receive() -> u32 {
    super::memory::power_below(relay::leg_buffers().1)
}

/// A leg a peer opened (`held` for it): its hello answered, then the split
/// it waits for, whose header comes within [`HEADER_WAIT`] once its first
/// byte did.
async fn serve(
    mut stream: TcpStream,
    peer: Ipv4Addr,
    own: Ipv4Addr,
    state: &Mutex<State>,
    mut held: Held,
) {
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
            refuse(stream, Reply::new(status, id)).await;
            return;
        }
    };
    if header.kind == Kind::Split {
        split(stream, header, peer, state, held).await;
        return;
    }
    {
        let mut s = lock(state);
        let State { pools, changed, .. } = &mut *s;
        if let Some(pool) = pools.get_mut(&peer) {
            pool.heard(Instant::now());
            // (It started: this box dials it now.)
            if !pool.told_ready {
                changed.now();
            }
        }
    }
    let status = hello(state, peer);
    let splitter = lock(state).splitter.as_ref().and_then(Weak::upgrade);
    // (What this box takes: in its OK.)
    let takes = Takes {
        ipv6: super::splits_ipv6(),
        headers: wanderlan_core::sys::headers::missing().is_none(),
        receive: Some(own_receive()),
        share: splitter.map(|s| s.share()),
    };
    let reply = Reply::hello(status, header.split_id, takes);
    if status != Status::Ok {
        debug!("Lane relay: a hello of {peer} answered {}", status.as_str());
        refuse(stream, reply).await;
        return;
    }
    let _ = timeout(HEADER_WAIT, stream.write_all(&reply.encode())).await;
    debug!(
        "Lane relay: a warm leg from {peer} ({:?})",
        sock::info(&stream)
    );
    // (Dropped, it resets, while its routes are there.)
    sock::reset_on_close(&stream);
    // The split it waits for (or its end); reset where this box stops
    // serving the peer meanwhile (its pool dials anew and hears why).
    let since = Instant::now();
    let mut resting = false;
    let serving = loop {
        tokio::select! {
            // (First: a split that is there is never cut by the check.)
            biased;
            () = something_to_read(&stream) => break true,
            () = tokio::time::sleep(SERVE_CHECK) => {
                if hello(state, peer) != Status::Ok {
                    break false;
                }
                let now = Instant::now();
                let rests = lock(state).pools.get(&peer).is_some_and(|p| p.rests(now));
                rest(&stream, &mut resting, rests);
            }
        }
    };
    let r = if serving {
        let path = path(state, peer);
        held.measured = begin_rested(&stream, peer, since, path);
        rest_of_header(&mut stream, &mut b, HEADER_WAIT).await
    } else {
        debug!("Lane relay: a warm leg from {peer} reset: this box no longer serves it");
        sock::abort(&stream);
        Err(std::io::ErrorKind::ConnectionAborted.into())
    };
    if r.is_ok() {
        let (status, id) = match check(&b, peer, own) {
            Ok(h) if h.kind == Kind::Split => {
                split(stream, h, peer, state, held).await;
                return;
            }
            Ok(h) => (Status::Version, h.split_id),
            Err(e) => e,
        };
        refuse(stream, Reply::new(status, id)).await;
    }
}

/// What the path to `peer` takes now ([`Splitter::path`]; `None`: it is
/// silent, [`SILENCE`]).
fn path(state: &Mutex<State>, peer: Ipv4Addr) -> Option<Duration> {
    let splitter = lock(state).splitter.as_ref().and_then(Weak::upgrade)?;
    splitter.path(peer, SILENCE)
}

/// The split a leg waited for since `since` comes: the leg sends from now on
/// ([`sock::begin_rested`]; one that the kernel refuses goes on as it is).
/// Since when its congestion control goes by the round trip it has then.
fn begin_rested(
    leg: &TcpStream,
    peer: Ipv4Addr,
    since: Instant,
    path: Option<Duration>,
) -> std::time::Instant {
    let rest = since.elapsed();
    let anew = sock::begin_rested(leg, rest, path);
    if let (Ok(anew), true) = (&anew, rest >= sock::RESTED) {
        debug!(
            "Lane relay: a leg of {peer} that waited {} s {} (its shortest round trip {:?}, \
             the last probe {path:?})",
            rest.as_secs(),
            if *anew {
                "begins anew"
            } else {
                "goes on as it is"
            },
            sock::floor(leg),
        );
    }
    match anew {
        Ok(true) => std::time::Instant::now(),
        Ok(false) => since.into_std(),
        Err(e) => {
            debug!("Lane relay: the congestion control of a rested leg of {peer}: {e}");
            since.into_std()
        }
    }
}

/// The rest of a header whose first byte came (`b`): within `wait`
/// ([`HEADER_WAIT`]), else the leg goes.
async fn rest_of_header(
    stream: &mut TcpStream,
    b: &mut [u8; HEADER_LEN],
    wait: Duration,
) -> std::io::Result<()> {
    match timeout(wait, stream.read_exact(b)).await {
        Ok(r) => r.map(drop),
        Err(_) => Err(std::io::ErrorKind::TimedOut.into()),
    }
}

/// A split header on a leg of `peer` (`held` for it): to the splits, in a
/// task of its own (a change of the claim does not cut it); without them,
/// busy.
async fn split(
    stream: TcpStream,
    header: Header,
    peer: Ipv4Addr,
    state: &Mutex<State>,
    held: Held,
) {
    let splitter = lock(state).splitter.as_ref().and_then(Weak::upgrade);
    match splitter {
        Some(s) => {
            tokio::spawn(s.begin_b(stream, header, peer, held));
        }
        None => refuse(stream, Reply::new(Status::Busy, header.split_id)).await,
    }
}

/// The answer to a hello of `peer` ([`answer`]).
fn hello(state: &Mutex<State>, peer: Ipv4Addr) -> Status {
    let (splits, made) = {
        let s = lock(state);
        let splits = s.splitter.as_ref().and_then(Weak::upgrade).is_some();
        (splits, s.made)
    };
    answer(splits, made, || relay::attached().contains(&peer))
}

/// The answer to a hello: OK where this box serves the peer's splits now (its
/// splits run, the network VLANs have their veths, the peer's tunnel has the
/// relay's blocks in the kernel), busy where only the veths or the blocks are
/// missing, else policy.
fn answer(splits: bool, made: bool, attached: impl Fn() -> bool) -> Status {
    if !splits {
        Status::Policy
    } else if made && attached() {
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

/// Answers a header with `reply`, which refuses it, and resets the leg once
/// the peer is gone (it resets the leg itself as soon as it read the
/// answer), after [`HEADER_WAIT`] at the latest. A reset right behind the
/// answer may overtake it: the peer then sees a reset and no "busy", and
/// waits as for a box that takes no legs.
async fn refuse(mut stream: TcpStream, reply: Reply) {
    // (Also where the claim ends meanwhile.)
    sock::reset_on_close(&stream);
    let _ = timeout(HEADER_WAIT, async {
        stream.write_all(&reply.encode()).await?;
        let mut rest = [0u8; HEADER_LEN];
        while stream.read(&mut rest).await? > 0 {}
        Ok::<_, std::io::Error>(())
    })
    .await;
    sock::abort(&stream);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_header_of_another_network_or_version_is_refused() {
        let a = Ipv4Addr::new(240, 0, 0, 1);
        let b = Ipv4Addr::new(240, 0, 0, 2);
        let hello = Header::hello(7, network_id(a, b), None).encode();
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

    /// A pool sized by its splits: the most begun within a second over
    /// the hold, 2 to 8; 4 until the first hold ends.
    #[test]
    fn a_pool_is_sized_by_the_splits_begun_within_a_second() {
        let t0 = Instant::now();
        let mut d = Demand::new(t0);
        let hold = relay::POOL_HOLD;
        assert_eq!(d.size(t0), relay::POOL_DEFAULT);
        assert_eq!(d.size(t0 + hold - SECOND), relay::POOL_DEFAULT);
        assert_eq!(d.size(t0 + hold), relay::POOL_MIN, "nothing begun");
        let t1 = t0 + hold;
        for i in 0..6 {
            d.begun(t1 + Duration::from_millis(150 * i));
        }
        assert_eq!(d.size(t1 + SECOND), 6, "six within a second");
        // One every two seconds: one each, the six stand.
        for i in 0..20 {
            d.begun(t1 + 2 * MINUTE + Duration::from_secs(2 * i));
        }
        assert_eq!(d.size(t1 + 3 * MINUTE), 6);
        for _ in 0..20 {
            d.begun(t1 + 4 * MINUTE);
        }
        assert_eq!(d.size(t1 + 4 * MINUTE), relay::POOL_MAX, "at most");
        assert_eq!(d.size(t1 + 4 * MINUTE + hold - SECOND), relay::POOL_MAX);
        assert_eq!(
            d.size(t1 + 4 * MINUTE + hold),
            relay::POOL_MIN,
            "the hold over"
        );
        // (It keeps a peak per minute of the hold at most.)
        assert!(d.peaks.len() <= 11, "{} peaks", d.peaks.len());
    }

    /// A pool that keeps fewer now closes its oldest legs with their
    /// subflows, not while a split waits, never a young one.
    #[tokio::test]
    async fn a_pool_that_keeps_fewer_closes_its_oldest_legs() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        let peer = Ipv4Addr::new(240, 0, 0, 2);
        let now = Instant::now();
        let mut pool = Pool::new(now, 4, true);
        let mut far = Vec::new();
        for i in 0..5 {
            let stream = TcpStream::connect(at).await.unwrap();
            far.push(listener.accept().await.unwrap().0);
            pool.legs.push(Leg {
                stream,
                peer,
                since: now,
                measured: now.into_std(),
                settled: i < 4,
                lanes: 4,
                probe: false,
                rests: false,
            });
        }
        let ports = |pool: &Pool| -> Vec<u16> {
            pool.legs
                .iter()
                .map(|l| l.stream.local_addr().unwrap().port())
                .collect()
        };
        let before = ports(&pool);
        pool.waiting = 1;
        pool.trim(peer, 2);
        assert_eq!(ports(&pool), before, "not while a split waits");
        pool.waiting = 0;
        pool.trim(peer, 2);
        assert_eq!(
            ports(&pool),
            before[2..],
            "the two oldest went, the young one stays"
        );
        pool.trim(peer, 1);
        assert_eq!(ports(&pool), before[3..]);
        // The roles of the two boxes change places: every warm leg goes,
        // whose lanes are at the ports of the one that was the lane server.
        pool.turn(peer, true);
        assert_eq!(ports(&pool), before[3..], "the role is as before");
        pool.turn(peer, false);
        assert!(ports(&pool).is_empty() && !pool.client);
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
        let [p0, p1, p2, p3, above @ ..] = relay::PORTS;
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
        assert_eq!(per_lane(&other), on_ports(&[1, 1]));
        assert!(complete(&[1, 0, 0, 0], 0));
        // Sixteen of them: on the ports above the first four too, one
        // joined at this box from such a port of the peer (free there).
        let mut all = client[..4].to_vec();
        all.extend(above.iter().map(|p| sf(40000, *p, true)));
        assert_eq!(judge(Some(&all[..]), 16, young), Joins::Complete);
        assert_eq!(judge(Some(&all[..8]), 8, young), Joins::Complete);
        all[1] = sf(p1, above[11], true);
        assert_eq!(judge(Some(&all[..8]), 8, young), Joins::Complete);
        assert_eq!(judge(Some(&all[..15]), 16, young), Joins::Pending);
        assert_eq!(judge(Some(&client[..4]), 8, SETTLE), {
            Joins::Lacking(on_ports(&[1, 1, 1, 1]))
        });
    }

    /// As many subflows per port as `n` says, none on those after.
    fn on_ports(n: &[usize]) -> Vec<usize> {
        let mut out = n.to_vec();
        out.resize(relay::PORTS.len(), 0);
        out
    }

    #[test]
    fn a_leg_that_lacks_a_lane_after_settle_does_not_have_its_subflows() {
        let [p0, p1, p2, p3, ..] = relay::PORTS;
        // An announcement the kernel dropped: no join to lane 1's port.
        let dropped = [
            sf(40000, p0, true),
            sf(40002, p2, true),
            sf(40003, p3, true),
        ];
        assert_eq!(judge(Some(&dropped[..]), 4, SETTLE / 2), Joins::Pending);
        assert_eq!(
            judge(Some(&dropped[..]), 4, SETTLE),
            Joins::Lacking(on_ports(&[1, 0, 1, 1]))
        );
        assert_eq!(lacks(&[1, 0, 1, 1], 4), "lane 2 has no subflow");
        // A join still on its way, or refused: not established.
        let joining = [
            sf(40000, p0, true),
            sf(40001, p1, false),
            sf(40002, p2, true),
        ];
        assert_eq!(judge(Some(&joining[..]), 3, SETTLE / 3), Joins::Pending);
        assert_eq!(
            judge(Some(&joining[..]), 3, SETTLE),
            Joins::Lacking(on_ports(&[1, 0, 1, 0]))
        );
        // Two on a lane: not one per lane either.
        let twice = [
            sf(40000, p0, true),
            sf(40001, p1, true),
            sf(p1, 50001, true),
        ];
        assert_eq!(
            judge(Some(&twice[..]), 2, SETTLE),
            Joins::Lacking(on_ports(&[1, 2, 0, 0]))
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
            Joins::Lacking(on_ports(&[1, 1, 0, 1]))
        );
        assert_eq!(
            lacks(&[1, 0, 2, 1], 3),
            "lane 2 has no subflow, lane 3 has 2 subflows, lane 4 has 1 subflow though the tunnel has 3 lanes"
        );
        // A leg that fell back to TCP: its one connection, on lane 0.
        assert_eq!(
            judge(Some(&[sf(40000, p0, true)][..]), 2, SETTLE),
            Joins::Lacking(on_ports(&[1, 0, 0, 0]))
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
            probe: false,
        }
    }

    #[test]
    fn legs_lacking_a_lane_are_fallbacks_where_whole_legs_leave_room() {
        use Fate::{Fallback, Lacks, Spare, Stale, Stays};
        let lack1 = || Joins::Lacking(vec![1, 0, 1, 1]);
        let lack12 = || Joins::Lacking(vec![1, 0, 0, 1]);
        // The first tick that finds two: both are fallbacks of a pool of
        // two, the count rises once.
        let p = plan(
            &[
                seen(4, lack1(), false, false),
                seen(4, lack12(), false, false),
            ],
            4,
            0,
            2,
        );
        assert_eq!(p.fates, vec![Fallback, Fallback]);
        assert_eq!((p.lacking, p.counted, p.completed), (1, true, false));
        // One with every lane at the same tick: the count starts anew
        // first, and leaves room for one fallback.
        let p = plan(
            &[
                seen(4, Joins::Complete, false, false),
                seen(4, lack1(), false, false),
                seen(4, lack12(), false, false),
            ],
            4,
            5,
            2,
        );
        assert_eq!(p.fates, vec![Stays { settled: true }, Fallback, Lacks]);
        assert_eq!((p.lacking, p.counted, p.completed), (1, true, true));
        // One that had them already does not start it anew; a young one
        // takes no room from the fallbacks.
        let p = plan(
            &[
                seen(4, Joins::Pending, false, false),
                seen(4, lack1(), false, true),
                seen(4, lack1(), false, true),
            ],
            4,
            2,
            2,
        );
        assert_eq!(p.fates, vec![Stays { settled: false }, Fallback, Fallback]);
        assert_eq!((p.lacking, p.counted, p.completed), (2, false, false));
        // A pool full of fallbacks, a probe that lacks a lane too: it takes
        // the place of a worse one, the worse goes uncounted.
        let p = plan(
            &[
                seen(4, lack1(), false, false),
                seen(4, lack1(), false, true),
                seen(4, lack12(), false, true),
            ],
            4,
            4,
            2,
        );
        assert_eq!(p.fates, vec![Fallback, Fallback, Spare]);
        assert_eq!((p.lacking, p.counted), (5, true));
        // A probe no better than any: it goes.
        let p = plan(
            &[
                seen(4, lack12(), false, false),
                seen(4, lack1(), false, true),
                seen(4, lack1(), false, true),
            ],
            4,
            5,
            2,
        );
        assert_eq!(p.fates, vec![Lacks, Fallback, Fallback]);
        assert_eq!(p.lacking, 6);
        // A probe with every lane: it stays, the worst fallback goes
        // uncounted, the count and its wait start anew.
        let p = plan(
            &[
                seen(4, Joins::Complete, false, false),
                seen(4, lack1(), false, true),
                seen(4, lack12(), false, true),
            ],
            4,
            6,
            2,
        );
        assert_eq!(p.fates, vec![Stays { settled: true }, Fallback, Spare]);
        assert_eq!((p.lacking, p.counted, p.completed), (0, false, true));
        // A tick that finds only the fallbacks lacking does not count.
        let p = plan(&[seen(4, lack1(), false, true)], 4, 6, 2);
        assert_eq!(p.fates, vec![Fallback]);
        assert_eq!((p.lacking, p.counted), (6, false));
        // A fallback got its join (the announcer sent it again): a leg
        // like the others, the count starts anew; so does one that had
        // every lane once (settled), lost one and got it back.
        for settled in [false, true] {
            let p = plan(&[seen(4, Joins::Complete, settled, true)], 4, 6, 2);
            assert_eq!(p.fates, vec![Stays { settled: true }]);
            assert_eq!((p.lacking, p.completed), (0, true));
        }
        // None fit to be a fallback (a lane twice): it goes.
        let p = plan(
            &[seen(4, Joins::Lacking(vec![1, 2, 1, 0]), false, false)],
            4,
            5,
            2,
        );
        assert_eq!(p.fates, vec![Lacks]);
        // Legs (a fallback too) dialed for another count of lanes go
        // uncounted, whatever they have.
        let p = plan(
            &[
                seen(4, Joins::Complete, true, false),
                seen(3, Joins::Lacking(vec![1, 0, 1, 0]), false, false),
                seen(4, lack1(), false, true),
            ],
            3,
            0,
            2,
        );
        assert_eq!(p.fates, vec![Stale, Fallback, Stale]);
        assert_eq!((p.lacking, p.counted, p.completed), (1, true, false));
    }

    #[test]
    fn a_leg_dialed_for_a_fallback_that_got_every_lane_itself_goes() {
        use Fate::{Fallback, Spare, Stays, Surplus};
        let whole = |settled, fallback| seen(4, Joins::Complete, settled, fallback);
        let lacking = || seen(4, Joins::Lacking(vec![1, 0, 1, 1]), false, true);
        let probe = |found| Seen {
            probe: true,
            ..seen(4, found, false, false)
        };
        let stays = Stays { settled: true };
        let fates = |seen: &[Seen], size| plan(seen, 4, 1, size).fates;
        // Both got every lane, at the same tick or the fallback before.
        for (settled, fallback) in [(false, true), (true, false)] {
            let seen = [probe(Joins::Complete), whole(settled, fallback)];
            assert_eq!(fates(&seen, 1), [Surplus, stays]);
            // (A larger pool has room for both.)
            assert_eq!(fates(&seen, 2), [stays, stays]);
        }
        // Not while its joins may still come, nor where it has every lane
        // first: the fallback goes then.
        let seen = [probe(Joins::Pending), whole(true, false)];
        assert_eq!(fates(&seen, 1), [Stays { settled: false }, stays]);
        let seen = [probe(Joins::Complete), lacking()];
        assert_eq!(fates(&seen, 1), [stays, Spare]);
        // In the place of one of two fallbacks, of which the other got
        // every lane: it stays.
        let seen = [probe(Joins::Complete), whole(false, true), lacking()];
        assert_eq!(fates(&seen, 2), [stays, stays, Spare]);
        assert_eq!(fates(&seen, 3), [stays, stays, Fallback]);
        // Legs dialed for splits are not touched.
        assert_eq!(
            fates(&[whole(false, false), whole(true, false)], 1),
            [stays, stays]
        );
    }

    #[test]
    fn a_pool_refills_what_splits_took_at_once_and_probes_at_the_backoff() {
        let shape = |legs, young, fallbacks, dialing| Shape {
            legs,
            young,
            fallbacks,
            dialing,
            waiting: 0,
        };
        // A split took a fallback: refilled at once, whatever the wait
        // after legs lacking a lane; only a failed dial's backoff holds it.
        assert_eq!(
            dial_for(shape(0, 0, 1, 0), 2, false, true),
            Some(Dial::Refill)
        );
        assert_eq!(
            dial_for(shape(0, 0, 0, 0), 1, false, true),
            Some(Dial::Refill)
        );
        assert_eq!(dial_for(shape(0, 0, 1, 0), 2, true, false), None);
        assert_eq!(dial_for(shape(0, 0, 1, 1), 2, false, true), None);
        // Full of fallbacks: one leg more at the backoff.
        assert_eq!(dial_for(shape(0, 0, 2, 0), 2, false, true), None);
        assert_eq!(
            dial_for(shape(0, 0, 2, 0), 2, false, false),
            Some(Dial::Probe)
        );
        assert_eq!(
            dial_for(shape(1, 0, 1, 0), 2, false, false),
            Some(Dial::Probe)
        );
        // Not while one is dialed or not judged yet, nor after a failed
        // dial; never where whole legs fill it.
        assert_eq!(dial_for(shape(0, 0, 2, 1), 2, false, false), None);
        assert_eq!(dial_for(shape(1, 1, 2, 0), 2, false, false), None);
        assert_eq!(dial_for(shape(0, 0, 2, 0), 2, true, false), None);
        assert_eq!(dial_for(shape(2, 0, 0, 0), 2, false, false), None);
    }

    #[test]
    fn a_split_that_takes_a_leg_with_every_lane_first_starts_the_count_anew() {
        assert!(completes(&Joins::Complete, false));
        assert!(!completes(&Joins::Complete, true));
        assert!(!completes(&Joins::Pending, false));
        assert!(!completes(&Joins::Unknown, false));
        let now = Instant::now();
        let mut pool = Pool::new(now, 4, false);
        pool.lacking = 5;
        pool.replace_after = now + BACKOFF_MAX;
        pool.completed(now);
        assert_eq!((pool.lacking, pool.replace_after), (0, now));
    }

    #[test]
    fn a_split_takes_a_complete_leg_else_waits_for_a_young_one_else_the_fallback() {
        use Choice::{Fallback, Leg, Nothing, Wait};
        use Joins::{Complete, Lacking, Pending, Unknown};
        let lacking = || Lacking(vec![1, 0]);
        assert_eq!(pick(&[], false, false, true), Nothing);
        assert_eq!(pick(&[], true, false, true), Fallback);
        assert_eq!(
            pick(&[Complete, Pending, Complete, lacking()], true, false, true),
            Leg(2)
        );
        assert_eq!(pick(&[Unknown, Pending], false, false, true), Leg(0));
        // A young one: looked at again while patient, then taken where
        // there is no fallback.
        assert_eq!(
            pick(&[lacking(), Pending, Pending], true, false, true),
            Wait
        );
        assert_eq!(
            pick(&[lacking(), Pending, Pending], false, false, true),
            Wait
        );
        assert_eq!(
            pick(&[lacking(), Pending, Pending], false, false, false),
            Leg(1)
        );
        assert_eq!(pick(&[lacking(), Pending], true, false, false), Fallback);
        // Never one that lacks a lane.
        assert_eq!(pick(&[lacking(), lacking()], false, false, true), Nothing);
    }

    #[test]
    fn a_lane_server_waits_for_the_refill_where_no_leg_is_left() {
        use Choice::{Fallback, Leg, Nothing, Wait};
        use Joins::{Complete, Lacking, Pending};
        // A lane server whose pool dials: no leg of its own, it looks again
        // while patient; then it dials its own after all.
        assert_eq!(pick(&[], false, true, true), Wait);
        assert_eq!(pick(&[], false, true, false), Nothing);
        assert_eq!(pick(&[Lacking(vec![1, 0])], false, true, true), Wait);
        // The refill came: taken once it has every lane.
        assert_eq!(pick(&[Pending], false, true, true), Wait);
        assert_eq!(pick(&[Complete], false, true, true), Leg(0));
        // A degraded pool's fallback first (its refill would lack the same
        // lane).
        assert_eq!(pick(&[], true, true, true), Fallback);
        // A lane client (or no dial under way) dials its own at once.
        assert_eq!(pick(&[], false, false, true), Nothing);
    }

    #[test]
    fn a_pool_dials_every_leg_it_lacks_at_once_or_the_one_probe() {
        let shape = |legs, young, fallbacks, dialing| Shape {
            legs,
            young,
            fallbacks,
            dialing,
            waiting: 0,
        };
        use Dial::{Probe, Refill};
        // A burst took both legs (iperf3's control and data connections):
        // both dialed now.
        assert_eq!(
            dials(shape(0, 0, 0, 0), 2, false, false),
            vec![Refill, Refill]
        );
        assert_eq!(dials(shape(0, 0, 0, 1), 2, false, false), vec![Refill]);
        assert_eq!(
            dials(shape(1, 1, 0, 0), 3, false, true),
            vec![Refill, Refill]
        );
        // Full: nothing; full of fallbacks: the one probe, not while one
        // is dialed.
        assert_eq!(dials(shape(2, 0, 0, 0), 2, false, false), vec![]);
        assert_eq!(dials(shape(0, 0, 2, 0), 2, false, false), vec![Probe]);
        assert_eq!(dials(shape(0, 0, 1, 0), 2, false, false), vec![Refill]);
        // Nothing in a failed dial's backoff.
        assert_eq!(dials(shape(0, 0, 0, 0), 2, true, false), vec![]);
        // One more for each split that waits for a leg: the data connection
        // of iperf3 waits for the refill of what its control connection
        // took (a pool of one), and the pool dials a second leg for it.
        let waiting = |dialing, waiting| Shape {
            dialing,
            waiting,
            ..Shape::default()
        };
        assert_eq!(dials(waiting(1, 1), 1, false, false), vec![Refill]);
        assert_eq!(dials(waiting(0, 3), 2, false, false), vec![Refill; 5]);
        assert_eq!(dials(waiting(2, 1), 1, false, false), vec![]);
    }

    /// The settings of an empty environment.
    fn settings() -> Settings {
        Settings::from_vars(|_| None).unwrap()
    }

    /// The four dials of a round fail at once: one wait, as long as the log
    /// says, not one doubled by each (5, 10, 20 and 40 s: the next try came
    /// 40 s later).
    #[test]
    fn the_dials_of_a_round_count_as_one_failure() {
        let t = Instant::now();
        let at = |ms| t + Duration::from_millis(ms);
        let mut pool = Pool::new(t, 4, false);
        pool.answered(t);
        assert_eq!(
            pool.wants(settings(), t).len(),
            4,
            "it answers: all at once"
        );
        assert_eq!(pool.refused(at(0), at(50)), Some(BACKOFF_MIN));
        for _ in 0..3 {
            assert_eq!(pool.refused(at(0), at(51)), None);
        }
        assert_eq!(pool.next_dial, at(50) + BACKOFF_MIN);
        // The next rounds: one dial each, each wait twice the last.
        let mut now = pool.next_dial;
        for wait in [10, 20, 40, 60, 60] {
            assert_eq!(pool.wants(settings(), now), [Dial::Refill]);
            assert_eq!(pool.refused(now, now), Some(Duration::from_secs(wait)));
            assert_eq!(pool.wants(settings(), now), []);
            now = pool.next_dial;
        }
    }

    /// A peer that answers nothing costs no more tries than with four dials
    /// per round and a wait doubled by each, at any time.
    #[test]
    fn a_peer_that_is_away_is_dialed_less_than_before() {
        let t = Instant::now();
        let mut pool = Pool::new(t, 4, false);
        let (mut tries, mut before, mut next_before) = (0, 0, 0);
        for s in 0..3600 {
            let now = t + Duration::from_secs(s);
            for _ in pool.wants(settings(), now) {
                tries += 1;
                pool.refused(now, now);
            }
            if s >= next_before {
                before += 4;
                next_before = s + if s == 0 { 40 } else { 60 };
            }
            assert!(tries <= before, "{tries} tries in {s} s, {before} before");
        }
        assert_eq!((tries, before), (63, 244));
    }

    #[test]
    fn a_hello_of_the_peer_ends_the_wait_once() {
        let t = Instant::now();
        let at = |s| t + Duration::from_secs(s);
        let mut pool = Pool::new(t, 4, false);
        assert!(!pool.capable);
        // Refused (the peer starts); its hello comes 4 s later.
        assert_eq!(pool.refused(t, t), Some(BACKOFF_MIN));
        pool.heard(at(4));
        assert!(pool.capable, "a peer that sends a hello relays");
        assert_eq!(pool.wants(settings(), at(4)), [Dial::Refill]);
        // Busy: asked again at the next tick, however often.
        for s in 4..8 {
            pool.busy(at(s));
            assert_eq!(pool.wants(settings(), at(s)), []);
            assert_eq!(pool.wants(settings(), at(s + 1)), [Dial::Refill]);
        }
        assert_eq!(pool.back, None);
        pool.answered(at(8));
        assert_eq!(pool.wants(settings(), at(8)).len(), 4);
        // It is back since then, not since its last answer; and anew once it
        // did not answer in between.
        pool.answered(at(9));
        assert_eq!(pool.back, Some(at(8)));
        pool.refused(at(20), at(20));
        pool.answered(at(21));
        assert_eq!(pool.back, Some(at(21)));

        // A busy one is asked every 0.1 s for a while, then every 0.5 s.
        let ms = |ms| t + Duration::from_millis(ms);
        let mut pool = Pool::new(t, 4, false);
        let (mut asked, mut now) = (Vec::new(), 0);
        while now < 6500 {
            if !pool.wants(settings(), ms(now)).is_empty() {
                asked.push(now);
                pool.busy(ms(now));
            }
            now += 50;
        }
        assert_eq!(asked[..3], [0, 100, 200]);
        assert_eq!(asked[asked.len() - 3..], [5000, 5500, 6000]);

        // The peer reaches this box, not the other way round: a hello every
        // second ends one wait, the next runs its time.
        let mut pool = Pool::new(t, 4, false);
        let mut tries = 0;
        for s in 0..600 {
            pool.heard(at(s));
            for _ in pool.wants(settings(), at(s)) {
                tries += 1;
                pool.refused(at(s), at(s));
            }
        }
        assert!(tries <= 25, "{tries} tries in 10 min");
    }

    /// A hello during the short wait after busy does not use up the one that
    /// ends the wait after a later failure.
    #[test]
    fn a_hello_after_busy_leaves_the_next_wait_to_the_next_hello() {
        let t = Instant::now();
        let at = |ms| t + Duration::from_millis(ms);
        let mut pool = Pool::new(t, 4, false);
        pool.busy(at(0));
        pool.heard(at(20));
        assert_eq!(pool.wants(settings(), at(20)), []);
        assert_eq!(pool.refused(at(1000), at(1010)), Some(BACKOFF_MIN));
        pool.heard(at(1100));
        assert_eq!(pool.wants(settings(), at(1100)), [Dial::Refill]);
    }

    /// The peer reads why its hello was refused, however late: the leg is
    /// reset only after the peer closed it.
    #[tokio::test]
    async fn a_refused_leg_stands_until_the_peer_read_why() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        let mut far = TcpStream::connect(at).await.unwrap();
        let near = listener.accept().await.unwrap().0;
        let mut refused = tokio::spawn(refuse(near, Reply::new(Status::Busy, 7)));
        assert!(
            timeout(Duration::from_millis(100), &mut refused)
                .await
                .is_err(),
            "it waits for the peer"
        );
        let mut b = [0u8; REPLY_LEN];
        far.read_exact(&mut b).await.unwrap();
        assert_eq!(Reply::decode(&b).status, Status::Busy);
        drop(far);
        timeout(Duration::from_secs(2), refused)
            .await
            .expect("it ends with the peer")
            .unwrap();
    }

    /// A peer that holds as many legs here as one may (the least without
    /// the splits) has its next leg reset at once, counted; once one of
    /// them went, its next leg is taken again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_legs_a_peer_opens_beyond_its_cap_are_reset() {
        const MOST: usize = SHARE_MIN + BEYOND_MIN;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let at = listener.local_addr().unwrap();
        let own = Ipv4Addr::LOCALHOST;
        let state = Arc::new(Mutex::new(State::default()));
        lock(&state).allowed.insert(own);
        let (epoch, rx) = watch::channel(0u64);
        let rt = tokio::runtime::Handle::current();
        let thread = {
            let state = state.clone();
            std::thread::spawn(move || accept(&listener, &state, own, settings(), &rx, &rt))
        };
        let held = || held_with(&lock(&state), own);
        let mut legs = Vec::new();
        for _ in 0..MOST {
            legs.push(TcpStream::connect(at).await.unwrap());
        }
        let until = Instant::now() + Duration::from_secs(2);
        while held() < MOST && Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(held(), MOST);
        // (A reset reads as an error, or as the end; on a busy box the
        // connect may see it already.)
        let reset = |s: std::io::Result<TcpStream>| async move {
            let Ok(mut s) = s else {
                return true;
            };
            let read = timeout(Duration::from_millis(500), s.read(&mut [0u8; 1])).await;
            matches!(read, Ok(Ok(0) | Err(_)))
        };
        let over = TcpStream::connect(at).await;
        assert!(reset(over).await, "the leg beyond the cap is reset");
        assert_eq!(lock(&state).capped.get(&own), Some(&1));
        assert_eq!(held(), MOST, "a reset one does not count");
        drop(legs.pop());
        let until = Instant::now() + Duration::from_secs(2);
        while held() == MOST && Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(held(), MOST - 1, "a leg that went counts no more");
        let next = TcpStream::connect(at).await;
        assert!(next.is_ok() && !reset(next).await, "the next leg is taken");
        drop(legs);
        epoch.send(1).unwrap();
        thread.join().unwrap();
    }

    /// A header whose first byte came but not the rest ends the leg after
    /// the wait ([`HEADER_WAIT`]); one that comes whole is read.
    #[tokio::test]
    async fn a_header_that_stops_halfway_ends_its_leg() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        let mut far = TcpStream::connect(at).await.unwrap();
        let mut near = listener.accept().await.unwrap().0;
        let wait = Duration::from_millis(100);
        let mut b = [0u8; HEADER_LEN];
        far.write_all(&[1]).await.unwrap();
        let r = timeout(10 * wait, rest_of_header(&mut near, &mut b, wait))
            .await
            .expect("within the wait");
        assert_eq!(r.map_err(|e| e.kind()), Err(std::io::ErrorKind::TimedOut));
        let hello = Header::hello(7, [1; 8], None).encode();
        let mut far = TcpStream::connect(at).await.unwrap();
        let mut near = listener.accept().await.unwrap().0;
        far.write_all(&hello).await.unwrap();
        rest_of_header(&mut near, &mut b, wait).await.unwrap();
        assert_eq!(b, hello);
    }

    /// A leg that rested for [`sock::RESTED`] begins its congestion control
    /// anew as its split comes, at the end that takes it out of its pool and
    /// at the one that waits for its header; one that rested less does not.
    #[tokio::test]
    async fn a_split_begins_the_congestion_control_of_a_rested_leg_anew() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        let peer = Ipv4Addr::new(240, 0, 0, 2);
        let hello = Header::hello(7, [1; 8], None).encode();
        for (rest, anew) in [(sock::RESTED, true), (sock::RESTED - SECOND, false)] {
            let stream = TcpStream::connect(at).await.unwrap();
            let mut far = listener.accept().await.unwrap().0;
            for leg in [&stream, &far] {
                sock::set_cc(leg, "reno").unwrap();
            }
            let since = Instant::now().checked_sub(rest).unwrap();
            let legs = Legs::new();
            let mut pool = Pool::new(since, 4, true);
            // (A leg of plain TCP lacks lanes: a split takes it all the same
            // where there is no other.)
            let leg = Leg {
                stream,
                peer,
                since,
                measured: since.into_std(),
                settled: true,
                lanes: 4,
                probe: false,
                rests: false,
            };
            pool.fallbacks.push((leg, vec![1]));
            legs.lock().pools.insert(peer, pool);
            let leg = legs.take(peer).await.expect("the leg of the pool");
            assert_eq!(leg.measured > since.into_std(), anew);
            let mut leg = leg.stream;
            let expected = if anew { relay::leg_cc() } else { "reno" };
            assert_eq!(sock::cc(&leg).unwrap(), expected, "taken after {rest:?}");
            leg.write_all(&hello).await.unwrap();
            assert_eq!(sock::cc(&far).unwrap(), "reno");
            let mut b = [0u8; HEADER_LEN];
            begin_rested(&far, peer, since, None);
            rest_of_header(&mut far, &mut b, SECOND).await.unwrap();
            assert_eq!(b, hello);
            assert_eq!(sock::cc(&far).unwrap(), expected, "asked after {rest:?}");
        }
    }

    /// The hello came while a dial still waited for its answer.
    #[test]
    fn a_hello_during_a_dial_ends_the_wait_after_it() {
        let t = Instant::now();
        let at = |s| t + Duration::from_secs(s);
        let mut pool = Pool::new(t, 4, false);
        pool.heard(at(3));
        assert_eq!(pool.refused(t, at(5)), Some(Duration::ZERO));
        assert_eq!(pool.wants(settings(), at(5)), [Dial::Refill]);
        assert_eq!(pool.refused(at(5), at(5)), Some(BACKOFF_MIN * 2));
    }

    #[test]
    fn a_probe_answered_after_a_silence_ends_the_wait() {
        let t = Instant::now();
        let at = |s| t + Duration::from_secs(s);
        let mut pool = Pool::new(t, 4, false);
        pool.probed(t.into_std(), t);
        pool.backoff = BACKOFF_MAX;
        pool.refused(at(60), at(60));
        // (The last answer as it was: the peer is away.)
        pool.probed(t.into_std(), at(70));
        assert_eq!(pool.wants(settings(), at(70)), []);
        pool.probed(at(71).into_std(), at(71));
        assert_eq!(pool.wants(settings(), at(71)), [Dial::Refill]);
        // It answers probes all the time, but takes no legs (it starts): the
        // wait runs, and its hello still ends it.
        pool.refused(at(71), at(71));
        for s in [76, 81, 91] {
            pool.probed(at(s).into_std(), at(s));
            assert_eq!(pool.wants(settings(), at(s)), []);
        }
        pool.heard(at(92));
        assert_eq!(pool.wants(settings(), at(92)), [Dial::Refill]);
        // The path goes: while it is silent the pool asks with one dial,
        // though other legs of it may still stand.
        pool.answered(at(93));
        pool.probed(at(95).into_std(), at(105));
        assert_eq!(pool.wants(settings(), at(105)).len(), 4);
        pool.probed(at(95).into_std(), at(108));
        assert_eq!(pool.wants(settings(), at(108)), [Dial::Refill]);
    }

    /// The keepalive of the warm legs at rest must not let a dead leg stand
    /// longer than before: a minute after the peer was gone, at once where it
    /// started anew.
    #[test]
    fn warm_legs_rest_only_while_the_peer_answers() {
        let t = Instant::now();
        let at = |s: f64| t + Duration::from_secs_f64(s);
        let mut pool = Pool::new(t, 4, false);
        // Never probed: as before.
        assert!(!pool.rests(at(3600.0)));
        // It answers every 5 s: at rest after the first minute, and on.
        let answers = |pool: &mut Pool, from: u32, to: u32| {
            for s in (from..to).step_by(5) {
                pool.probed(at(s.into()).into_std(), at(f64::from(s) + 1.0));
            }
        };
        answers(&mut pool, 0, 60);
        assert!(!pool.rests(at(57.0)));
        assert!(pool.rests(at(61.0)));
        answers(&mut pool, 60, 300);
        assert!(pool.rests(at(300.0)));
        // Its last answer came at 295 s: what is left of the minute is
        // enough for the keepalive to find out (it asks at once where the
        // leg is idle for longer than its idle time, else once it is).
        let awake = (0..)
            .map(|i| 295.0 + f64::from(i))
            .find(|s| !pool.rests(at(*s)));
        let (idle, interval, count) = sock::KEEPALIVE;
        let found = Duration::from_secs_f64(awake.unwrap() - 295.0).max(idle) + interval * count;
        assert!(found <= Duration::from_secs(60), "{found:?}");
        // The tick sees the silence, and the answer after it: awake until the
        // keepalive went through.
        pool.probed(at(295.0).into_std(), at(308.0));
        pool.probed(at(330.0).into_std(), at(330.0));
        answers(&mut pool, 335, 390);
        assert!(!pool.rests(at(389.0)));
        assert!(pool.rests(at(391.0)));
        // A start too short for a silence: its hello says so.
        pool.heard(at(391.0));
        assert!(!pool.rests(at(392.0)));
        // Or, where none comes, the probes alone, once for each start.
        let mut pool = Pool::new(t, 4, false);
        for s in (0..200).step_by(5) {
            let s = f64::from(s);
            pool.probed(at(s).into_std(), at(s));
            // (What was counted before the pool was there says nothing.)
            pool.started(if s < 100.0 { 7 } else { 8 }, at(s));
            let awake = s < 60.0 || (100.0..160.0).contains(&s);
            assert_eq!(pool.rests(at(s)), !awake, "{s}");
        }
    }

    /// A leg whose hello was read waits for its split: for the check of the
    /// box that serves it and for its rest there is time until then.
    #[tokio::test]
    async fn a_leg_read_to_its_last_byte_waits_for_the_next_one() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut near = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let mut far = listener.accept().await.unwrap().0;
        let mut b = [0u8; HEADER_LEN];
        let nothing = Duration::from_millis(100);
        for _ in 0..3 {
            near.write_all(&[7; HEADER_LEN]).await.unwrap();
            // (What is there stays: it is only looked at.)
            something_to_read(&far).await;
            something_to_read(&far).await;
            far.read_exact(&mut b).await.unwrap();
            assert_eq!(b, [7; HEADER_LEN]);
            assert!(timeout(nothing, something_to_read(&far)).await.is_err());
            assert!(timeout(nothing, something_to_read(&far)).await.is_err());
        }
        drop(near);
        something_to_read(&far).await;
        assert!(far.read_exact(&mut b).await.is_err());
    }

    /// The legs ended on their own (the peer restarts): one dial asks, the
    /// others follow its answer.
    #[tokio::test]
    async fn a_pool_whose_legs_all_ended_asks_with_one_dial() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        let now = Instant::now();
        let mut pool = Pool::new(now, 4, true);
        pool.answered(now);
        let mut far = Vec::new();
        for _ in 0..2 {
            let stream = TcpStream::connect(at).await.unwrap();
            far.push(listener.accept().await.unwrap().0);
            pool.legs.push(Leg {
                stream,
                peer: Ipv4Addr::new(240, 0, 0, 2),
                since: now,
                measured: now.into_std(),
                settled: true,
                lanes: 4,
                probe: false,
                rests: false,
            });
        }
        pool.drop_ended(now);
        assert_eq!((pool.legs.len(), pool.wants(settings(), now).len()), (2, 2));
        drop(far);
        while pool.legs.iter().any(|l| sock::alive(&l.stream)) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        pool.drop_ended(now);
        assert_eq!(pool.wants(settings(), now), [Dial::Refill]);
        // All its legs ended at once: a client has the peer asked on until it
        // is heard, for a while at most; a server does not.
        assert!(pool.is_lost(now));
        pool.client = false;
        assert!(!pool.is_lost(now), "a server");
        pool.client = true;
        assert!(!pool.is_lost(now + LOST_FOR));
        pool.answered(now);
        assert_eq!(pool.wants(settings(), now).len(), 4);
        assert!(!pool.is_lost(now));
        // One that never had a leg, or whose legs went before, is no such.
        pool.drop_ended(now);
        assert!(!pool.is_lost(now));
    }

    #[tokio::test]
    async fn a_peer_whose_legs_ended_is_asked_now_and_then() {
        let peer = Ipv4Addr::new(240, 0, 0, 2);
        let legs = Legs::new();
        let now = Instant::now();
        legs.lock().pools.insert(peer, Pool::new(now, 4, true));
        assert!(!legs.any_lost(), "nothing is wrong: nobody is asked");
        assert!(legs.lost().is_empty());
        legs.lock().pools.get_mut(&peer).unwrap().lost = Some(Instant::now());
        assert!(legs.any_lost());
        assert_eq!(legs.lost(), [peer]);
        assert!(legs.lost().is_empty(), "asked a moment ago");
        assert!(legs.any_lost());
    }

    /// The server restarts while the pool of a client refills: the dial is
    /// refused before the legs count as ended, and the server is asked on all
    /// the same, until it started again or answers a hello.
    #[tokio::test]
    async fn a_server_that_refuses_first_is_asked_on_too() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        let now = Instant::now();
        let later = |s| now + Duration::from_secs(s);
        let mut pool = Pool::new(now, 4, true);
        // One that never answered is not asked.
        pool.refused(now, now);
        assert!(!pool.is_lost(now));
        pool.started(1, now);
        for ends in 0..4 {
            pool.answered(later(1));
            let stream = TcpStream::connect(at).await.unwrap();
            let far = listener.accept().await.unwrap().0;
            pool.legs.push(Leg {
                stream,
                peer: Ipv4Addr::new(240, 0, 0, 2),
                since: now,
                measured: now.into_std(),
                settled: true,
                lanes: 4,
                probe: false,
                rests: false,
            });
            // A dial fails while a leg is there: nobody is asked more often.
            pool.refused(later(2), later(2));
            pool.drop_ended(later(2));
            assert!(!pool.is_lost(later(2)));
            drop(far);
            while pool.legs.iter().any(|l| sock::alive(&l.stream)) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            pool.drop_ended(later(3));
            assert!(pool.is_lost(later(3)));
            // (A further refused dial does not ask for longer.)
            pool.refused(later(9), later(9));
            assert!(pool.is_lost(later(9)));
            assert!(!pool.is_lost(later(3) + LOST_FOR));
            match ends {
                0 => pool.started(2, later(10)),
                1 => pool.busy(later(10)),
                2 => pool.answered(later(10)),
                _ => pool.heard(later(10)),
            }
            assert!(!pool.is_lost(later(10)));
        }
        // No leg was in the pool (splits had them all): the refused dial says
        // it, also after a busy answer of a server that stops.
        for busy in [false, true] {
            pool.answered(later(20));
            if busy {
                pool.busy(later(20));
            }
            pool.refused(later(21), later(21));
            assert!(pool.is_lost(later(21)));
        }
        // After a silence the path is gone, not the server.
        pool.answered(later(30));
        let long_ago = std::time::Instant::now();
        pool.probed(long_ago, now + 2 * SILENCE);
        pool.refused(now + 2 * SILENCE, now + 2 * SILENCE);
        assert!(!pool.is_lost(now + 2 * SILENCE));
    }

    #[test]
    fn a_hello_is_answered_ok_only_once_the_veths_are_made() {
        for (splits, made, attached, says) in [
            (true, true, true, Status::Ok),
            (true, false, true, Status::Busy),
            (true, true, false, Status::Busy),
            (false, true, true, Status::Policy),
        ] {
            assert_eq!(answer(splits, made, || attached), says);
        }
        // (Nothing is made at first, and no splits run.)
        let state = Mutex::new(State::default());
        assert!(!lock(&state).made);
        assert_eq!(hello(&state, Ipv4Addr::new(240, 0, 0, 2)), Status::Policy);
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
