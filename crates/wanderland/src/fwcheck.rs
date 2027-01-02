//! The breakout check of the daemon (see [`wanderlan_core::fwcheck`]): one
//! task per network that has breakouts with the check. It writes the table
//! of the check, binds its NFLOG group (a thread reads it), sends a test
//! for each new connection the table reports, reads the answers the BPF
//! programs caught, and puts the verdicts into the table: a refused
//! connection is cut.
//!
//! The test goes to the gateway the device uses, or to that of
//! `check_gateway` ([`gateway`]), which is then the only one that answers.
//!
//! Nothing waits on a test: the connection runs meanwhile, as the breakout
//! always let it. A connection gets no test (it passes, counted as
//! unchecked) where the check cannot make one: the tunnel to the server is
//! not there or down, the server does not answer the control probes, the
//! gateway of the device is not learned yet (the BPF program learns it from
//! the device's frames), no program catches answers yet, too many tests run
//! at once, or it is neither TCP, UDP nor an ICMP echo.
//!
//! No answer to a test may be the firewall that drops it, or a path that
//! is gone for a moment. So before it counts as refused, the test goes out
//! once more and the server is asked whether it answers
//! ([`crate::probe::Asker`]): where it does not, the test says nothing and
//! the connection passes (unchecked). The same where nothing came through
//! the tunnel from it yet: the server answers beside it, and after a start
//! before it carries. That something came does not say that every answer of
//! the firewall does: a server that did not start anew itself spreads them
//! over the WireGuard lanes of the run before until it hears of the new one
//! (a server of 1.5.2 or older for up to 10 s), and one that started anew
//! answers at its control port before its tunnel carries. So no answer
//! counts only from [`SETTLE`] after the tunnel carried first, or after the
//! server was seen to start again ([`Carries`]). A test that passed before
//! proves nothing for another device: its answers may take another lane.
//! (Strict mode refuses the connection in that time, and remembers nothing.)
//!
//! A TCP connection that ran already when it came here (it began in the
//! tunnel) may get no answer because the firewall knows it
//! ([`wanderlan_core::fwcheck`]). Nothing is remembered then, and only that
//! connection is reset; a new one to the same destination that comes
//! meanwhile gets a test of its own.
//!
//! What passed unchecked, and what ran when the daemon started, does not
//! stay so: it is tested once a test says something again ([`open`]).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};
use wanderlan_core::api::{BreakoutCheckStatus, CheckedFlow};
use wanderlan_core::config::{BreakoutCheck, CheckGateway, CheckMode, CheckSilent};
use wanderlan_core::fwcheck::{
    self, Flow, GwKey, NFLOG_GROUP, NFLOG_SNAPLEN, PROBE_MAP_SIZE, PROBE_MARK, ProbeAnswer,
    ProbeKey, Put, VERDICTS_MAX, Verdict, VerdictKey,
};
use wanderlan_core::identity::SiteId;
use wanderlan_core::sys::breakout::BreakoutOps as _;
use wanderlan_core::sys::fwcheck::{Conn, Logged, Nflog};
use wanderlan_core::sys::linux::LinuxSystem;
use wanderlan_core::sys::neigh::Neighbour;
use wanderlan_core::sys::tc::TcOps as _;
use wanderlan_core::sys::{SysResult, WgKey};

use crate::logging::log_change;
use crate::probe::{Asker, ProbeTable};
use crate::rawframe;

mod gateway;
mod hold;
mod open;
mod share;
mod strict;

/// How often the answers of waiting tests are read.
const POLL: Duration = Duration::from_millis(5);
/// How long the NFLOG thread waits for packets before it looks whether it
/// should stop.
const NFLOG_WAIT: Duration = Duration::from_millis(500);
/// Reported connections waiting for the task (more are dropped, counted as
/// unchecked).
const QUEUE: usize = 8192;
/// Reported connections taken at once, before the answers are read again.
const BATCH: usize = 256;
/// The most connections that wait for one verdict and are cut by it (what
/// else there is meets the block with its next packet).
const CONNS: usize = 4096;
/// A test that got no answer has at least this long for it once the server
/// answered.
const LAST: Duration = Duration::from_millis(100);
/// How often it is looked whether the table is still there, and what
/// failed is tried again.
const LOOK: Duration = Duration::from_secs(30);
/// How soon the NFLOG group is bound again where another has it.
const REBIND: Duration = Duration::from_secs(1);
/// How often the log tells of the verdicts of one router at most (a device
/// that opens many connections fills it no more): a line, those in between
/// counted into the next.
const TOLD_EVERY: Duration = Duration::from_secs(1);

/// How long [`forget`] waits for the tables.
const FORGET_WAIT: Duration = Duration::from_secs(10);

/// Why connections pass untested while the server is silent.
const SERVER_SILENT: &str = "the server does not answer";
/// The same after a start, before the tunnel carries.
const TUNNEL_SILENT: &str = "nothing came through the tunnel from the server yet";

/// The same a little longer ([`SETTLE`]).
const UNSETTLED: &str = "the tunnel to the server came up a moment ago";

/// Whether `paused` is one of these three.
fn is_silence(paused: Option<&str>) -> bool {
    paused.is_some_and(|why| [SERVER_SILENT, TUNNEL_SILENT, UNSETTLED].contains(&why))
}

/// How long after a tunnel carried first (or again, after its server was
/// away or started again) no answer to a test says nothing. A server of a
/// version before 1.5.3 takes the new run of this box, and with it its lanes,
/// up to 10 s after the start (`NONCE_SWITCH` of [`crate::probe`]); the first
/// lane may carry at once.
const SETTLE: Duration = Duration::from_secs(15);

/// Since when the tunnels to the servers carry, for tests without an answer
/// ([`SETTLE`]).
#[derive(Debug)]
struct Carries {
    /// When this check began (the start of the daemon).
    began: Instant,
    /// `None`: it did not when it was looked at last.
    since: HashMap<SiteId, Option<Instant>>,
}

impl Carries {
    fn new(began: Instant) -> Self {
        let since = HashMap::new();
        Self { began, since }
    }

    /// `server` was asked and its tunnel looked at ([`answers`]);
    /// `reachable`: it answers the control probes all the time. A question
    /// that got no answer then was lost on the way: the server was not away.
    fn asked(&mut self, server: SiteId, answer: Answered, reachable: bool, now: Instant) {
        let since = match (answer, self.since.get(&server)) {
            (Err(why), Some(Some(since))) if why == SERVER_SILENT && reachable => Some(*since),
            (Err(_), _) => None,
            (Ok(_), Some(Some(since))) => Some(*since),
            (Ok(_), Some(None)) => Some(now),
            // Looked at for the first time (the check may be new, the
            // tunnel is not): since the start at the earliest.
            (Ok(_), None) => Some(self.began),
        };
        self.since.insert(server, since);
    }

    /// Whether the tunnel to `server` carried when it was looked at last.
    fn known(&self, server: SiteId) -> bool {
        self.since.get(&server).is_some_and(Option::is_some)
    }

    /// Whether no answer to a test that began at `began` says something.
    /// `started`: when the daemon of `server` was seen to start last
    /// ([`crate::probe::peer_started`]). Its tunnel comes back only after
    /// its answers, so what it carried before says nothing any more.
    fn counts(&self, server: SiteId, began: Instant, started: Option<Instant>) -> bool {
        let since = self.since.get(&server).copied().flatten();
        since.is_some_and(|since| began >= started.map_or(since, |at| at.max(since)) + SETTLE)
    }
}

/// One breakout with the check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// Its number ([`wanderlan_core::breakout::id`]).
    pub id: u16,
    /// The VLAN (in the network, as the tunnel carries it).
    pub vid: u16,
    /// Its router (`wlbo…`): the connections the table reports came in
    /// there.
    pub router: String,
    /// The tunnel of its segment to the server that carries the VLAN;
    /// `None`: there is none (enabled).
    pub way: Option<Way>,
    /// The MAC address this box asks for the gateways from
    /// (`check_gateway`).
    pub source: [u8; 6],
    /// The setting.
    pub check: BreakoutCheck,
}

/// Where the tests of a breakout go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Way {
    /// The tunnel.
    pub tunnel: String,
    /// The server at its other end.
    pub server: SiteId,
    /// The WireGuard device it runs in, and the key of the server there;
    /// `None`: it is not encrypted.
    pub wireguard: Option<(String, WgKey)>,
}

/// The breakouts with the check of a network, from its controller.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Targets {
    pub list: Vec<Target>,
}

/// The status of the check of each router, for every network of the box,
/// with the check that keeps it ([`Leftover::id`]). The breakouts of two
/// networks may have routers of the same name (`wlbo<vid>`), of which those
/// of one network run at a time: the check that took a router last keeps
/// its status, and only that one deletes it.
fn statuses() -> &'static Mutex<BTreeMap<String, (u64, BreakoutCheckStatus)>> {
    static STATUS: OnceLock<Mutex<BTreeMap<String, (u64, BreakoutCheckStatus)>>> = OnceLock::new();
    STATUS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// The status of the check of the breakout with router `router`, where it
/// has the check.
pub fn status(router: &str) -> Option<BreakoutCheckStatus> {
    strict::asked();
    statuses()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(router)
        .map(|(_, s)| s.clone())
}

fn with_status(router: &str, f: impl FnOnce(&mut BreakoutCheckStatus)) {
    if let Some((_, s)) = statuses()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get_mut(router)
    {
        f(s);
    }
}

/// Starts the service: one task for the breakouts in fast mode ([`Check`]),
/// one for those in strict mode ([`strict::Strict`]), each with its own
/// table. `taken`: the breakouts both have taken up (their table is
/// written, or cannot be); `probes` and `asker`: whether the server
/// answers.
pub fn spawn(
    targets: watch::Receiver<Targets>,
    taken: watch::Sender<Targets>,
    sys: LinuxSystem,
    probes: ProbeTable,
    asker: Asker,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let (heard_tx, heard) = mpsc::unbounded_channel();
        let (fast_taken, fast) = watch::channel(Targets::default());
        let (strict_taken, held) = watch::channel(Targets::default());
        let mut check = Check::new(
            sys.clone(),
            probes.clone(),
            asker.clone(),
            heard_tx,
            targets.clone(),
        );
        let mut strict = strict::Strict::new(sys, probes, asker, targets.clone());
        let (_forget, forgets) = ForgetEntry::new(check.table.id);
        let (_strict_forget, strict_forgets) = ForgetEntry::new(strict.id());
        // (In this task, not in tasks of their own: where it is aborted,
        // both go.)
        let checks = async {
            tokio::join!(
                check.run(targets.clone(), fast_taken, heard, forgets),
                strict.run(targets.clone(), strict_taken, strict_forgets),
            )
        };
        tokio::select! {
            _ = checks => {}
            // (It never ends before them.)
            () = both_took(fast, held, &taken) => {}
        }
        tokio::join!(check.stop(), strict.stop());
    })
}

/// Says in `taken` what both tasks have taken up.
async fn both_took(
    mut fast: watch::Receiver<Targets>,
    mut strict: watch::Receiver<Targets>,
    taken: &watch::Sender<Targets>,
) {
    loop {
        let list = fast.borrow_and_update().clone();
        if *strict.borrow_and_update() == list {
            taken.send_if_modified(|t| {
                let changed = *t != list;
                if changed {
                    *t = list;
                }
                changed
            });
        }
        let changed = tokio::select! {
            changed = fast.changed() => changed,
            changed = strict.changed() => changed,
        };
        if changed.is_err() {
            return std::future::pending().await;
        }
    }
}

/// `wanderlan breakout --forget`: the verdicts of these breakouts (their
/// numbers; `None`: of all) are forgotten.
#[derive(Debug)]
pub struct Forget {
    ids: Option<BTreeSet<u16>>,
    /// Told when it is done.
    _done: mpsc::Sender<()>,
}

impl Forget {
    /// Whether the breakout `id` is meant.
    fn has(&self, id: u16) -> bool {
        self.ids.as_ref().is_none_or(|ids| ids.contains(&id))
    }
}

/// Where the checks of the box take a [`Forget`], by check
/// ([`Leftover::id`]).
static FORGETS: Mutex<BTreeMap<u64, mpsc::UnboundedSender<Forget>>> = Mutex::new(BTreeMap::new());

/// The place of one check in [`FORGETS`].
struct ForgetEntry(u64);

impl ForgetEntry {
    fn new(id: u64) -> (Self, mpsc::UnboundedReceiver<Forget>) {
        let (tx, rx) = mpsc::unbounded_channel();
        FORGETS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id, tx);
        (Self(id), rx)
    }
}

impl Drop for ForgetEntry {
    fn drop(&mut self) {
        FORGETS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.0);
    }
}

/// The checks forget their verdicts about the breakouts `ids` (`None`: of
/// all), so that the next connections are tested again. Returns once the
/// tables are without them (false: that took too long).
pub async fn forget(ids: Option<BTreeSet<u16>>) -> bool {
    let (done, mut all) = mpsc::channel(1);
    {
        let checks = FORGETS.lock().unwrap_or_else(PoisonError::into_inner);
        for tx in checks.values() {
            let _ = tx.send(Forget {
                ids: ids.clone(),
                _done: done.clone(),
            });
        }
    }
    drop(done);
    // (Nobody sends anything: it ends with the last [`Forget`].)
    tokio::time::timeout(FORGET_WAIT, all.recv()).await.is_ok()
}

/// A test waiting for its answer.
struct Pending {
    /// The test as it left.
    key: ProbeKey,
    flow: Flow,
    /// The router of its breakout.
    router: String,
    mode: CheckMode,
    silent: CheckSilent,
    remember: u32,
    /// The frame, for the second time and (TCP at the destination) the
    /// reset after it.
    frame: Vec<u8>,
    way: Way,
    device_mac: [u8; 6],
    gateway: [u8; 6],
    vid: u16,
    isn: u32,
    began: Instant,
    /// How often it went out while it waits, and when it does again.
    tests: u32,
    resend: Option<Instant>,
    stage: Stage,
    /// The connections that wait for this verdict (none for a destination
    /// that is blocked: is it still?).
    conns: HashSet<Conn>,
    why: Why,
}

/// What a test is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Why {
    /// A new connection.
    New,
    /// A destination that is blocked: is it still?
    Again,
    /// Connections that run without a verdict ([`open`]).
    Open,
}

impl Pending {
    /// Whether `answer` is one to this test: with its number, through the
    /// tunnel it went into.
    fn answered_by(&self, answer: &ProbeAnswer) -> bool {
        answer.is_about(&self.key, self.isn)
            && index_of(&self.way.tunnel).is_ok_and(|index| index == answer.tunnel)
    }

    /// The same, and with `check_gateway` from one of them only: that one is
    /// there then ([`gateway::Gateways::spoke`]).
    fn answered(
        &self,
        answer: &ProbeAnswer,
        gateways: &mut HashMap<String, gateway::Gateways>,
    ) -> bool {
        self.answered_by(answer)
            && (gateways.get_mut(&self.router)).is_none_or(|g| g.spoke(answer.mac))
    }

    /// Its connections pass untested: why no answer to it says nothing.
    fn unchecked(&self, why: &str) {
        with_status(&self.router, |s| {
            s.paused = Some(why.to_string());
            if self.why == Why::New {
                s.checked = s.checked.saturating_sub(1);
                s.unchecked += 1;
            }
        });
    }

    /// Whether `verdict` says nothing about the destination: no answer to
    /// the test of a connection that ran already, which the firewall may
    /// know.
    fn says_nothing(&self, verdict: &Verdict) -> bool {
        *verdict == Verdict::Unanswered
            && self.silent == CheckSilent::Block
            && self.flow.running
            && self.why != Why::Again
    }
}

/// How far a test is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// Its answer is awaited until then.
    Waiting(Instant),
    /// None came: it went out once more then, and the server is asked
    /// whether it answers.
    Asking(Instant),
    /// The server answers: the test has until then.
    Last(Instant),
}

/// What becomes of a test that waits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Due {
    /// Nothing yet.
    No,
    /// No answer came, and none means what `check_silent` says.
    Unanswered,
    /// No answer came: is the server there?
    Ask,
}

impl Stage {
    /// What becomes of the test at `now`, without an answer.
    fn due(self, silent: CheckSilent, now: Instant) -> Due {
        match self {
            Self::Waiting(until) if now >= until => match silent {
                CheckSilent::Allow => Due::Unanswered,
                CheckSilent::Block => Due::Ask,
            },
            Self::Last(until) if now >= until => Due::Unanswered,
            _ => Due::No,
        }
    }

    /// The stage after the server, asked at `asked`, answered within `rtt`
    /// (`Err`: did not, why); `Err`: the test says nothing. One that went
    /// out after that waits for the next question.
    fn heard(self, asked: Instant, rtt: Answered, now: Instant) -> Result<Self, &'static str> {
        match (self, rtt) {
            (Self::Asking(sent), _) if sent > asked => Ok(self),
            (Self::Asking(_), Ok(rtt)) => Ok(Self::Last(now + rtt.max(LAST))),
            (Self::Asking(_), Err(why)) => Err(why),
            (other, _) => Ok(other),
        }
    }
}

/// The answer of a server: its round trip, or why a test into the tunnel to
/// it says nothing.
type Answered = Result<Duration, &'static str>;
type Heard = (SiteId, Answered);

/// Whether something came through the tunnel `way` from the server (a
/// handshake of WireGuard counts). Where that cannot be told, it did.
async fn carried(sys: &LinuxSystem, way: &Way) -> bool {
    let Some((device, key)) = &way.wireguard else {
        return true;
    };
    let counts = match index_of(device) {
        Ok(index) => sys.net.wg_counts(index).await.map_err(|e| e.to_string()),
        Err(e) => Err(format!("{device}: {e}")),
    };
    match counts {
        Ok(peers) => came_from(&peers, key),
        Err(e) => {
            debug!("breakout check: {e}");
            true
        }
    }
}

/// Asks `server` whether it answers, and looks whether its tunnel (that of
/// one of `targets`) carries ([`carried`]).
fn answers(
    asker: &Asker,
    sys: &LinuxSystem,
    targets: &[Target],
    server: SiteId,
) -> impl Future<Output = Answered> + use<> {
    let (asker, sys) = (asker.clone(), sys.clone());
    let mut ways = targets.iter().filter_map(|t| t.way.as_ref());
    let way = ways.find(|w| w.server == server).cloned();
    async move {
        let carries = async {
            match &way {
                Some(way) => carried(&sys, way).await,
                None => true,
            }
        };
        match tokio::join!(asker.ask(server), carries) {
            (None, _) => Err(SERVER_SILENT),
            (Some(_), false) => Err(TUNNEL_SILENT),
            (Some(rtt), true) => Ok(rtt),
        }
    }
}

/// True while `server` answers the control probes (three lost in a row: it
/// does not).
fn reachable(probes: &ProbeTable, server: SiteId) -> bool {
    probes
        .read()
        .ok()
        .and_then(|t| t.get(&server).map(|p| p.reachable))
        .unwrap_or(false)
}

/// Whether a WireGuard device whose peers received and sent this much (key,
/// bytes from it, bytes to it) got anything from `key`.
fn came_from(peers: &[(WgKey, u64, u64)], key: &WgKey) -> bool {
    peers.iter().any(|(k, rx, _)| k == key && *rx > 0)
}

/// Who answered for the gateways of a breakout (its router, the setting
/// they are from): by address; `None`: they could not be asked.
type Found = (String, CheckGateway, Option<gateway::Answers>);

/// What the programs heard of the devices, to ask for a gateway in the name
/// of one of them (blocking: thousands of entries, a system call each).
fn devices_heard(sys: &LinuxSystem) -> Vec<Neighbour> {
    sys.devices()
        .inspect_err(|e| debug!("breakout check: the devices' addresses are not read: {e}"))
        .map_or_else(|_| Vec::new(), |devices| devices.neighbours)
}

/// The NFLOG thread.
struct Reader {
    stop: Arc<AtomicBool>,
    /// Reports were lost: the connections in them pass unchecked, whichever
    /// they were.
    lost: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Reader {
    fn start(tx: mpsc::Sender<Logged>) -> std::io::Result<Self> {
        let mut nflog = Nflog::bind(NFLOG_GROUP, NFLOG_SNAPLEN, NFLOG_WAIT)?;
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let lost = Arc::new(AtomicBool::new(false));
        let loses = lost.clone();
        let thread = std::thread::Builder::new()
            .name("breakout-check".into())
            .spawn(move || {
                while !stopped.load(Ordering::Relaxed) {
                    match nflog.receive() {
                        Ok(packets) => {
                            for p in packets {
                                // Full: the task is behind; this one passes
                                // unchecked.
                                if tx.try_send(p).is_err() {
                                    loses.store(true, Ordering::Relaxed);
                                    debug!("breakout check: a reported connection was dropped");
                                }
                            }
                        }
                        Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => {
                            loses.store(true, Ordering::Relaxed);
                            warn!("breakout check: the kernel dropped reports of new connections");
                        }
                        Err(e) => {
                            warn!("breakout check: reading NFLOG group {NFLOG_GROUP}: {e}");
                            std::thread::sleep(NFLOG_WAIT);
                        }
                    }
                }
            })?;
        Ok(Self {
            stop,
            lost,
            thread: Some(thread),
        })
    }

    async fn stop(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = tokio::task::spawn_blocking(move || t.join()).await;
        }
    }
}

impl Drop for Reader {
    /// Also where its task was aborted (a service that did not end in time
    /// after its network went): the thread ends within [`NFLOG_WAIT`] and
    /// frees the NFLOG group.
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// The check whose table is there: the one that wrote it last (0: none). The
/// box has one table of the check ([`fwcheck::TABLE`]) and runs the breakouts
/// of one of its networks at most (see `wanderlan_core::merge`); where those
/// of a network that goes pass to a later one, the check of that one writes
/// the table anew. Writes and deletes take their turns: a late delete of the
/// check of the network that went leaves the new table alone.
static OWNER: tokio::sync::Mutex<u64> = tokio::sync::Mutex::const_new(0);
/// The same for the table of strict mode
/// ([`wanderlan_core::fwcheck::strict::TABLE`]).
static STRICT_OWNER: tokio::sync::Mutex<u64> = tokio::sync::Mutex::const_new(0);
/// The number of the next check ([`OWNER`]).
static NEXT_CHECK: AtomicU64 = AtomicU64::new(1);

/// The tables of the check: that of fast mode, that of strict mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Table {
    Fast,
    Strict,
}

impl Table {
    /// Whether the breakout `t` is in it.
    fn has(self, t: &Target) -> bool {
        t.check.on() && t.check.strict() == (self == Self::Strict)
    }

    /// Writes it anew (`script`): it is that of check `id` then.
    async fn write(self, id: u64, script: &str) -> SysResult<()> {
        let mut owner = match self {
            Self::Fast => OWNER.lock().await,
            Self::Strict => STRICT_OWNER.lock().await,
        };
        *owner = id;
        wanderlan_core::sys::fwcheck::apply_table(script).await
    }

    /// Deletes it where check `id` wrote it last ([`delete_own`]).
    async fn delete(self, id: u64) -> SysResult<bool> {
        use wanderlan_core::sys::fwcheck::{delete_strict_table, delete_table};
        match self {
            Self::Fast => delete_own(&OWNER, id, delete_table).await,
            Self::Strict => delete_own(&STRICT_OWNER, id, delete_strict_table).await,
        }
    }

    /// What the log says once it is gone.
    fn off(self) -> &'static str {
        match self {
            Self::Fast => "Breakout check off",
            Self::Strict => "Strict breakout check off",
        }
    }
}

/// The table of the check where its service does not get to delete it. The
/// service of a network that goes deletes it (the reset does too where no
/// other network is on the box), and is aborted where it did not end within
/// the grace of the services of a network that went, also in the middle of
/// a call of nft (one may take 30 s, and is killed with it), or of a write
/// that ends after the delete of the reset. A table the network wants no
/// more goes then all the same, in a task of its own (nft has its timeout
/// there too); one it still wants stays, as at the stop of the daemon.
struct Leftover {
    /// This check, as [`OWNER`] names it.
    id: u64,
    table: Table,
    /// The breakouts as the controller gave them last.
    wanted: watch::Receiver<Targets>,
    /// The table may be there: a write of it began, and it was not deleted
    /// since.
    there: bool,
}

impl Leftover {
    fn new(table: Table, wanted: watch::Receiver<Targets>) -> Self {
        Self {
            id: NEXT_CHECK.fetch_add(1, Ordering::Relaxed),
            table,
            wanted,
            there: false,
        }
    }

    /// Writes the table anew (`script`): it is this check's then.
    async fn write(&mut self, script: &str) -> SysResult<()> {
        self.there = true;
        self.table.write(self.id, script).await
    }

    /// Deletes the table, where this check wrote it last.
    async fn delete(&mut self) -> SysResult<()> {
        self.table.delete(self.id).await?;
        self.there = false;
        Ok(())
    }
}

impl Drop for Leftover {
    fn drop(&mut self) {
        let (id, table) = (self.id, self.table);
        let off = !self.wanted.borrow().list.iter().any(|t| table.has(t));
        if self.there
            && off
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            runtime.spawn(async move {
                match table.delete(id).await {
                    Ok(true) => log_change!("{}", table.off()),
                    Ok(false) => {}
                    Err(e) => warn!("breakout check: {e}"),
                }
            });
        }
    }
}

/// Deletes the table with `delete` where check `id` wrote it last (`owner`,
/// see [`OWNER`]): whether it did. Else it is that of the check of another
/// network now, and stays.
async fn delete_own<F>(
    owner: &tokio::sync::Mutex<u64>,
    id: u64,
    delete: impl FnOnce() -> F,
) -> SysResult<bool>
where
    F: std::future::Future<Output = SysResult<()>>,
{
    let mut owner = owner.lock().await;
    if *owner != id {
        return Ok(false);
    }
    delete().await?;
    *owner = 0;
    Ok(true)
}

struct Check {
    sys: LinuxSystem,
    probes: ProbeTable,
    asker: Asker,
    heard: mpsc::UnboundedSender<Heard>,
    /// The servers asked whether they answer, and when.
    asking: HashMap<SiteId, Instant>,
    carries: Carries,
    targets: Vec<Target>,
    /// The routers of the table as written, with their `check_remember`.
    written: Option<Vec<(String, u32)>>,
    table: Leftover,
    /// Why no test runs at all (the table or NFLOG failed).
    broken: Option<String>,
    /// When the NFLOG group is bound again (another had it).
    rebind: Option<Instant>,
    reader: Option<Reader>,
    logged: Option<mpsc::Receiver<Logged>>,
    pending: HashMap<VerdictKey, Pending>,
    /// Verdicts made, until they end (`check_remember`): a connection
    /// reported meanwhile (the table had no element yet) gets it at once.
    recent: Recent,
    /// Interface index → router.
    routers: HashMap<u32, String>,
    /// The tests of the current second, by router.
    rate: HashMap<String, share::Rate>,
    /// The gateways of `check_gateway`, by router (those with one).
    gateways: HashMap<String, gateway::Gateways>,
    found: mpsc::UnboundedSender<Found>,
    founds: Option<mpsc::UnboundedReceiver<Found>>,
    /// The verdicts told in the log, per router.
    told: HashMap<String, Told>,
    /// The connections that run without a verdict, by router.
    open: HashMap<String, open::Open>,
}

impl Check {
    fn new(
        sys: LinuxSystem,
        probes: ProbeTable,
        asker: Asker,
        heard: mpsc::UnboundedSender<Heard>,
        wanted: watch::Receiver<Targets>,
    ) -> Self {
        let (found, founds) = mpsc::unbounded_channel();
        Self {
            gateways: HashMap::new(),
            found,
            founds: Some(founds),
            sys,
            probes,
            asker,
            heard,
            asking: HashMap::new(),
            carries: Carries::new(Instant::now()),
            targets: Vec::new(),
            written: None,
            table: Leftover::new(Table::Fast, wanted),
            broken: None,
            rebind: None,
            reader: None,
            logged: None,
            pending: HashMap::new(),
            recent: Recent::default(),
            routers: HashMap::new(),
            rate: HashMap::new(),
            told: HashMap::new(),
            open: HashMap::new(),
        }
    }

    async fn run(
        &mut self,
        mut targets: watch::Receiver<Targets>,
        taken: watch::Sender<Targets>,
        mut heard: mpsc::UnboundedReceiver<Heard>,
        mut forgets: mpsc::UnboundedReceiver<Forget>,
    ) {
        let first = targets.borrow_and_update().clone();
        self.update(first.clone()).await;
        taken.send_replace(first);
        let mut look = tokio::time::interval_at(tokio::time::Instant::now() + LOOK, LOOK);
        look.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut firewall = crate::firewall::looks();
        // When the waiting tests are read next (`None`: none waits): that
        // moment stays, however many connections are reported before it.
        let mut next: Option<Instant> = None;
        let mut founds = self.founds.take();
        loop {
            next = match next {
                _ if self.pending.is_empty() => None,
                None => Some(Instant::now() + POLL),
                at => at,
            };
            let now = Instant::now();
            let ask = self.gateways.values().filter_map(|g| g.next(now)).min();
            let open = self.open.values().map(|o| o.next).min();
            tokio::select! {
                changed = targets.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    let list = targets.borrow_and_update().clone();
                    self.update(list.clone()).await;
                    taken.send_replace(list);
                }
                Some(p) = recv(&mut self.logged) => {
                    self.reported(p).await;
                    // What else came meanwhile, at once.
                    for _ in 0..BATCH {
                        let Some(p) = self.logged.as_mut().and_then(|l| l.try_recv().ok()) else {
                            break;
                        };
                        self.reported(p).await;
                    }
                }
                Some((server, rtt)) = heard.recv() => self.heard(server, rtt).await,
                Some(found) = recv_found(&mut founds) => self.gateways_heard(found),
                Some(what) = forgets.recv() => {
                    // (Its sets know no breakout: all of them.)
                    if self.targets.iter().any(|t| what.has(t.id)) {
                        self.written = None;
                        let list = self.targets.clone();
                        self.update(Targets { list }).await;
                    }
                }
                () = sleep_until(ask) => self.ask_gateways(),
                () = sleep_until(open) => self.test_open().await,
                () = sleep_until(next) => {
                    next = None;
                    self.poll().await;
                }
                _ = look.tick() => self.look().await,
                _ = firewall.next() => self.look().await,
                () = sleep_until(self.rebind) => {
                    self.rebind = None;
                    let list = self.targets.clone();
                    self.update(Targets { list }).await;
                }
            }
        }
    }

    /// Looks whether all is as it should be: the table, which a `nft flush
    /// ruleset` of someone else takes away, is written again, and so is
    /// what failed; a server that answers again pauses nothing.
    async fn look(&mut self) {
        if self.targets.is_empty() {
            return;
        }
        if (self.reader.as_ref()).is_some_and(|r| r.lost.swap(false, Ordering::Relaxed)) {
            self.open_all();
        }
        for t in &self.targets {
            if t.way.as_ref().is_some_and(|w| self.reachable(w.server)) {
                with_status(&t.router, |s| {
                    if is_silence(s.paused.as_deref()) {
                        s.paused = None;
                    }
                });
            }
        }
        if self.written.is_some() {
            match wanderlan_core::sys::fwcheck::table_there().await {
                Ok(true) => {}
                Ok(false) => {
                    warn!(
                        "breakout check: its nftables table is gone or changed, it is written again"
                    );
                    self.written = None;
                }
                Err(e) => debug!("breakout check: {e}"),
            }
        }
        if self.written.is_none() || self.reader.is_none() {
            let list = self.targets.clone();
            self.update(Targets { list }).await;
        }
        self.ask_new();
    }

    /// Asks the servers whose tunnel is not known to carry: the time until
    /// no answer counts ([`SETTLE`]) does not wait for the first test that
    /// gets none.
    fn ask_new(&mut self) {
        let ways = self.targets.iter().filter_map(|t| t.way.as_ref());
        let servers: BTreeSet<SiteId> = ways
            .map(|w| w.server)
            .filter(|s| !self.carries.known(*s))
            .collect();
        for server in servers {
            self.ask(server);
        }
    }

    /// True while `server` answers the control probes.
    fn reachable(&self, server: SiteId) -> bool {
        reachable(&self.probes, server)
    }

    /// Takes the breakouts of the controller that are in fast mode: the
    /// table and the NFLOG group follow them.
    async fn update(&mut self, targets: Targets) {
        let mut list = targets.list;
        list.retain(|t| Table::Fast.has(t));
        let checked: Vec<(String, u32)> = list
            .iter()
            .map(|t| (t.router.clone(), t.check.remember_secs))
            .collect();
        // The status of each router with the check, the counters kept; that
        // of the check of another network (its breakouts ran) anew.
        {
            let me = self.table.id;
            let mut all = statuses().lock().unwrap_or_else(PoisonError::into_inner);
            all.retain(|r, (owner, _)| *owner != me || checked.iter().any(|(c, _)| c == r));
            for t in &list {
                let fresh = (me, BreakoutCheckStatus::default());
                let (owner, s) = all.entry(t.router.clone()).or_insert(fresh);
                if *owner != me {
                    *owner = me;
                    *s = BreakoutCheckStatus::default();
                }
                s.mode = t.check.mode.as_str().to_string();
                s.check_mode = Some(t.check.pace.as_str().to_string());
                s.silent = t.check.silent.as_str().to_string();
                s.remember_secs = t.check.remember_secs;
                s.wait_ms = t.check.wait_ms;
            }
        }
        // The connections that run when a breakout with the check comes: those
        // of before a restart of the daemon, and of before the check.
        let now = Instant::now();
        self.open.retain(|r, _| checked.iter().any(|(c, _)| c == r));
        for (router, _) in &checked {
            if !self.targets.iter().any(|t| t.router == *router) {
                self.open.insert(router.clone(), open::Open::all(now));
            }
        }
        self.targets = list;
        self.ask_new();
        self.follow_gateways();
        self.routers.clear();
        for t in &self.targets {
            if let Ok(index) = index_of(&t.router) {
                self.routers.insert(index, t.router.clone());
            }
        }
        // Tests of breakouts that went: dropped (their connections pass).
        let gone: Vec<VerdictKey> = self
            .pending
            .iter()
            .filter(|(_, p)| !self.targets.iter().any(|t| t.router == p.router))
            .map(|(k, _)| *k)
            .collect();
        for k in gone {
            if let Some(p) = self.pending.remove(&k) {
                let _ = self.sys.check_probe_remove(&p.key);
            }
        }
        if self.written.as_ref() != Some(&checked) {
            if checked.is_empty() {
                if self.table.there {
                    if let Err(e) = self.table.delete().await {
                        warn!("breakout check: {e}");
                    }
                    log_change!("Breakout check off");
                }
                self.written = None;
                self.broken = None;
            } else {
                match self.table.write(&fwcheck::nft_script(&checked)).await {
                    Ok(()) => {
                        // The sets came empty.
                        self.recent.clear();
                        self.written = Some(checked.clone());
                        self.broken = None;
                        log_change!(
                            "Breakout check on for {}",
                            checked
                                .iter()
                                .map(|(r, _)| r.as_str())
                                .collect::<Vec<_>>()
                                .join(", ")
                        );
                    }
                    Err(e) => {
                        self.written = None;
                        self.breaks(format!("the table of the check: {e}"));
                    }
                }
            }
        }
        // The NFLOG group: bound while the table is there.
        if self.written.is_some() && self.reader.is_none() {
            let (tx, rx) = mpsc::channel(QUEUE);
            match Reader::start(tx) {
                Ok(reader) => {
                    self.reader = Some(reader);
                    self.logged = Some(rx);
                    self.broken = None;
                    self.rebind = None;
                }
                Err(e) => {
                    let (why, soon) = unbound(&e);
                    self.rebind = soon.then(|| Instant::now() + REBIND);
                    self.breaks(why);
                }
            }
        } else if self.written.is_none()
            && let Some(reader) = self.reader.take()
        {
            self.logged = None;
            reader.stop().await;
        }
        self.publish_paused();
        self.set_pending().await;
    }

    /// No test runs, `why`: logged once, as it is tried again every [`LOOK`].
    fn breaks(&mut self, why: String) {
        // (What comes until then is not even reported.)
        self.open_all();
        if self.broken.as_ref() != Some(&why) {
            warn!("breakout check: {why}");
        }
        self.broken = Some(why);
    }

    /// The paused reasons of the statuses: why connections pass untested.
    fn publish_paused(&self) {
        for t in &self.targets {
            let reason = self.broken.clone().or_else(|| {
                t.way
                    .is_none()
                    .then(|| "no tunnel to the server carries the VLAN".to_string())
            });
            let reason = reason.or_else(|| self.gateways.get(&t.router)?.missing());
            with_status(&t.router, |s| s.paused = reason);
        }
    }

    /// The gateways of `check_gateway` as the targets have them: those of a
    /// breakout whose setting stayed keep what is known of them.
    fn follow_gateways(&mut self) {
        let targets = &self.targets;
        self.gateways.retain(|router, g| {
            (targets.iter()).any(|t| t.router == *router && t.check.gateway == g.setting())
        });
        for t in targets {
            if t.check.gateway.is_set() {
                self.gateways
                    .entry(t.router.clone())
                    .or_insert_with(|| gateway::Gateways::new(t.check.gateway))
                    .over(t.way.as_ref().map(|w| w.tunnel.as_str()));
            }
            let known = self.gateways.get(&t.router).map(gateway::Gateways::status);
            with_status(&t.router, |s| s.gateways = known.unwrap_or_default());
        }
    }

    /// Asks for the gateways whose turn it is, where the server is there.
    fn ask_gateways(&mut self) {
        let now = Instant::now();
        for t in &self.targets {
            let there = (t.way.as_ref()).is_some_and(|w| self.reachable(w.server));
            let Some(g) = self.gateways.get_mut(&t.router) else {
                continue;
            };
            if g.next(now).is_none_or(|at| at > now) {
                continue;
            }
            let questions = g.ask(now);
            let Some(way) = t.way.clone().filter(|_| there) else {
                g.heard(None, now);
                continue;
            };
            let (router, setting, found) = (t.router.clone(), g.setting(), self.found.clone());
            let (vid, source, sys) = (t.vid, t.source, self.sys.clone());
            tokio::task::spawn_blocking(move || {
                let devices = || devices_heard(&sys);
                let heard = gateway::ask_for(&way.tunnel, vid, source, &questions, devices)
                    .inspect_err(|e| debug!("breakout check: the gateways of {router}: {e}"))
                    .ok();
                let _ = found.send((router, setting, heard));
            });
        }
    }

    /// Who answered for the gateways of a breakout.
    fn gateways_heard(&mut self, (router, setting, heard): Found) {
        let Some(g) = self.gateways.get_mut(&router) else {
            return;
        };
        if g.setting() != setting {
            return;
        }
        let before = g.missing();
        if !g.heard(heard.as_ref(), Instant::now()) {
            return;
        }
        let (missing, known) = (g.missing(), g.status());
        if let Some(why) = missing.as_ref().filter(|_| before.is_none()) {
            warn!("breakout check: {router}: {why}");
        }
        with_status(&router, |s| {
            s.gateways = known;
            // (Another reason stays.)
            if s.paused.is_none() || s.paused == before {
                s.paused = missing;
            }
        });
    }

    /// A new connection the table reported, or one packet to a destination
    /// that is blocked (`again`: only whether it still is, nothing is
    /// counted).
    async fn reported(&mut self, logged: Logged) {
        let router = match self.routers.get(&logged.indev) {
            Some(r) => r.clone(),
            None => {
                // An index that changed (the router made anew): look again.
                self.routers.clear();
                for t in &self.targets {
                    if let Ok(index) = index_of(&t.router) {
                        self.routers.insert(index, t.router.clone());
                    }
                }
                match self.routers.get(&logged.indev) {
                    Some(r) => r.clone(),
                    None => return,
                }
            }
        };
        let Some(target) = self.targets.iter().find(|t| t.router == router).cloned() else {
            return;
        };
        let again = logged.again;
        let Ok(flow) = fwcheck::parse_flow(&logged.packet) else {
            if !again {
                with_status(&router, |s| s.unchecked += 1);
            }
            return;
        };
        if let (Some(g), Some(mac)) = (self.gateways.get_mut(&router), logged.hwaddr) {
            g.seen(mac, flow.key.device, Instant::now());
        }
        let vk = flow.verdict_key();
        let conn = conn_of(&flow);
        // A test of the same destination waits: this one waits with it. But
        // where that is made of a connection that ran already, no answer to
        // it would say nothing about this new one, which gets its own (and
        // the others wait for that).
        let own = !again && !flow.running;
        let before = (self.pending.get(&vk))
            .filter(|p| own && (p.flow.running || p.why == Why::Open) && p.why != Why::Again)
            .map(|p| p.key);
        if before.is_none()
            && let Some(p) = self.pending.get_mut(&vk)
        {
            if !again && p.conns.len() < CONNS {
                p.conns.insert(conn);
            }
            return;
        }
        // A verdict made a moment ago (its element was not in the table
        // yet when this one came).
        if !again && let Some(allow) = self.recent.get(&vk, Instant::now()) {
            if !allow {
                cut(vec![conn]).await;
                with_status(&router, |s| s.cut += 1);
            }
            return;
        }
        let why = if again { Why::Again } else { Why::New };
        let begun = match logged.hwaddr {
            Some(mac) => self.begin(&target, flow, mac, why, before, [conn]).await,
            None => false,
        };
        if !begun && !again {
            with_status(&router, |s| s.unchecked += 1);
            self.passes(&router, [conn]);
        }
    }

    /// `conns` of `router` run without a verdict: they are tested later.
    fn passes(&mut self, router: &str, conns: impl IntoIterator<Item = Conn>) {
        let now = Instant::now();
        self.open
            .entry(router.to_string())
            .or_insert_with(|| open::Open::none(now))
            .add(conns, now);
    }

    /// Any connection that runs may have passed without a verdict.
    fn open_all(&mut self) {
        let now = Instant::now();
        for t in &self.targets {
            self.open.insert(t.router.clone(), open::Open::all(now));
        }
    }

    /// Tests the connections that run without a verdict ([`open`]), a few of
    /// each breakout that is due.
    async fn test_open(&mut self) {
        let now = Instant::now();
        let due: Vec<String> = self
            .open
            .iter()
            .filter(|(_, o)| o.next <= now)
            .map(|(r, _)| r.clone())
            .collect();
        for router in due {
            let Some(target) = self.targets.iter().find(|t| t.router == router).cloned() else {
                self.open.remove(&router);
                continue;
            };
            let moved = self.test_open_of(&target).await;
            let now = Instant::now();
            match self.open.get_mut(&router) {
                Some(o) if o.is_done() => {
                    self.open.remove(&router);
                }
                Some(o) => match moved {
                    Some(moved) => o.looked(moved, now),
                    None => o.next = now + open::EVERY,
                },
                None => {}
            }
        }
    }

    /// Tests those of `target`: whether anything came of it (`None`: a test
    /// says nothing yet).
    async fn test_open_of(&mut self, target: &Target) -> Option<bool> {
        let way = target.way.as_ref()?;
        let now = Instant::now();
        if self.broken.is_some() || !self.reachable(way.server) {
            return None;
        }
        if !self.counts(way.server, now) {
            if !self.carries.known(way.server) {
                self.ask(way.server);
            }
            return None;
        }
        let mark = wanderlan_core::breakout::MARK_BASE | u32::from(target.id);
        let read = tokio::task::spawn_blocking(move || wanderlan_core::sys::fwcheck::running(mark));
        let running = match read.await {
            Ok(Ok(running)) => running,
            Ok(Err(e)) => {
                debug!("breakout check: the running connections: {e}");
                return Some(false);
            }
            Err(e) => {
                debug!("breakout check: the running connections: {e}");
                return Some(false);
            }
        };
        let left = self.open.get_mut(&target.router)?.running(&running);
        if left.is_empty() {
            return Some(true);
        }
        let neighbours = match index_of(&target.router) {
            Ok(index) => self.sys.net.neighbours(index).await.unwrap_or_default(),
            Err(_) => BTreeMap::new(),
        };
        let mut tests = 0;
        let mut moved = false;
        for (vk, conns) in left {
            if self.pending.contains_key(&vk) {
                continue;
            }
            // (One that came meanwhile was tested.)
            if let Some(allow) = self.recent.get(&vk, now) {
                if !allow {
                    with_status(&target.router, |s| s.cut += conns.len() as u64);
                    cut(conns).await;
                }
                if let Some(o) = self.open.get_mut(&target.router) {
                    o.settled(&vk);
                }
                moved = true;
                continue;
            }
            let may = (self.open.get(&target.router)).is_some_and(|o| o.may(&vk, now));
            let Some(mac) = neighbours.get(&vk.device).filter(|_| may) else {
                continue;
            };
            let random = crate::random::bytes::<2>().map_or(0, u16::from_ne_bytes);
            let flow = open::test_flow(&vk, open::test_port(random, &conns));
            if self.begin(target, flow, *mac, Why::Open, None, conns).await {
                moved = true;
                tests += 1;
                if tests >= open::TESTS {
                    break;
                }
            }
        }
        Some(moved)
    }

    /// Whether no answer to a test that went to `server` at `began` says
    /// something ([`Carries::counts`]).
    fn counts(&self, server: SiteId, began: Instant) -> bool {
        let started = crate::probe::peer_started(&self.probes, server);
        self.carries.counts(server, began, started)
    }

    /// Sends a test of `flow`, from the device with the MAC address
    /// `device_mac`, for `conns` (and those that wait for the test
    /// `before`, which it replaces): false where none can be made.
    async fn begin(
        &mut self,
        target: &Target,
        flow: Flow,
        device_mac: [u8; 6],
        why: Why,
        before: Option<ProbeKey>,
        conns: impl IntoIterator<Item = Conn>,
    ) -> bool {
        let router = target.router.clone();
        let vk = flow.verdict_key();
        if self.broken.is_some() {
            return false;
        }
        let Some(way) = target.way.clone() else {
            return false;
        };
        // No test gets through, so none would say anything.
        if !self.reachable(way.server) {
            with_status(&router, |s| s.paused = Some(SERVER_SILENT.to_string()));
            return false;
        }
        if !self.take_rate(&router, device_mac) || !self.has_place(device_mac) {
            return false;
        }
        // The gateway of `check_gateway`, else the one the device uses.
        let set = self.gateways.get(&router);
        let gw_key = GwKey {
            id: target.id,
            family: flow.key.family,
            device: device_mac,
        };
        let learned = match set {
            Some(set) => Ok(set.target(flow.key.family)),
            None => self.sys.check_gateway(&gw_key),
        };
        let gateway = match learned {
            Ok(Some(mac)) => mac,
            Ok(None) if set.is_some() => {
                let why = set.and_then(gateway::Gateways::missing);
                with_status(&router, |s| s.paused = why);
                return false;
            }
            Ok(None) => {
                debug!(
                    "breakout check: no gateway learned yet for {} in VLAN {}",
                    wanderlan_core::breakout::mac_text(&device_mac),
                    target.vid
                );
                return false;
            }
            Err(e) => {
                debug!("breakout check: {e}");
                return false;
            }
        };
        let Some(ttl) = target.check.mode.ttl() else {
            return false;
        };
        let isn = crate::random::bytes::<4>().map_or(0x5748_0000, u32::from_ne_bytes);
        let frame = fwcheck::probe_frame(&flow, device_mac, gateway, target.vid, ttl, isn);
        let mut conns: HashSet<Conn> = conns.into_iter().collect();
        if why == Why::Again {
            conns.clear();
        }
        if let Some(key) = before {
            let _ = self.sys.check_probe_remove(&key);
            if let Some(p) = self.pending.remove(&vk) {
                if p.why == Why::New {
                    with_status(&router, |s| s.checked = s.checked.saturating_sub(1));
                }
                conns.extend(p.conns);
            }
        }
        if let Err(e) = self.sys.check_probe_add(&flow.key) {
            debug!("breakout check: {e}");
            return false;
        }
        let now = Instant::now();
        let wait = Duration::from_millis(u64::from(target.check.wait_ms));
        self.pending.insert(
            vk,
            Pending {
                key: flow.key,
                flow,
                router: router.clone(),
                mode: target.check.mode,
                silent: target.check.silent,
                remember: target.check.remember_secs,
                frame,
                way,
                device_mac,
                gateway,
                vid: target.vid,
                isn,
                began: now,
                tests: 1,
                resend: Some(now + hold::resend_after(1)),
                stage: Stage::Waiting(now + wait),
                conns,
                why,
            },
        );
        self.set_pending().await;
        let sent = self
            .pending
            .get(&vk)
            .map(|p| rawframe::send_marked(&p.way.tunnel, &p.frame, PROBE_MARK));
        match sent {
            Some(Ok(())) => {
                with_status(&router, |s| {
                    if why == Why::New {
                        s.checked += 1;
                    }
                    // (Whether the server answers, its answers say.)
                    if !is_silence(s.paused.as_deref()) {
                        s.paused = None;
                    }
                });
                true
            }
            Some(Err(e)) => {
                // Down or not there: the connections pass untested.
                let mut tunnel = String::new();
                if let Some(p) = self.pending.remove(&vk) {
                    let _ = self.sys.check_probe_remove(&p.key);
                    tunnel = p.way.tunnel;
                    // (Those that waited for another test before too.)
                    self.passes(&router, p.conns);
                }
                self.set_pending().await;
                let reason = if matches!(e.raw_os_error(), Some(libc::ENETDOWN | libc::ENODEV)) {
                    format!("the tunnel {tunnel} is down")
                } else {
                    format!("cannot send into the tunnel: {e}")
                };
                with_status(&router, |s| s.paused = Some(reason));
                false
            }
            None => false,
        }
    }

    /// Takes one test of the rate of `router` for `device`; false: none left
    /// for it this second.
    fn take_rate(&mut self, router: &str, device: [u8; 6]) -> bool {
        let second = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        self.rate
            .entry(router.to_string())
            .or_default()
            .take(device, second)
    }

    /// Whether one more test of `device` may wait for its answer.
    fn has_place(&self, device: [u8; 6]) -> bool {
        let own = || {
            self.pending
                .values()
                .filter(|p| p.device_mac == device)
                .count()
        };
        share::waits(self.pending.len(), PROBE_MAP_SIZE as usize, own)
    }

    /// Reads the answers of the waiting tests; makes the verdicts of those
    /// answered or due.
    async fn poll(&mut self) {
        let now = Instant::now();
        let mut done: Vec<(VerdictKey, Verdict)> = Vec::new();
        let mut ask: HashSet<SiteId> = HashSet::new();
        let keys: Vec<VerdictKey> = self.pending.keys().copied().collect();
        for vk in keys {
            let Some(p) = self.pending.get_mut(&vk) else {
                continue;
            };
            match self.sys.check_probe_answer(&p.key) {
                Ok(Some(answer)) if p.answered(&answer, &mut self.gateways) => {
                    done.push((vk, fwcheck::verdict(p.mode, &p.key, &answer)));
                    continue;
                }
                // Not to this test: it waits on, its entry anew (the
                // programs write the first answer only).
                Ok(Some(answer)) => {
                    debug!("breakout check: not an answer to the test: {answer:?}");
                    let _ = self.sys.check_probe_add(&p.key);
                }
                Ok(None) => {}
                Err(e) => debug!("breakout check: {e}"),
            }
            match p.stage.due(p.silent, now) {
                Due::Unanswered => done.push((vk, Verdict::Unanswered)),
                Due::Ask => {
                    p.stage = Stage::Asking(now);
                    p.resend = None;
                    let _ = rawframe::send_marked(&p.way.tunnel, &p.frame, PROBE_MARK);
                    ask.insert(p.way.server);
                }
                Due::No if p.resend.is_some_and(|at| now >= at) => {
                    p.tests = p.tests.saturating_add(1);
                    p.resend = Some(now + hold::resend_after(p.tests));
                    let _ = rawframe::send_marked(&p.way.tunnel, &p.frame, PROBE_MARK);
                }
                Due::No => {}
            }
        }
        for server in ask {
            self.ask(server);
        }
        if done.is_empty() {
            return;
        }
        let mut script = Vec::new();
        let mut cuts = Vec::new();
        let mut resets = Vec::new();
        for (vk, verdict) in done {
            let Some(p) = self.pending.remove(&vk) else {
                continue;
            };
            let _ = self.sys.check_probe_remove(&p.key);
            if verdict == Verdict::Unanswered {
                let to = self.counts(p.way.server, p.began).then_some(p.gateway);
                if let Some(g) = self.gateways.get_mut(&p.router) {
                    g.doubt(to, now);
                }
            }
            if verdict == Verdict::Unanswered
                && p.silent == CheckSilent::Block
                && !self.counts(p.way.server, p.began)
            {
                p.unchecked(UNSETTLED);
                self.passes(&p.router, p.conns);
                continue;
            }
            // The connections ran so far: a few tests more.
            if verdict == Verdict::Unanswered
                && p.silent == CheckSilent::Block
                && p.why == Why::Open
                && let Some(o) = self.open.get_mut(&p.router)
                && !o.unanswered(vk, now)
            {
                o.soon(now);
                continue;
            }
            if p.why != Why::Again
                && let Some(o) = self.open.get_mut(&p.router)
            {
                o.settled(&vk);
            }
            if p.mode == CheckMode::Destination && p.key.proto == fwcheck::PROTO_TCP {
                let reset = fwcheck::reset_frame(&p.flow, p.device_mac, p.gateway, p.vid, p.isn);
                let _ = rawframe::send_marked(&p.way.tunnel, &reset, PROBE_MARK);
            }
            if p.says_nothing(&verdict) {
                info!(
                    "Breakout check: {} to {} ({}) ran before it came to the breakout, and its test got no answer: reset, nothing is remembered",
                    vk.device,
                    vk.destination(),
                    fwcheck::proto_name(vk.proto),
                );
                with_status(&p.router, |s| {
                    s.checked = s.checked.saturating_sub(1);
                    s.cut += p.conns.len() as u64;
                });
                resets.extend(p.conns);
                continue;
            }
            let (allow, answer) = match &verdict {
                Verdict::Passed => (true, None),
                Verdict::Refused(what) => (false, Some(what.clone())),
                Verdict::Unanswered => (
                    p.silent == CheckSilent::Allow,
                    Some("no answer".to_string()),
                ),
            };
            if verdict != Verdict::Unanswered {
                with_status(&p.router, |s| {
                    if is_silence(s.paused.as_deref()) {
                        s.paused = None;
                    }
                });
            }
            let remember = Duration::from_secs(u64::from(p.remember));
            if p.why == Why::Again {
                // Still refused: the block in the table stands.
                if allow {
                    if let Some(more) = self.told.entry(p.router.clone()).or_default().note(now) {
                        info!(
                            "Breakout check: {} to {} ({}) passes the firewall of the server site again{}",
                            vk.device,
                            vk.destination(),
                            fwcheck::proto_name(vk.proto),
                            more_text(more, &p.router),
                        );
                    }
                    self.recent.insert(vk, true, now + remember, now);
                    script.push((vk, Put::Release, p.remember));
                }
                continue;
            }
            with_status(&p.router, |s| {
                if p.why == Why::Open {
                    s.checked += 1;
                }
                match verdict {
                    Verdict::Passed => s.passed += 1,
                    Verdict::Refused(_) => s.refused += 1,
                    Verdict::Unanswered => s.unanswered += 1,
                }
                if !allow {
                    s.cut += p.conns.len() as u64;
                    s.recent.insert(
                        0,
                        CheckedFlow {
                            at: SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .map_or(0, |d| d.as_secs()),
                            device: vk.device.to_string(),
                            proto: fwcheck::proto_name(vk.proto).to_string(),
                            destination: vk.destination(),
                            answer: answer.clone().unwrap_or_default(),
                        },
                    );
                    s.recent.truncate(BreakoutCheckStatus::RECENT);
                }
            });
            if !allow {
                if let Some(more) = self.told.entry(p.router.clone()).or_default().note(now) {
                    info!(
                        "Breakout check: {} to {} ({}) refused by the firewall of the server site ({}): cut{}",
                        vk.device,
                        vk.destination(),
                        fwcheck::proto_name(vk.proto),
                        answer.as_deref().unwrap_or(""),
                        more_text(more, &p.router),
                    );
                }
                cuts.extend(p.conns.iter().copied());
            }
            self.recent.insert(vk, allow, now + remember, now);
            let put = if allow { Put::Allow } else { Put::Block };
            script.push((vk, put, p.remember));
        }
        self.set_pending().await;
        // The elements first: what the cut sends anew meets the block.
        put_verdicts(&script).await;
        reset(&resets).await;
        cuts.extend(resets);
        if !cuts.is_empty() {
            cut(cuts).await;
        }
    }

    /// Asks `server` whether it answers, unless that runs already.
    fn ask(&mut self, server: SiteId) {
        if self.asking.contains_key(&server) {
            return;
        }
        self.asking.insert(server, Instant::now());
        let answers = answers(&self.asker, &self.sys, &self.targets, server);
        let heard = self.heard.clone();
        tokio::spawn(async move {
            let _ = heard.send((server, answers.await));
        });
    }

    /// `server` answered within a round trip, or (`Err`) a test into the
    /// tunnel to it says nothing: then those that wait for it say none, and
    /// their connections pass.
    async fn heard(&mut self, server: SiteId, rtt: Answered) {
        let Some(asked) = self.asking.remove(&server) else {
            return;
        };
        let now = Instant::now();
        let reachable = self.reachable(server);
        self.carries.asked(server, rtt, reachable, now);
        let mut silent = Vec::new();
        let mut more = false;
        for (vk, p) in &mut self.pending {
            if p.way.server != server {
                continue;
            }
            match p.stage.heard(asked, rtt, now) {
                Ok(stage) => p.stage = stage,
                Err(why) => silent.push((*vk, why)),
            }
            more |= matches!(p.stage, Stage::Asking(sent) if sent > asked);
        }
        for (vk, why) in silent {
            let Some(p) = self.pending.remove(&vk) else {
                continue;
            };
            let _ = self.sys.check_probe_remove(&p.key);
            p.unchecked(why);
            self.passes(&p.router, p.conns);
        }
        if more {
            self.ask(server);
        }
        self.set_pending().await;
    }

    /// Tells the BPF programs how many tests wait, with those of the checks
    /// of the other networks of the box ([`PENDING`]).
    async fn set_pending(&self) {
        set_share(&self.sys, self.table.id, self.pending.len());
    }

    /// Ends: the tests go, the NFLOG group is freed. The table stays (with
    /// its verdicts) until the next start writes it anew, or `reset` /
    /// the end of the breakouts removes it.
    async fn stop(&mut self) {
        for (_, p) in self.pending.drain() {
            let _ = self.sys.check_probe_remove(&p.key);
        }
        self.set_pending().await;
        if let Some(reader) = self.reader.take() {
            reader.stop().await;
        }
        let me = self.table.id;
        statuses()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|_, (owner, _)| *owner != me);
    }
}

impl Drop for Check {
    /// Also where its task was aborted: its tests count no more (from the
    /// next count of the box on).
    fn drop(&mut self) {
        PENDING
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.table.id);
    }
}

/// The verdicts of a router told in the log: a line per [`TOLD_EVERY`] at
/// most.
#[derive(Debug, Default)]
struct Told {
    /// When the last line was written.
    last: Option<Instant>,
    /// The verdicts since, not told.
    since: u64,
}

impl Told {
    /// Notes one at `now`: where a line is due, how many were not told
    /// before it.
    fn note(&mut self, now: Instant) -> Option<u64> {
        if self
            .last
            .is_some_and(|t| now.duration_since(t) < TOLD_EVERY)
        {
            self.since += 1;
            return None;
        }
        self.last = Some(now);
        Some(std::mem::take(&mut self.since))
    }
}

/// What a line adds of the verdicts of `router` not told before it.
fn more_text(more: u64, router: &str) -> String {
    if more == 0 {
        String::new()
    } else {
        format!(" (and {more} more at {router} since the last line)")
    }
}

/// The tests that wait, by check ([`Leftover::id`]). The BPF programs of
/// the box have one count of them ([`fwcheck::PENDING_MAP`]), and each
/// network has its own check: the count is the sum, which a check without
/// tests (of a network added, of one that lost its breakouts or goes)
/// leaves to the others.
static PENDING: Mutex<BTreeMap<u64, u32>> = Mutex::new(BTreeMap::new());

/// Tells the BPF programs that `count` tests of check `id` wait, with those
/// of the others.
fn set_share(sys: &LinuxSystem, id: u64, count: usize) {
    let count = u32::try_from(count).unwrap_or(u32::MAX);
    // Under the lock: the last count written has the last share.
    let mut shares = PENDING.lock().unwrap_or_else(PoisonError::into_inner);
    let all = share(&mut shares, id, count);
    if let Err(e) = sys.check_pending(all) {
        debug!("breakout check: {e}");
    }
}

/// Notes `count` tests of check `id` in `shares`: how many wait on the box.
fn share(shares: &mut BTreeMap<u64, u32>, id: u64, count: u32) -> u32 {
    if count == 0 {
        shares.remove(&id);
    } else {
        shares.insert(id, count);
    }
    shares.values().fold(0, |all, n| all.saturating_add(*n))
}

/// Why the NFLOG group could not be bound (`e`), and whether it is tried
/// again soon: where another has it, as the check of the network that had
/// the breakouts of the box until now (it lets it go once that network
/// follows).
fn unbound(e: &std::io::Error) -> (String, bool) {
    if e.raw_os_error() == Some(libc::EBUSY) {
        let why = format!(
            "NFLOG group {NFLOG_GROUP} is taken (by the check of another network of the box until it follows, or by another program)"
        );
        return (why, true);
    }
    let why = format!("NFLOG group {NFLOG_GROUP}: {e} (kernel module nfnetlink_log?)");
    (why, false)
}

/// The connection of `flow` in connection tracking (its original tuple).
fn conn_of(flow: &Flow) -> Conn {
    Conn {
        proto: flow.key.proto,
        src: flow.key.device,
        dst: flow.key.remote,
        sport: flow.key.device_port,
        dport: flow.key.remote_port,
    }
}

/// The verdicts made, each until it ends: at most [`VERDICTS_MAX`], as in
/// the sets of the table. One beyond that is not remembered.
#[derive(Debug, Default)]
struct Recent {
    made: HashMap<VerdictKey, (bool, Instant)>,
    /// When those that ended were taken out last.
    cleaned: Option<Instant>,
}

impl Recent {
    /// How often those that ended are taken out.
    const CLEAN: Duration = Duration::from_secs(1);

    /// The verdict for `key` where one holds at `now`: passed, or refused.
    fn get(&self, key: &VerdictKey, now: Instant) -> Option<bool> {
        self.made
            .get(key)
            .filter(|(_, until)| *until > now)
            .map(|(allow, _)| *allow)
    }

    /// Remembers one until `until`.
    fn insert(&mut self, key: VerdictKey, allow: bool, until: Instant, now: Instant) {
        if self.cleaned.is_none_or(|at| now >= at + Self::CLEAN) {
            self.cleaned = Some(now);
            self.made.retain(|_, (_, until)| *until > now);
        }
        if self.made.len() < VERDICTS_MAX as usize || self.made.contains_key(&key) {
            self.made.insert(key, (allow, until));
        }
    }

    fn clear(&mut self) {
        self.made.clear();
    }
}

/// Puts verdicts into the sets of the table. A set that is full refuses all
/// that comes with it: those that block go in alone then.
async fn put_verdicts(script: &[(VerdictKey, Put, u32)]) {
    use wanderlan_core::sys::fwcheck::apply_verdicts;
    let Err(e) = apply_verdicts(&fwcheck::verdict_script(script)).await else {
        return;
    };
    let blocks: Vec<(VerdictKey, Put, u32)> = script
        .iter()
        .filter(|(_, put, _)| *put == Put::Block)
        .copied()
        .collect();
    if blocks.len() == script.len() {
        warn!("breakout check: {e}");
        return;
    }
    debug!("breakout check: {e}");
    if let Err(e) = apply_verdicts(&fwcheck::verdict_script(&blocks)).await {
        warn!("breakout check: {e}");
    }
}

/// Has the table reset `conns` when their next packets come ([`cut`] makes
/// them come through it).
async fn reset(conns: &[Conn]) {
    if conns.is_empty() {
        return;
    }
    let keys: Vec<ProbeKey> = conns
        .iter()
        .map(|c| ProbeKey {
            family: fwcheck::family_of(c.src),
            proto: c.proto,
            device_port: c.sport,
            remote_port: c.dport,
            device: c.src,
            remote: c.dst,
        })
        .collect();
    let script = fwcheck::reset_script(&keys);
    if let Err(e) = wanderlan_core::sys::fwcheck::apply_verdicts(&script).await {
        warn!("breakout check: {e}");
    }
}

/// Cuts `conns` (off the runtime's threads).
async fn cut(conns: Vec<Conn>) {
    let n = conns.len();
    let result =
        tokio::task::spawn_blocking(move || wanderlan_core::sys::fwcheck::cut(&conns)).await;
    match result {
        Ok((_, None)) => {}
        Ok((went, Some(e))) => {
            warn!(
                "breakout check: cannot cut {} of {n} connections: {e}",
                n - went
            );
        }
        Err(e) => warn!("breakout check: cutting connections: {e}"),
    }
}

async fn recv(rx: &mut Option<mpsc::Receiver<Logged>>) -> Option<Logged> {
    match rx {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

async fn recv_found(rx: &mut Option<mpsc::UnboundedReceiver<Found>>) -> Option<Found> {
    match rx {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

async fn sleep_until(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at.into()).await,
        None => std::future::pending().await,
    }
}

/// The index of interface `name`.
fn index_of(name: &str) -> std::io::Result<u32> {
    let c = std::ffi::CString::new(name).map_err(std::io::Error::other)?;
    // SAFETY: a valid C string for the call.
    #[allow(unsafe_code)]
    let index = unsafe { libc::if_nametoindex(c.as_ptr()) };
    if index == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(index)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A reader that is dropped, not stopped (its task was aborted: a
    /// service that did not end in time), ends its thread all the same: it
    /// would hold the NFLOG group, which the check of another network
    /// cannot bind then.
    #[test]
    fn a_dropped_reader_ends_its_thread() {
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let (ended, end) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            while !stopped.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(5));
            }
            let _ = ended.send(());
        });
        drop(Reader {
            lost: Arc::new(AtomicBool::new(false)),
            stop,
            thread: Some(thread),
        });
        assert!(end.recv_timeout(Duration::from_secs(5)).is_ok());
    }

    /// The table goes only with the check that wrote it last: where the
    /// breakouts of a network that went pass to a later network, a late
    /// delete of the check of the first one (aborted, or slow) leaves the
    /// table the check of the other one wrote meanwhile.
    #[tokio::test]
    async fn a_check_deletes_the_table_only_where_it_wrote_it_last() {
        let owner = tokio::sync::Mutex::new(0);
        let deletes = std::sync::atomic::AtomicUsize::new(0);
        let deletes = &deletes;
        let delete = move || async move {
            deletes.fetch_add(1, Ordering::Relaxed);
            Ok(())
        };
        let (first, other) = (1, 2);
        *owner.lock().await = first;
        // The check of the other network wrote it since.
        *owner.lock().await = other;
        assert!(!delete_own(&owner, first, delete).await.unwrap());
        assert_eq!(deletes.load(Ordering::Relaxed), 0, "the other one's");
        assert!(delete_own(&owner, other, delete).await.unwrap());
        assert_eq!(deletes.load(Ordering::Relaxed), 1);
        // Gone: nobody deletes it again.
        assert!(!delete_own(&owner, other, delete).await.unwrap());
        assert_eq!(deletes.load(Ordering::Relaxed), 1);
    }

    /// A device that goes through ports and addresses makes a verdict per
    /// destination: no more than the sets of the table hold are remembered,
    /// and those that ended make room.
    #[test]
    fn verdicts_are_remembered_up_to_a_limit() {
        let at = Instant::now();
        let later = |secs| at + Duration::from_secs(secs);
        let key = |n: u32| VerdictKey {
            device: "10.20.0.5".parse().unwrap(),
            proto: fwcheck::PROTO_TCP,
            remote: std::net::Ipv4Addr::from(0xcb00_7100 + n / 60_000).into(),
            port: u16::try_from(n % 60_000).unwrap(),
        };
        let mut recent = Recent::default();
        for n in 0..VERDICTS_MAX + 10 {
            recent.insert(key(n), n % 2 == 0, later(60), at);
        }
        assert_eq!(recent.made.len(), VERDICTS_MAX as usize);
        assert_eq!(recent.get(&key(0), later(59)), Some(true));
        assert_eq!(recent.get(&key(1), later(59)), Some(false));
        assert_eq!(recent.get(&key(1), later(60)), None, "ended");
        assert_eq!(recent.get(&key(VERDICTS_MAX), at), None, "no room");
        // One that is there changes all the same.
        recent.insert(key(1), true, later(60), at);
        assert_eq!(recent.get(&key(1), at), Some(true));
        // The others ended: there is room again.
        recent.insert(key(VERDICTS_MAX), false, later(130), later(70));
        assert_eq!(recent.made.len(), 1);
        assert_eq!(recent.get(&key(VERDICTS_MAX), later(129)), Some(false));
    }

    #[test]
    fn no_answer_counts_as_refused_only_where_the_server_answers() {
        let at = Instant::now();
        let later = |ms| at + Duration::from_millis(ms);
        let waiting = Stage::Waiting(later(1000));
        assert_eq!(waiting.due(CheckSilent::Block, later(999)), Due::No);
        // Where no answer lets it pass, nobody is asked.
        assert_eq!(
            waiting.due(CheckSilent::Allow, later(1000)),
            Due::Unanswered
        );
        assert_eq!(waiting.due(CheckSilent::Block, later(1000)), Due::Ask);
        let asking = Stage::Asking(later(1000));
        assert_eq!(asking.due(CheckSilent::Block, later(9000)), Due::No);
        // The server does not answer either, or nothing came through the
        // tunnel from it yet: the test says nothing.
        for why in [SERVER_SILENT, TUNNEL_SILENT] {
            assert_eq!(asking.heard(later(1000), Err(why), later(3000)), Err(why));
        }
        // It does: the test has a little longer, at least the round trip.
        let rtt = Duration::from_millis(20);
        let last = asking.heard(later(1000), Ok(rtt), later(1020));
        assert_eq!(last, Ok(Stage::Last(later(1120))));
        let last = Stage::Last(later(1120));
        assert_eq!(last.due(CheckSilent::Block, later(1119)), Due::No);
        assert_eq!(last.due(CheckSilent::Block, later(1120)), Due::Unanswered);
        let slow = Duration::from_millis(600);
        assert_eq!(
            asking.heard(later(1000), Ok(slow), later(1600)),
            Ok(Stage::Last(later(2200)))
        );
        // A test that went out after the server was asked waits for the
        // next answer, whatever this one was; one that still waits for its
        // own answer does not care.
        for rtt in [Err(SERVER_SILENT), Ok(rtt)] {
            assert_eq!(asking.heard(later(990), rtt, later(1020)), Ok(asking));
            assert_eq!(waiting.heard(later(990), rtt, later(1020)), Ok(waiting));
        }
    }

    /// A test through `lo` that waits, and an answer to it.
    fn a_test() -> (Pending, ProbeAnswer) {
        let packet = {
            let mut p = vec![0x45, 0, 0, 40, 0, 0, 0x40, 0, 64, fwcheck::PROTO_TCP, 0, 0];
            p.extend_from_slice(&[10, 20, 0, 5, 203, 0, 113, 5]);
            p.extend_from_slice(&[0x9c, 0x40, 1, 0xbb, 0, 0, 0, 0]);
            p
        };
        let flow = fwcheck::parse_flow(&packet).unwrap();
        let test = Pending {
            key: flow.key,
            flow,
            router: "wlbo20".into(),
            mode: CheckMode::Firewall,
            silent: CheckSilent::Block,
            remember: 60,
            frame: Vec::new(),
            // (An interface every box has.)
            way: Way {
                tunnel: "lo".into(),
                server: SiteId::from_bytes([1; 32]),
                wireguard: None,
            },
            device_mac: [2, 0, 0, 0, 0, 3],
            gateway: [2, 0, 0, 0, 0, 1],
            vid: 20,
            isn: 7,
            began: Instant::now(),
            tests: 1,
            resend: None,
            stage: Stage::Waiting(Instant::now()),
            conns: HashSet::new(),
            why: Why::New,
        };
        let answer = ProbeAnswer {
            at: 1,
            kind: fwcheck::AnswerKind::TimeExceeded,
            icmp_type: 11,
            icmp_code: 0,
            ttl: 64,
            from: "10.20.0.1".parse().unwrap(),
            tunnel: index_of("lo").unwrap(),
            mac: [2, 0, 0, 0, 0, 1],
            number: 7,
        };
        (test, answer)
    }

    /// What the programs caught under the key of a test is its answer only
    /// with its number and from the tunnel it went into.
    #[test]
    fn an_answer_comes_back_through_the_tunnel_of_its_test() {
        let (test, answer) = a_test();
        assert!(test.answered_by(&answer));
        let another = ProbeAnswer {
            number: 8,
            ..answer
        };
        assert!(!test.answered_by(&another), "another number");
        let elsewhere = ProbeAnswer {
            tunnel: answer.tunnel + 1,
            ..answer
        };
        assert!(!test.answered_by(&elsewhere), "another tunnel");
        // (Without its flags it is no SYN: a connection that ran already.)
        assert!(test.flow.running);
        assert!(test.says_nothing(&Verdict::Unanswered));
        assert!(!test.says_nothing(&Verdict::Refused("tcp reset".into())));
        assert!(!test.says_nothing(&Verdict::Passed));
        // About a new connection no answer says something, and so it does
        // about a destination that is blocked already.
        let mut new = test;
        new.flow.running = false;
        assert!(!new.says_nothing(&Verdict::Unanswered));
        (new.flow.running, new.why) = (true, Why::Again);
        assert!(!new.says_nothing(&Verdict::Unanswered));
        // Where no answer lets it pass, it passes.
        (new.why, new.silent) = (Why::New, CheckSilent::Allow);
        assert!(!new.says_nothing(&Verdict::Unanswered));
    }

    /// With `check_gateway` only they answer, and one that does is there: it
    /// is forgotten after three questions in a row without an answer, but
    /// not while it answers the tests. What is no answer to the test says
    /// nothing about it.
    #[test]
    fn an_answer_to_a_test_shows_its_gateway_is_there() {
        let (test, answer) = a_test();
        let now = Instant::now();
        let mut known = HashMap::new();
        assert!(test.answered(&answer, &mut known), "any without it");
        let setting = CheckGateway::parse("10.20.0.1").unwrap();
        let mut g = gateway::Gateways::new(setting);
        let address: std::net::IpAddr = "10.20.0.1".parse().unwrap();
        g.ask(now);
        g.heard(Some(&gateway::Answers::of(&[(address, answer.mac)])), now);
        known.insert(test.router.clone(), g);
        let lost = |known: &mut HashMap<String, gateway::Gateways>| {
            let g = known.get_mut(&test.router).unwrap();
            g.ask(now);
            g.heard(Some(&gateway::Answers::default()), now);
            g.missing().is_none()
        };
        for _ in 0..9 {
            assert!(lost(&mut known), "it answered a test since");
            assert!(test.answered(&answer, &mut known));
        }
        // It goes. Neither an answer to another test nor one of another
        // device keeps it.
        let late = ProbeAnswer {
            number: 8,
            ..answer
        };
        let device = ProbeAnswer {
            mac: [2, 0, 0, 0, 0, 9],
            ..answer
        };
        for _ in 0..2 {
            assert!(lost(&mut known));
            assert!(!test.answered(&late, &mut known));
            assert!(!test.answered(&device, &mut known));
        }
        assert!(!lost(&mut known), "gone after the third");
        assert!(!test.answered(&answer, &mut known));
    }

    #[test]
    fn no_answer_counts_a_while_after_the_tunnel_carried_first() {
        let start = Instant::now();
        let later = |ms| start + Duration::from_millis(ms);
        let (server, other) = (SiteId::from_bytes([1; 32]), SiteId::from_bytes([2; 32]));
        let mut carries = Carries::new(start);
        let rtt = Ok(Duration::from_millis(20));
        assert!(!carries.counts(server, later(0), None), "never heard of");
        carries.asked(server, Err(TUNNEL_SILENT), true, later(0));
        assert!(!carries.counts(server, later(60_000), None));
        // It carries: a while after that, however often it is asked.
        carries.asked(server, rtt, true, later(1000));
        carries.asked(server, rtt, true, later(9000));
        assert!(!carries.counts(server, later(15_999), None));
        assert!(carries.counts(server, later(16_000), None));
        assert!(!carries.counts(other, later(16_000), None));
        // One question got lost, the server answers its probes: it counts on.
        carries.asked(server, Err(SERVER_SILENT), true, later(18_000));
        assert!(carries.counts(server, later(18_000), None) && carries.known(server));
        // The server is silent (it starts anew): from the beginning.
        carries.asked(server, Err(SERVER_SILENT), false, later(20_000));
        assert!(!carries.counts(server, later(25_000), None));
        // (No question lost on the way makes it known.)
        carries.asked(server, Err(SERVER_SILENT), true, later(25_000));
        assert!(!carries.known(server));
        carries.asked(server, rtt, true, later(26_000));
        assert!(!carries.counts(server, later(40_999), None));
        assert!(carries.counts(server, later(41_000), None));
        // Nothing comes out of its tunnel, whatever the probes say.
        carries.asked(server, Err(TUNNEL_SILENT), true, later(42_000));
        assert!(!carries.known(server));
        // It carries when it is looked at for the first time: since the
        // start at the earliest, however late the check was set.
        carries.asked(other, rtt, true, later(500));
        assert!(!carries.counts(other, later(14_999), None));
        assert!(carries.counts(other, later(15_000), None));
        let third = SiteId::from_bytes([3; 32]);
        carries.asked(third, rtt, true, later(60_000));
        assert!(carries.counts(third, later(60_000), None));
        // The server was seen to start again, before anyone saw it silent and
        // whether it was asked since or not.
        let started = Some(later(63_000));
        assert!(!carries.counts(third, later(77_999), started));
        assert!(carries.counts(third, later(78_000), started));
        // (Before it carried first here: that comes later.)
        assert!(!carries.counts(server, later(41_000), started));
        carries.asked(server, rtt, true, later(70_000));
        assert!(!carries.counts(server, later(84_999), started));
        assert!(carries.counts(server, later(85_000), started));
    }

    #[test]
    fn a_tunnel_carries_once_something_came_from_the_server() {
        let (server, other) = ([1; 32], [2; 32]);
        assert!(!came_from(&[], &server), "no such peer yet");
        assert!(!came_from(&[(server, 0, 148), (other, 92, 148)], &server));
        assert!(came_from(&[(other, 0, 0), (server, 92, 148)], &server));
    }

    /// The breakouts of two networks of the box have routers of the same
    /// name (`wlbo<vid>`), of which those of one network run at a time:
    /// where they pass from one to the other, the check of the network that
    /// lost them leaves the status of the one that has them now (it deleted
    /// it, until the targets of that one changed).
    #[tokio::test]
    async fn a_check_that_loses_its_breakouts_leaves_the_status_of_another_network() {
        // (The status of the process: a router of this test only.)
        let router = "wl-twice20";
        let target = |mode| Target {
            id: 20,
            vid: 20,
            router: router.into(),
            way: None,
            source: [2, 0, 0, 0, 0, 9],
            check: BreakoutCheck {
                mode,
                ..BreakoutCheck::default()
            },
        };
        let new_check = || {
            let (asker, _asks) = crate::probe::asker();
            let (heard, _) = mpsc::unbounded_channel();
            let (_tx, wanted) = watch::channel(Targets::default());
            Check::new(
                LinuxSystem::connect().unwrap(),
                ProbeTable::default(),
                asker,
                heard,
                wanted,
            )
        };
        let mode = || status(router).map(|s| s.mode);
        // "lab" broke out, then the default network took its breakouts.
        let mut lab = new_check();
        let mut home = new_check();
        lab.update(Targets {
            list: vec![target(CheckMode::Behind)],
        })
        .await;
        with_status(router, |s| s.cut = 7);
        home.update(Targets {
            list: vec![target(CheckMode::Firewall)],
        })
        .await;
        // Its own status, not that of lab's breakout.
        assert_eq!(mode().as_deref(), Some("firewall"));
        assert_eq!(status(router).map(|s| s.cut), Some(0));
        lab.update(Targets::default()).await;
        assert_eq!(
            mode().as_deref(),
            Some("firewall"),
            "the status of home's check"
        );
        lab.stop().await;
        assert_eq!(mode().as_deref(), Some("firewall"), "lab's check ended");
        home.update(Targets::default()).await;
        assert_eq!(mode(), None);
    }

    /// The BPF programs of the box have one count of the tests that wait;
    /// each network has its own check. One without tests (of a network
    /// added, of one that lost its breakouts or goes) leaves the tests of
    /// the others counted (it wrote 0, and their answers were not caught).
    #[test]
    fn a_check_without_tests_leaves_those_of_another_network_counted() {
        let mut shares = BTreeMap::new();
        let (home, lab) = (1, 2);
        assert_eq!(share(&mut shares, home, 3), 3);
        assert_eq!(share(&mut shares, lab, 0), 3, "lab's first update");
        assert_eq!(share(&mut shares, lab, 2), 5);
        assert_eq!(share(&mut shares, lab, 0), 3, "lab lost its breakouts");
        assert_eq!(share(&mut shares, home, 1), 1);
        assert_eq!(share(&mut shares, home, 0), 0);
        assert!(shares.is_empty());
        assert_eq!(share(&mut shares, lab, u32::MAX), u32::MAX);
        assert_eq!(share(&mut shares, home, 1), u32::MAX);
    }

    /// The NFLOG group that another has (the check of the network that had
    /// the breakouts until now) is bound again soon, and said so; the
    /// kernel module is no question there.
    #[test]
    fn a_taken_nflog_group_is_bound_again_soon() {
        let (why, soon) = unbound(&std::io::Error::from_raw_os_error(libc::EBUSY));
        assert!(soon);
        assert!(why.contains("another network"), "{why}");
        assert!(!why.contains("module"), "{why}");
        let (why, soon) = unbound(&std::io::Error::from_raw_os_error(libc::EPERM));
        assert!(!soon);
        assert!(why.contains("nfnetlink_log"), "{why}");
    }

    /// A router's verdicts take a line a second at most: those in between
    /// are counted into the next one.
    #[test]
    fn the_verdicts_of_a_router_take_a_line_a_second() {
        let now = Instant::now();
        let mut told = Told::default();
        assert_eq!(told.note(now), Some(0));
        for ms in [1, 200, 999] {
            assert_eq!(told.note(now + Duration::from_millis(ms)), None);
        }
        assert_eq!(told.note(now + TOLD_EVERY), Some(3));
        assert_eq!(told.note(now + TOLD_EVERY), None);
        assert_eq!(more_text(0, "wlbo30"), "");
        assert_eq!(
            more_text(3, "wlbo30"),
            " (and 3 more at wlbo30 since the last line)"
        );
    }
}
