//! The strict breakouts of a network (`check_mode = "strict"`, see
//! [`wanderlan_core::fwcheck::strict`]): new connections wait in a queue of
//! the kernel until the firewall at the server site has answered.
//!
//! The kernel decides by itself wherever it can: running connections,
//! remembered verdicts, what no test can be made of, a device beyond its
//! limit, everything new while the server is away. The daemon gets only the
//! first packets of connections to targets without a verdict. What waits
//! is in [`super::hold`]; this is the part that acts: it sends the tests,
//! reads the answers, gives the verdicts and keeps the sets of the table.
//!
//! Nothing here can let a connection through by failing: without a verdict
//! a packet stays in the kernel until it is dropped, and the table without
//! its daemon drops. A breakout whose server does not answer is **closed**:
//! its router is in the set `closed`, where only what was tested within
//! `check_outage` passes. The daemon renews that every few seconds, asks
//! the server on and on, and opens with its first answer.
//!
//! The sets are written by a task of its own ([`writer`]), in order: a
//! verdict lets its packets go at once, without waiting for nft.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::sync::{mpsc, oneshot, watch};
use tracing::{debug, info, warn};
use wanderlan_core::api::{BreakoutCheckStatus, CheckClosed, CheckHeld, CheckRefused, CheckedFlow};
use wanderlan_core::config::{BreakoutCheck, CheckMode};
use wanderlan_core::fwcheck::strict::{self, Counted, Put, QUEUE, Router, SNAPLEN, Target as To};
use wanderlan_core::fwcheck::{self, Flow, PROBE_MARK, ProbeAnswer, ProbeKey, Verdict};
use wanderlan_core::identity::SiteId;
use wanderlan_core::sys::SysResult;
use wanderlan_core::sys::breakout::BreakoutOps as _;
use wanderlan_core::sys::linux::LinuxSystem;
use wanderlan_core::sys::nfqueue::{Held, Judge, Queue, Verdict as Give, taken as queue_taken};

use super::hold::{Arrived, Due, Hold, TOTAL_PACKETS, Times};
use super::{
    Answered, Carries, Forget, Found, Heard, Leftover, Table, Target, Targets, Way, gateway,
    index_of, recv_found, set_share, sleep_until, statuses, with_status,
};
use crate::logging::log_change;
use crate::probe::{Asker, ProbeTable};
use crate::rawframe;

/// Room for packets on their way from the thread that reads the queue.
const CHANNEL: usize = 4096;
/// Packets taken at once, before answers are read again.
const BATCH: usize = 256;
/// How long the thread waits for packets before it looks whether it should
/// stop.
const RECEIVE_WAIT: Duration = Duration::from_millis(500);
/// How often the doors, the closed routers and the status are looked after.
const TICK: Duration = Duration::from_secs(1);
/// How often it is looked whether the table is still there.
const LOOK: Duration = Duration::from_secs(10);
/// "No answer" of a firewall that is silent is remembered at most this
/// long: one lost test must not block an allowed target for a minute. The
/// same for a reset that may be that of the destination itself.
const UNSURE: Duration = Duration::from_secs(10);
/// A gateway that does not answer closes the breakout after this long.
const GATEWAY_GRACE: Duration = Duration::from_secs(3);
/// A tunnel that took no frame counts as down at least this long.
const TUNNEL_DOWN: Duration = Duration::from_secs(1);
/// The most verdicts remembered, below the size of the sets
/// ([`fwcheck::VERDICTS_MAX`]): what ended there goes a moment later.
const REMEMBERED_MAX: usize = 60_000;
/// Tests without an answer of a firewall whose server answers, within
/// [`SILENT_WITHIN`]: it has rules that drop in silence.
const SILENT_TESTS: usize = 3;
const SILENT_WITHIN: Duration = Duration::from_secs(600);

/// How often the counters of the kernel are read: while somebody looks at
/// the status, and else.
const COUNT_SOON: Duration = Duration::from_secs(3);
const COUNT: Duration = Duration::from_secs(30);
/// So long further datagrams of a connection count as such after its
/// release ([`Give::Follow`]).
const FOLLOW: Duration = Duration::from_secs(1);

/// When the status of any check was asked for last (seconds since the
/// epoch).
static ASKED: AtomicU64 = AtomicU64::new(0);

/// Notes that the status is asked for now.
pub(super) fn asked() {
    ASKED.store(epoch(), Ordering::Relaxed);
}

fn epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Why a breakout is closed for new connections.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Shut {
    /// The server does not answer, or no tunnel leads to it.
    ServerAway(String),
    /// None of `check_gateway` answers.
    NoGateway(String),
    /// The check itself does not run on this box.
    NotReady(String),
}

impl Shut {
    /// Its word in the API, and the reason in words.
    fn said(&self) -> (&'static str, &str) {
        match self {
            Self::ServerAway(why) => ("server_away", why),
            Self::NoGateway(why) => ("no_gateway", why),
            Self::NotReady(why) => ("not_ready", why),
        }
    }
}

/// The verdicts made, as long as they count.
#[derive(Debug, Default)]
struct Remembered {
    made: HashMap<To, Made>,
    cleaned: Option<Instant>,
}

/// One of them.
#[derive(Debug, Clone, Copy)]
struct Made {
    allow: bool,
    /// Its test.
    at: Instant,
    /// How long it counts: while the server is there, and while it is away.
    there: Duration,
    away: Duration,
}

impl Made {
    fn lasts(&self) -> Duration {
        self.there.max(self.away)
    }

    /// What is left of `time` at `now`, in whole seconds.
    fn left(&self, time: Duration, now: Instant) -> u32 {
        let left = (self.at + time).saturating_duration_since(now).as_secs();
        u32::try_from(left).unwrap_or(u32::MAX)
    }
}

impl Remembered {
    /// The verdict for `target` that counts at `now`: while the server is
    /// away (`closed`) only an "allowed" within its time for that.
    fn get(&self, target: &To, closed: bool, now: Instant) -> Option<bool> {
        let m = self.made.get(target)?;
        let within = |time| now < m.at + time;
        match (m.allow, closed) {
            (false, _) => within(m.there).then_some(false),
            (true, false) => within(m.there).then_some(true),
            (true, true) => within(m.away).then_some(true),
        }
    }

    /// Remembers one; false: there is no room (it is tested again).
    fn insert(&mut self, target: To, made: Made, now: Instant) -> bool {
        if self
            .cleaned
            .is_none_or(|at| now >= at + Duration::from_secs(1))
        {
            self.cleaned = Some(now);
            self.made.retain(|_, m| now < m.at + m.lasts());
        }
        if self.made.len() >= REMEMBERED_MAX && !self.made.contains_key(&target) {
            return false;
        }
        self.made.insert(target, made);
        true
    }

    /// The settings of a breakout changed: how long its verdicts count.
    fn retime(&mut self, id: u16, there: Duration, away: Duration) {
        for (_, m) in self.made.iter_mut().filter(|(t, _)| t.id == id) {
            if m.allow {
                m.there = there;
                m.away = away;
            } else {
                m.there = m.there.min(there);
            }
        }
    }

    /// Those of the routers `id` go.
    fn forget(&mut self, id: impl Fn(u16) -> bool) {
        self.made.retain(|t, _| !id(t.id));
    }

    /// For a table written anew: every one with what is left of its time.
    fn puts(&self, now: Instant) -> Vec<(To, Put)> {
        let mut out: Vec<(To, Put)> = self
            .made
            .iter()
            .filter_map(|(target, m)| {
                let there = m.left(m.there, now);
                if !m.allow {
                    return (there > 0).then_some((*target, Put::Block { secs: there }));
                }
                let away = m.left(m.away, now);
                (there > 0 || away > 0).then_some((
                    *target,
                    Put::Allow {
                        remember: there,
                        outage: away,
                    },
                ))
            })
            .collect();
        out.sort_unstable_by_key(|(t, _)| *t);
        out
    }

    /// How many "allowed" of the router `id` count while the server is
    /// away, and the seconds until the last one ends.
    fn outlast(&self, id: u16, now: Instant) -> (u64, u32) {
        self.made
            .iter()
            .filter(|(t, m)| t.id == id && m.allow)
            .map(|(_, m)| m.left(m.away, now))
            .filter(|left| *left > 0)
            .fold((0, 0), |(n, most), left| (n + 1, most.max(left)))
    }
}

/// What goes to the kernel through nft, in order.
enum Write {
    /// The whole table, for the check of this number; the answer when it is
    /// there.
    Table(u64, String, oneshot::Sender<SysResult<()>>),
    /// Elements of its sets.
    Elements(String),
}

/// Writes what comes, one after the other: what came meanwhile in one call
/// of nft. Where elements cannot be written, the sets are emptied (`lost`
/// says so): what nobody remembers is tested again, and nothing that was
/// refused since stays in a set that lets it through.
async fn writer(mut writes: mpsc::UnboundedReceiver<Write>, lost: mpsc::UnboundedSender<()>) {
    use wanderlan_core::sys::fwcheck::apply_verdicts;
    let mut kept = None;
    loop {
        let write = match kept.take() {
            Some(write) => write,
            None => match writes.recv().await {
                Some(write) => write,
                None => return,
            },
        };
        match write {
            // (Nobody waits for it any more: its check ended.)
            Write::Table(_, _, done) if done.is_closed() => {}
            Write::Table(id, script, done) => {
                let _ = done.send(Table::Strict.write(id, &script).await);
            }
            Write::Elements(mut script) => {
                // (A verdict is a few lines; a script has an end.)
                while script.len() < 1 << 20 {
                    match writes.try_recv() {
                        Ok(Write::Elements(more)) => script.push_str(&more),
                        Ok(other) => {
                            kept = Some(other);
                            break;
                        }
                        Err(_) => break,
                    }
                }
                let Err(e) = apply_verdicts(&script).await else {
                    continue;
                };
                // (The table may be gone: it is written anew then.)
                debug!("strict breakout check: {e}");
                let _ = apply_verdicts(&strict::forget_script()).await;
                let _ = lost.send(());
            }
        }
    }
}

/// When the closed routers are written again.
#[derive(Debug, Default)]
struct Renewal {
    last: Option<Instant>,
    next: Option<Instant>,
}

impl Renewal {
    /// True where they are due at `now`: they are written.
    fn fire(&mut self, now: Instant) -> bool {
        if self.next.is_some_and(|at| now < at) {
            return false;
        }
        self.last = Some(now);
        self.next = Some(now + Duration::from_secs(u64::from(strict::CLOSED_RENEW_SECS)));
        true
    }

    /// The sets are empty, that of the closed routers too: they are due, but
    /// [`TICK`] after the last time at the earliest. (While another program
    /// keeps the table away every write fails, and each failure comes here.)
    fn lost(&mut self) {
        self.next = self.last.map(|at| at + TICK);
    }
}

/// The thread that reads the queue.
struct Reader {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Reader {
    fn start(tx: mpsc::Sender<Held>) -> std::io::Result<(Self, Judge)> {
        // (A little more than may wait: what the daemon refuses passes it
        // too.)
        let max = u32::try_from(TOTAL_PACKETS + 256).unwrap_or(u32::MAX);
        let mut queue = Queue::bind(QUEUE, SNAPLEN, max, RECEIVE_WAIT)?;
        let judge = queue.judge(QUEUE);
        let drops = judge.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let thread = std::thread::Builder::new()
            .name("breakout-strict".into())
            .spawn(move || {
                while !stopped.load(Ordering::Relaxed) {
                    match queue.receive() {
                        Ok(packets) => {
                            for p in packets {
                                // Full: the task is behind. A packet
                                // without a verdict would keep its place in
                                // the queue.
                                if let Err(e) = tx.try_send(p) {
                                    let (mpsc::error::TrySendError::Full(p)
                                    | mpsc::error::TrySendError::Closed(p)) = e;
                                    let _ = drops.give(p.id, Give::Drop);
                                }
                            }
                        }
                        Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => {
                            debug!("strict breakout check: the kernel dropped new connections");
                        }
                        Err(e) => {
                            warn!("strict breakout check: reading queue {QUEUE}: {e}");
                            std::thread::sleep(RECEIVE_WAIT);
                        }
                    }
                }
            })?;
        Ok((
            Self {
                stop,
                thread: Some(thread),
            },
            judge,
        ))
    }

    async fn stop(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = tokio::task::spawn_blocking(move || t.join()).await;
        }
    }
}

impl Drop for Reader {
    /// Also where its task was aborted: the thread ends within
    /// [`RECEIVE_WAIT`], and the queue with it.
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// A test that went out.
struct Sent {
    frame: Vec<u8>,
    isn: u32,
    way: Way,
    gateway: [u8; 6],
    vid: u16,
    mode: CheckMode,
}

/// What is kept for the status of a breakout.
#[derive(Default)]
struct Tally {
    times: Times,
    /// Tests without an answer though the server answered.
    silent: VecDeque<Instant>,
    /// What was refused without a verdict, by the word of its reason: by
    /// the daemon, and by the kernel while the breakout was closed.
    refused: HashMap<&'static str, u64>,
    /// Why it was closed last.
    shut: Option<&'static str>,
    /// What the kernel counted before the table was written anew.
    before: HashMap<Counted, u64>,
    /// What it counted since.
    since: HashMap<Counted, u64>,
}

/// What the table is made of, of one breakout: its router, its number, and
/// the setting its verdicts are from.
type Written = (String, u16, BreakoutCheck);

/// The strict breakouts of a network.
pub(super) struct Strict {
    sys: LinuxSystem,
    probes: ProbeTable,
    asker: Asker,
    targets: Vec<Target>,
    table: Leftover,
    /// The breakouts as the table was written for them; `None`: it is not
    /// there.
    written: Option<Vec<Written>>,
    broken: Option<String>,
    rebind: Option<Instant>,
    reader: Option<Reader>,
    judge: Option<Judge>,
    queued: Option<mpsc::Receiver<Held>>,
    /// Interface index → the number of its breakout.
    routers: HashMap<u32, u16>,
    hold: Hold,
    sent: HashMap<To, Sent>,
    /// The connections (UDP) released a moment ago.
    released: HashMap<ProbeKey, Instant>,
    remembered: Remembered,
    /// The closed breakouts: why, and since when.
    shut: HashMap<u16, (Shut, Instant, u64)>,
    renewal: Renewal,
    /// Servers that did not answer a question, or whose tunnel does not
    /// carry yet (why); those being asked, since when.
    away: HashMap<SiteId, &'static str>,
    asking: HashMap<SiteId, Instant>,
    asked: HashMap<SiteId, Instant>,
    /// Since when their tunnels carry: no answer to a test counts only a
    /// while after that ([`super::SETTLE`]).
    carries: Carries,
    /// When they were heard of last: an answer of their own, or one to a
    /// test that came through the tunnel to them.
    spoke: HashMap<SiteId, Instant>,
    /// Breakouts whose tunnel took no frame, until when they count as such.
    tunnel_down: HashMap<u16, (Instant, String)>,
    gateways: HashMap<String, gateway::Gateways>,
    /// Since when the gateways of a breakout are missing.
    missing: HashMap<u16, Instant>,
    tallies: HashMap<u16, Tally>,
    looked: Instant,
    counted: Instant,
    writes: mpsc::UnboundedSender<Write>,
    heard: mpsc::UnboundedSender<Heard>,
    found: mpsc::UnboundedSender<Found>,
    inbox: Option<Inbox>,
}

/// What comes back to it.
struct Inbox {
    heard: mpsc::UnboundedReceiver<Heard>,
    found: mpsc::UnboundedReceiver<Found>,
    lost: mpsc::UnboundedReceiver<()>,
}

impl Strict {
    pub(super) fn new(
        sys: LinuxSystem,
        probes: ProbeTable,
        asker: Asker,
        wanted: watch::Receiver<Targets>,
    ) -> Self {
        let (heard_tx, heard) = mpsc::unbounded_channel();
        let (found_tx, found) = mpsc::unbounded_channel();
        let (lost_tx, lost) = mpsc::unbounded_channel();
        let (writes, rx) = mpsc::unbounded_channel();
        // (It ends with `writes`.)
        tokio::spawn(writer(rx, lost_tx));
        let now = Instant::now();
        Self {
            sys,
            probes,
            asker,
            targets: Vec::new(),
            table: Leftover::new(Table::Strict, wanted),
            written: None,
            broken: None,
            rebind: None,
            reader: None,
            judge: None,
            queued: None,
            routers: HashMap::new(),
            hold: Hold::default(),
            sent: HashMap::new(),
            released: HashMap::new(),
            remembered: Remembered::default(),
            shut: HashMap::new(),
            renewal: Renewal::default(),
            away: HashMap::new(),
            asking: HashMap::new(),
            asked: HashMap::new(),
            carries: Carries::new(now),
            spoke: HashMap::new(),
            tunnel_down: HashMap::new(),
            gateways: HashMap::new(),
            missing: HashMap::new(),
            tallies: HashMap::new(),
            looked: now,
            counted: now,
            writes,
            heard: heard_tx,
            found: found_tx,
            inbox: Some(Inbox { heard, found, lost }),
        }
    }

    /// This check, as the table knows it ([`Leftover::id`]).
    pub(super) fn id(&self) -> u64 {
        self.table.id
    }

    pub(super) async fn run(
        &mut self,
        mut targets: watch::Receiver<Targets>,
        taken: watch::Sender<Targets>,
        mut forget: mpsc::UnboundedReceiver<Forget>,
    ) {
        let Some(Inbox {
            mut heard,
            found,
            mut lost,
        }) = self.inbox.take()
        else {
            return;
        };
        let mut founds = Some(found);
        let first = targets.borrow_and_update().clone();
        self.update(first.clone()).await;
        taken.send_replace(first);
        let mut tick = tokio::time::interval(TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut firewall = crate::firewall::looks();
        let mut next: Option<Instant> = None;
        loop {
            // (A moment once set stays, however much arrives before it.)
            let want = self.next_look();
            next = match (next, want) {
                (Some(at), Some(want)) => Some(at.min(want)),
                (_, want) => want,
            };
            let now = Instant::now();
            let ask = self.gateways.values().filter_map(|g| g.next(now)).min();
            tokio::select! {
                changed = targets.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    let list = targets.borrow_and_update().clone();
                    self.update(list.clone()).await;
                    taken.send_replace(list);
                }
                Some(p) = recv_held(&mut self.queued) => {
                    self.arrived(p);
                    for _ in 0..BATCH {
                        let Some(p) = self.queued.as_mut().and_then(|q| q.try_recv().ok()) else {
                            break;
                        };
                        self.arrived(p);
                    }
                    self.send_tests();
                }
                Some((server, rtt)) = heard.recv() => self.heard(server, rtt),
                Some(found) = recv_found(&mut founds) => {
                    self.gateways_heard(found);
                    self.send_tests();
                }
                Some(()) = lost.recv() => {
                    // (The sets are empty; the closed routers are in one
                    // too.)
                    self.remembered = Remembered::default();
                    self.renewal.lost();
                    self.renew_closed();
                }
                Some(what) = forget.recv() => self.forget(&what).await,
                () = sleep_until(ask) => self.ask_gateways(),
                () = sleep_until(next) => {
                    next = None;
                    self.look_after();
                }
                _ = tick.tick() => self.tick().await,
                _ = firewall.next() => self.look(Instant::now()).await,
                () = sleep_until(self.rebind) => {
                    self.rebind = None;
                    self.follow_queue().await;
                }
            }
        }
    }

    /// When the answers are read next, and what is due: soon while few
    /// tests wait (that is the delay of a connection), less often with many.
    fn next_look(&self) -> Option<Instant> {
        if self.hold.is_empty() {
            return None;
        }
        let now = Instant::now();
        let answers = match self.sent.len() {
            0 => None,
            1..=64 => Some(now + Duration::from_millis(1)),
            65..=512 => Some(now + Duration::from_millis(3)),
            _ => Some(now + Duration::from_millis(6)),
        };
        let tests = (self.sent.len() < self.hold.len()).then(|| now + Duration::from_millis(3));
        [answers, tests, self.hold.next()]
            .into_iter()
            .flatten()
            .min()
    }

    fn target(&self, id: u16) -> Option<&Target> {
        self.targets.iter().find(|t| t.id == id)
    }

    /// Gives the verdict on a packet.
    fn give(&self, packet: u32, what: Give) {
        if let Some(judge) = &self.judge
            && let Err(e) = judge.give(packet, what)
        {
            debug!("strict breakout check: the verdict on packet {packet}: {e}");
        }
    }

    fn write(&self, script: String) {
        if !script.is_empty() {
            let _ = self.writes.send(Write::Elements(script));
        }
    }

    /// Takes the breakouts of the controller: the table and the queue
    /// follow them.
    async fn update(&mut self, targets: Targets) {
        let now = Instant::now();
        let list: Vec<Target> = targets
            .list
            .into_iter()
            .filter(|t| t.check.strict())
            .collect();
        for t in &list {
            let there = Duration::from_secs(u64::from(t.check.remember_secs));
            let away = Duration::from_secs(u64::from(t.check.outage()));
            match self.targets.iter().find(|o| o.id == t.id) {
                // Another judge: what the one before said does not count.
                Some(o) if o.check.gateway != t.check.gateway || o.check.mode != t.check.mode => {
                    self.remembered.forget(|id| id == t.id);
                }
                Some(_) => self.remembered.retime(t.id, there, away),
                // (One that comes anew under an old number has none.)
                None => self.remembered.forget(|id| id == t.id),
            }
        }
        let has = |id: u16| list.iter().any(|t| t.id == id);
        self.remembered.forget(|id| !has(id));
        for target in self.hold.of(|id| !has(id)) {
            self.give_up(&target);
        }
        self.shut.retain(|id, _| has(*id));
        self.tunnel_down.retain(|id, _| has(*id));
        self.missing.retain(|id, _| has(*id));
        self.tallies.retain(|id, _| has(*id));
        {
            let me = self.table.id;
            let mut all = statuses()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            all.retain(|r, (owner, _)| *owner != me || list.iter().any(|t| t.router == *r));
            for t in &list {
                let fresh = (me, BreakoutCheckStatus::default());
                let (owner, s) = all.entry(t.router.clone()).or_insert(fresh);
                if *owner != me {
                    *owner = me;
                    *s = BreakoutCheckStatus::default();
                }
                s.mode = t.check.mode.as_str().to_string();
                s.check_mode = Some(t.check.pace.as_str().to_string());
                s.silent = "block".to_string();
                s.remember_secs = t.check.remember_secs;
                s.outage_secs = Some(t.check.outage());
                s.wait_ms = t.check.wait_ms;
                s.held.get_or_insert_default();
                s.refused_closed.get_or_insert_default();
            }
        }
        self.targets = list;
        self.follow_gateways();
        self.follow_routers();
        // The table: anew for other breakouts and other settings (what
        // waits in the queue is dropped with the old one; its tests go on,
        // and the device sends its packet again).
        if self.targets.is_empty() {
            if self.table.there {
                if let Err(e) = self.table.delete().await {
                    warn!("strict breakout check: {e}");
                }
                log_change!("Strict breakout check off");
            }
            self.written = None;
            self.broken = None;
        } else if self.written.as_ref() != Some(&self.to_write()) {
            self.count().await;
            self.write_table(now).await;
        }
        self.follow_queue().await;
        self.doors();
    }

    /// The breakouts as [`Self::written`] has them.
    fn to_write(&self) -> Vec<Written> {
        self.targets
            .iter()
            .map(|t| (t.router.clone(), t.id, t.check))
            .collect()
    }

    /// Writes the table anew, with everything that is remembered.
    async fn write_table(&mut self, now: Instant) {
        let routers: Vec<Router> = self
            .targets
            .iter()
            .map(|t| Router {
                name: t.router.clone(),
                id: t.id,
            })
            .collect();
        let closed: Vec<&str> = self
            .targets
            .iter()
            .filter(|t| self.shut.contains_key(&t.id))
            .map(|t| t.router.as_str())
            .collect();
        let script = strict::script(&routers, &self.remembered.puts(now), &closed);
        // In its turn behind the verdicts on their way: those would go into
        // the new table after it, with the time they had.
        let (done, written) = oneshot::channel();
        self.table.there = true;
        let _ = self.writes.send(Write::Table(self.table.id, script, done));
        let result = match written.await {
            Ok(result) => result.map_err(|e| e.to_string()),
            Err(_) => Err("the task that writes it ended".to_string()),
        };
        // What waited went with the table before, also what is still on its
        // way here (what came since is sent again).
        self.hold.dropped();
        while let Some(p) = self.queued.as_mut().and_then(|q| q.try_recv().ok()) {
            self.give(p.id, Give::Drop);
        }
        match result {
            Ok(()) => {
                for tally in self.tallies.values_mut() {
                    for (which, n) in std::mem::take(&mut tally.since) {
                        *tally.before.entry(which).or_default() += n;
                    }
                }
                let anew = self.written.is_none();
                self.written = Some(self.to_write());
                self.broken = None;
                if anew {
                    let names: Vec<&str> = self.targets.iter().map(|t| t.router.as_str()).collect();
                    log_change!("Strict breakout check on for {}", names.join(", "));
                }
            }
            Err(e) => {
                self.written = None;
                self.breaks(format!("the table of strict mode: {e}"));
            }
        }
    }

    /// The queue: owned while the table is there.
    async fn follow_queue(&mut self) {
        if self.written.is_some() && self.reader.is_none() {
            let (tx, rx) = mpsc::channel(CHANNEL);
            match Reader::start(tx) {
                Ok((reader, judge)) => {
                    self.reader = Some(reader);
                    self.judge = Some(judge);
                    self.queued = Some(rx);
                    self.broken = None;
                }
                Err(e) if queue_taken(&e) => {
                    // (That of another network of the box, until it
                    // follows.)
                    self.rebind = Some(Instant::now() + super::REBIND);
                    self.breaks(format!(
                        "netfilter queue {QUEUE} is taken by another program"
                    ));
                }
                Err(e) => self.breaks(format!("netfilter queue {QUEUE}: {e}")),
            }
            self.doors();
        } else if self.targets.is_empty()
            && let Some(reader) = self.reader.take()
        {
            self.queued = None;
            self.judge = None;
            reader.stop().await;
        }
    }

    fn breaks(&mut self, why: String) {
        if self.broken.as_ref() != Some(&why) {
            warn!("strict breakout check: {why}");
        }
        self.broken = Some(why);
    }

    fn follow_routers(&mut self) {
        self.routers.clear();
        for t in &self.targets {
            if let Ok(index) = index_of(&t.router) {
                self.routers.insert(index, t.id);
            }
        }
    }

    fn follow_gateways(&mut self) {
        let targets = &self.targets;
        self.gateways.retain(|router, g| {
            (targets.iter()).any(|t| t.router == *router && t.check.gateway == g.setting())
        });
        for t in targets {
            let gateways = self
                .gateways
                .entry(t.router.clone())
                .or_insert_with(|| gateway::Gateways::new(t.check.gateway));
            gateways.over(t.way.as_ref().map(|w| w.tunnel.as_str()));
            let known = gateways.status();
            with_status(&t.router, |s| s.gateways = known);
        }
    }

    /// Asks for the gateways whose turn it is.
    fn ask_gateways(&mut self) {
        let now = Instant::now();
        for t in &self.targets {
            let Some(g) = self.gateways.get_mut(&t.router) else {
                continue;
            };
            if g.next(now).is_none_or(|at| at > now) {
                continue;
            }
            let questions = g.ask(now);
            // (Also while the tunnel does not carry yet: the first answer
            // shows that it does.)
            let away = |w: &Way| self.away.get(&w.server).copied();
            let there = |w: &Way| away(w).is_none_or(|why| why == super::TUNNEL_SILENT);
            let Some(way) = t.way.clone().filter(there) else {
                g.heard(None, now);
                continue;
            };
            let (router, setting, found) = (t.router.clone(), g.setting(), self.found.clone());
            let (vid, source, sys) = (t.vid, t.source, self.sys.clone());
            tokio::task::spawn_blocking(move || {
                let devices = || super::devices_heard(&sys);
                let heard = gateway::ask_for(&way.tunnel, vid, source, &questions, devices)
                    .inspect_err(|e| debug!("breakout check: the gateways of {router}: {e}"))
                    .ok();
                let _ = found.send((router, setting, heard));
            });
        }
    }

    fn gateways_heard(&mut self, (router, setting, heard): Found) {
        let Some(g) = self.gateways.get_mut(&router) else {
            return;
        };
        if g.setting() != setting {
            return;
        }
        let answered = heard.as_ref().is_some_and(|h| !h.macs.is_empty());
        let changed = g.heard(heard.as_ref(), Instant::now());
        let known = g.status();
        if changed {
            with_status(&router, |s| s.gateways = known);
        }
        // What came through the tunnel came from the other side of it.
        let server = self
            .targets
            .iter()
            .find(|t| t.router == router)
            .and_then(|t| Some(t.way.as_ref()?.server));
        match server {
            Some(server) if answered => self.spoke(server, None),
            // None of them, or is the server away? (It says why the
            // breakout closes, and what is remembered goes on counting.)
            Some(server) => self.ask(server),
            None => {}
        }
        self.doors();
    }

    /// A packet that waits in the queue.
    fn arrived(&mut self, held: Held) {
        let now = Instant::now();
        let id = match self.routers.get(&held.indev) {
            Some(id) => *id,
            None => {
                // (The router was made anew.)
                self.follow_routers();
                match self.routers.get(&held.indev) {
                    Some(id) => *id,
                    None => return self.give(held.id, Give::Drop),
                }
            }
        };
        let (Some(target), Some(device)) = (self.target(id), held.hwaddr) else {
            return self.give(held.id, Give::Drop);
        };
        let wait = Duration::from_millis(u64::from(target.check.wait_ms));
        let router = target.router.clone();
        let Ok(flow) = fwcheck::parse_flow(&held.packet) else {
            self.refuse_without(id, "protocol", held.id);
            return;
        };
        if let Some(g) = self.gateways.get_mut(&router) {
            g.seen(device, flow.key.device, now);
        }
        let to = To {
            id,
            key: flow.verdict_key(),
        };
        // A verdict of a moment ago, which was not in the table yet when
        // this one came (not for one that waits: its packets keep their
        // order).
        let shut = self.shut.get(&id).map(|(why, ..)| why.said().0);
        if self.hold.get(&to).is_none() {
            match self.remembered.get(&to, shut.is_some(), now) {
                Some(true) => {
                    let what = self.release(&flow.key, now);
                    return self.give(held.id, what);
                }
                Some(false) => return self.give(held.id, Give::Refuse),
                None => {}
            }
            if let Some(why) = shut {
                self.refuse_without(id, why, held.id);
                return;
            }
        }
        let packet = (held.id, held.len.max(held.packet.len()));
        match self.hold.arrive(to, &flow, device, packet, wait, now) {
            Arrived::First | Arrived::Waits => {}
            Arrived::Beyond => self.give(held.id, Give::Drop),
            Arrived::Full => self.refuse_without(id, "too_many", held.id),
        }
    }

    /// How a packet of the connection `flow` is released: the first one, or
    /// a further datagram of one that was a moment ago.
    fn release(&mut self, flow: &ProbeKey, now: Instant) -> Give {
        if flow.proto != fwcheck::PROTO_UDP {
            return Give::Release;
        }
        match self.released.insert(*flow, now) {
            Some(at) if now < at + FOLLOW => Give::Follow,
            _ => Give::Release,
        }
    }

    /// `server` is there: it answered, also to everything that went out
    /// until `asked`.
    fn spoke(&mut self, server: SiteId, asked: Option<Instant>) {
        self.spoke.insert(server, Instant::now());
        self.away.remove(&server);
        let Some(asked) = asked else {
            return;
        };
        let of = self.behind(server);
        self.hold.server_answered(|id| of.contains(&id), asked);
    }

    /// The breakouts whose tests go to `server`.
    fn behind(&self, server: SiteId) -> BTreeSet<u16> {
        self.targets
            .iter()
            .filter(|t| t.way.as_ref().is_some_and(|w| w.server == server))
            .map(|t| t.id)
            .collect()
    }

    /// Refuses packet `packet` without a verdict, and counts why.
    fn refuse_without(&mut self, id: u16, why: &'static str, packet: u32) {
        self.give(packet, Give::Refuse);
        let tally = self.tallies.entry(id).or_default();
        *tally.refused.entry(why).or_default() += 1;
    }

    /// Sends the tests whose turn it is.
    fn send_tests(&mut self) {
        if self.hold.is_empty() {
            return;
        }
        let now = Instant::now();
        let gateway_of = |gateways: &HashMap<String, gateway::Gateways>, t: &Target, to: &To| {
            gateways
                .get(&t.router)
                .and_then(|g| g.target(strict_family(to)))
        };
        let (targets, gateways, shut) = (&self.targets, &self.gateways, &self.shut);
        let ready = |to: &To| {
            !shut.contains_key(&to.id)
                && targets
                    .iter()
                    .find(|t| t.id == to.id)
                    .is_some_and(|t| t.way.is_some() && gateway_of(gateways, t, to).is_some())
        };
        let turn = self.hold.tests(now, ready);
        if turn.is_empty() {
            return;
        }
        // Their places in the map of the answers first, then the frames.
        let mut go = Vec::new();
        for to in turn {
            if self.sent.contains_key(&to) {
                go.push(to);
                continue;
            }
            let (Some(t), Some(w)) = (self.target(to.id), self.hold.get(&to)) else {
                continue;
            };
            let (Some(way), Some(gateway), Some(ttl)) = (
                t.way.clone(),
                gateway_of(&self.gateways, t, &to),
                t.check.mode.ttl(),
            ) else {
                continue;
            };
            if let Err(e) = self.sys.check_probe_add(&w.flow.key) {
                debug!("strict breakout check: {e}");
                self.hold.unsent(to, now);
                continue;
            }
            let isn = crate::random::bytes::<4>().map_or(0x5748_0000, u32::from_ne_bytes);
            let sent = Sent {
                frame: fwcheck::probe_frame(&w.flow, w.device, gateway, t.vid, ttl, isn),
                isn,
                way,
                gateway,
                vid: t.vid,
                mode: t.check.mode,
            };
            self.sent.insert(to, sent);
            go.push(to);
        }
        self.set_pending();
        for to in go {
            let Some(sent) = self.sent.get(&to) else {
                continue;
            };
            match rawframe::send_marked(&sent.way.tunnel, &sent.frame, PROBE_MARK) {
                Ok(()) => {
                    let first = self.hold.get(&to).is_some_and(|w| w.sent.is_none());
                    self.hold.sent(&to, now);
                    if first && let Some(t) = self.target(to.id) {
                        with_status(&t.router, |s| s.checked += 1);
                    }
                }
                Err(e) => {
                    let why = if matches!(e.raw_os_error(), Some(libc::ENETDOWN | libc::ENODEV)) {
                        format!("the tunnel {} is down", sent.way.tunnel)
                    } else {
                        format!("cannot send into the tunnel: {e}")
                    };
                    self.tunnel_down.insert(to.id, (now + TUNNEL_DOWN, why));
                    self.hold.unsent(to, now);
                }
            }
        }
        if !self.tunnel_down.is_empty() {
            self.doors();
        }
    }

    /// Reads the answers, does what is due and sends what has its turn.
    fn look_after(&mut self) {
        let now = Instant::now();
        let mut done: Vec<(To, Verdict)> = Vec::new();
        let mut spoke: BTreeMap<SiteId, Instant> = BTreeMap::new();
        let mut gateways = Vec::new();
        for (to, w) in self.hold.awaited() {
            let Some(sent) = self.sent.get(to) else {
                continue;
            };
            match self.sys.check_probe_answer(&w.flow.key) {
                Ok(Some(answer)) => {
                    let ours = self.is_answer(to, &w.flow, sent, &answer);
                    if ours {
                        gateways.push((to.id, answer.mac));
                    }
                    let verdict = ours
                        .then(|| fwcheck::strict_verdict(sent.mode, &w.flow.key, &answer))
                        .flatten();
                    match verdict {
                        Some(verdict) => {
                            // Its answer came through the tunnel: the
                            // server was there after the test went out.
                            if let Some(at) = w.sent {
                                let last = spoke.entry(sent.way.server).or_insert(at);
                                *last = at.max(*last);
                            }
                            done.push((*to, verdict));
                        }
                        // Not to this test, or it says nothing: it waits
                        // on, its place anew (the programs write the first
                        // answer only).
                        None => {
                            debug!("strict breakout check: no answer to the test: {answer:?}");
                            let _ = self.sys.check_probe_add(&w.flow.key);
                        }
                    }
                }
                Ok(None) => {}
                Err(e) => debug!("strict breakout check: {e}"),
            }
        }
        for (server, at) in spoke {
            self.spoke(server, Some(at));
        }
        for (id, mac) in gateways {
            let router = self.target(id).map(|t| t.router.clone());
            if let Some(router) = router
                && let Some(g) = self.gateways.get_mut(&router)
            {
                g.spoke(mac);
            }
        }
        let mut puts = Vec::new();
        for (to, verdict) in done {
            self.decide(&to, verdict, now, &mut puts);
        }
        let mut ask = HashSet::new();
        for (to, due) in self.hold.due(now) {
            match due {
                Due::Over => self.decide(&to, Verdict::Unanswered, now, &mut puts),
                Due::Ask => {
                    let way = self.target(to.id).and_then(|t| t.way.as_ref());
                    ask.extend(way.map(|w| w.server));
                }
            }
        }
        for server in ask {
            self.ask(server);
        }
        self.write(strict::put_script(&puts));
        if !self.shut.is_empty() {
            self.doors();
        }
        self.send_tests();
        self.set_pending();
    }

    /// Whether `answer` is one to this test: with its number, through the
    /// tunnel it went into, from a gateway of `check_gateway`.
    fn is_answer(&self, to: &To, flow: &Flow, sent: &Sent, answer: &ProbeAnswer) -> bool {
        answer.is_about(&flow.key, sent.isn)
            && index_of(&sent.way.tunnel).is_ok_and(|index| index == answer.tunnel)
            && self
                .target(to.id)
                .and_then(|t| self.gateways.get(&t.router))
                .is_some_and(|g| g.is_one(answer.mac))
    }

    /// The verdict on everything that waits for `to`.
    fn decide(&mut self, to: &To, verdict: Verdict, now: Instant, puts: &mut Vec<(To, Put)>) {
        let Some(w) = self.hold.take(to) else {
            return;
        };
        let sent = self.sent.remove(to);
        if sent.is_some() {
            let _ = self.sys.check_probe_remove(&w.flow.key);
        }
        if let Some(sent) = &sent
            && sent.mode == CheckMode::Destination
            && w.flow.key.proto == fwcheck::PROTO_TCP
        {
            let reset = fwcheck::reset_frame(&w.flow, w.device, sent.gateway, sent.vid, sent.isn);
            let _ = rawframe::send_marked(&sent.way.tunnel, &reset, PROBE_MARK);
        }
        let passed = verdict == Verdict::Passed;
        // One answer for each refused connection: the others of its packets
        // go without one.
        let mut refused = HashSet::new();
        for p in &w.packets {
            let what = if passed {
                self.release(&p.flow, now)
            } else if refused.insert(p.flow) {
                Give::Refuse
            } else {
                Give::Drop
            };
            self.give(p.id, what);
        }
        let Some(t) = self.target(to.id).cloned() else {
            return;
        };
        let remember = Duration::from_secs(u64::from(t.check.remember_secs));
        let destination = t.check.mode == CheckMode::Destination;
        // Why it is refused without a verdict, where that is so.
        let without = match &verdict {
            Verdict::Unanswered if w.sent.is_none() => {
                Some(if let Some((why, ..)) = self.shut.get(&to.id) {
                    why.said().0
                } else if self
                    .gateways
                    .get(&t.router)
                    .is_some_and(|g| g.missing().is_none())
                {
                    "too_many"
                } else {
                    "no_gateway"
                })
            }
            Verdict::Unanswered if !w.server_there => Some("server_away"),
            // The answers to some devices may still be lost on the way: it
            // is refused, but that says nothing about the target.
            Verdict::Unanswered
                if !(sent.as_ref().zip(w.sent)).is_some_and(|(sent, at)| {
                    let started = crate::probe::peer_started(&self.probes, sent.way.server);
                    self.carries.counts(sent.way.server, at, started)
                }) =>
            {
                Some("unsettled")
            }
            _ => None,
        };
        let made = match &verdict {
            _ if without.is_some() => None,
            Verdict::Passed => Some((remember, Duration::from_secs(u64::from(t.check.outage())))),
            Verdict::Refused(_) if !destination => Some((remember, Duration::ZERO)),
            Verdict::Refused(_) | Verdict::Unanswered => {
                Some((remember.min(UNSURE), Duration::ZERO))
            }
        };
        if let Some((there, away)) = made {
            let made = Made {
                allow: passed,
                at: now,
                there,
                away,
            };
            let secs = |d: Duration| u32::try_from(d.as_secs()).unwrap_or(u32::MAX);
            if self.remembered.insert(*to, made, now) {
                puts.push((
                    *to,
                    if passed {
                        Put::Allow {
                            remember: secs(there),
                            outage: secs(away),
                        }
                    } else {
                        Put::Block { secs: secs(there) }
                    },
                ));
            }
        }
        let connections: HashSet<_> = w.packets.iter().map(|p| p.flow).collect();
        let tally = self.tallies.entry(to.id).or_default();
        tally.times.add(now.saturating_duration_since(w.since), now);
        if let Some(why) = without {
            *tally.refused.entry(why).or_default() += connections.len() as u64;
        } else if verdict == Verdict::Unanswered {
            tally.silent.push_back(now);
            while tally
                .silent
                .front()
                .is_some_and(|at| now >= *at + SILENT_WITHIN)
                || tally.silent.len() > SILENT_TESTS
            {
                tally.silent.pop_front();
            }
        }
        if verdict == Verdict::Unanswered
            && let Some(g) = self.gateways.get_mut(&t.router)
        {
            let to = sent.as_ref().filter(|_| without.is_none());
            g.doubt(to.map(|s| s.gateway), now);
        }
        let key = &to.key;
        let answer = match &verdict {
            Verdict::Passed => None,
            Verdict::Refused(what) => Some(what.clone()),
            Verdict::Unanswered => Some(match without {
                Some("server_away") => "the server does not answer".to_string(),
                Some("unsettled") => super::UNSETTLED.to_string(),
                Some("no_gateway") => "no gateway to ask".to_string(),
                Some("not_ready") => "the check does not run".to_string(),
                Some(_) => "too many at once".to_string(),
                None => "no answer".to_string(),
            }),
        };
        if let Some(answer) = &answer {
            info!(
                "Breakout check: {} to {} ({}) refused ({answer}), nothing of it left",
                key.device,
                key.destination(),
                fwcheck::proto_name(key.proto),
            );
        }
        with_status(&t.router, |s| {
            match (&verdict, without) {
                (_, Some(_)) => {}
                (Verdict::Passed, _) => s.passed += 1,
                (Verdict::Refused(_), _) => s.refused += 1,
                (Verdict::Unanswered, _) => s.unanswered += 1,
            }
            s.held.get_or_insert_default().total += connections.len() as u64;
            if let Some(answer) = answer {
                s.recent.insert(
                    0,
                    CheckedFlow {
                        at: epoch(),
                        device: key.device.to_string(),
                        proto: fwcheck::proto_name(key.proto).to_string(),
                        destination: key.destination(),
                        answer,
                    },
                );
                s.recent.truncate(BreakoutCheckStatus::RECENT);
            }
        });
    }

    /// Nobody will decide about `to` any more (its breakout went): what
    /// waits is dropped.
    fn give_up(&mut self, to: &To) {
        if let Some(w) = self.hold.take(to) {
            for p in &w.packets {
                self.give(p.id, Give::Drop);
            }
            if self.sent.remove(to).is_some() {
                let _ = self.sys.check_probe_remove(&w.flow.key);
            }
        }
    }

    /// Asks `server` whether it is there, unless that runs already.
    fn ask(&mut self, server: SiteId) {
        if self.asking.contains_key(&server) {
            return;
        }
        let now = Instant::now();
        self.asking.insert(server, now);
        self.asked.insert(server, now);
        let answers = super::answers(&self.asker, &self.sys, &self.targets, server);
        let heard = self.heard.clone();
        tokio::spawn(async move {
            let _ = heard.send((server, answers.await));
        });
    }

    /// `server` answered, or (`Err`) a test into the tunnel to it says
    /// nothing.
    fn heard(&mut self, server: SiteId, rtt: Answered) {
        let Some(asked) = self.asking.remove(&server) else {
            return;
        };
        let reachable = super::reachable(&self.probes, server);
        self.carries.asked(server, rtt, reachable, Instant::now());
        match rtt {
            Ok(_) => {
                self.spoke(server, Some(asked));
                // Tests that went out after the question want to know as
                // well.
                let of = self.behind(server);
                if self.hold.unheard(|id| of.contains(&id)) {
                    self.ask(server);
                }
            }
            Err(why) if self.spoke.get(&server).is_none_or(|at| *at < asked) => {
                self.away.insert(server, why);
            }
            Err(_) => {}
        }
        self.doors();
        self.send_tests();
    }

    /// Why a breakout is closed now.
    fn why_shut(&mut self, t: &Target, now: Instant) -> Option<Shut> {
        if let Some(why) = &self.broken {
            return Some(Shut::NotReady(why.clone()));
        }
        let Some(way) = &t.way else {
            return Some(Shut::ServerAway(
                "no tunnel to the server carries the VLAN".into(),
            ));
        };
        if let Some(why) = self.away.get(&way.server) {
            return Some(Shut::ServerAway((*why).into()));
        }
        if let Some((until, why)) = self.tunnel_down.get(&t.id) {
            if now < *until || !is_up(&way.tunnel) {
                return Some(Shut::ServerAway(why.clone()));
            }
            self.tunnel_down.remove(&t.id);
        }
        // (While it is only not known yet, for want of a device to ask in the
        // name of, the connections wait: the first of them is one.)
        match self.gateways.get(&t.router).and_then(|g| g.fault()) {
            None => {
                self.missing.remove(&t.id);
                None
            }
            Some(why) => {
                let since = *self.missing.entry(t.id).or_insert(now);
                (now >= since + GATEWAY_GRACE).then_some(Shut::NoGateway(why))
            }
        }
    }

    /// Closes and opens the breakouts as things are now.
    fn doors(&mut self) {
        let now = Instant::now();
        for t in self.targets.clone() {
            let why = self.why_shut(&t, now);
            let before = self.shut.get(&t.id).map(|(why, ..)| why.clone());
            if why == before {
                continue;
            }
            match why {
                Some(why) => {
                    let (word, text) = why.said();
                    self.tallies.entry(t.id).or_default().shut = Some(word);
                    if before.is_none() {
                        warn!(
                            "{} is closed for new connections: {text} (strict breakout check)",
                            t.router
                        );
                        self.write(strict::close_script(&t.router));
                    }
                    let (since, at) = self
                        .shut
                        .get(&t.id)
                        .map_or_else(|| (now, epoch()), |(_, since, at)| (*since, *at));
                    self.shut.insert(t.id, (why, since, at));
                }
                None => {
                    self.shut.remove(&t.id);
                    self.write(strict::open_script(&t.router));
                    info!(
                        "{} is open for new connections again (strict breakout check)",
                        t.router
                    );
                }
            }
            self.publish(&t, now);
        }
    }

    /// The closed ones stay so only while the daemon says it again.
    fn renew_closed(&mut self) {
        if self.shut.is_empty() || !self.renewal.fire(Instant::now()) {
            return;
        }
        let script: String = self
            .targets
            .iter()
            .filter(|t| self.shut.contains_key(&t.id))
            .map(|t| strict::close_script(&t.router))
            .collect();
        self.write(script);
    }

    async fn tick(&mut self) {
        if self.targets.is_empty() {
            return;
        }
        let now = Instant::now();
        // A server that stopped answering is noticed without a connection
        // too, and one that is away is asked on and on.
        let servers: BTreeSet<SiteId> = self
            .targets
            .iter()
            .filter_map(|t| Some(t.way.as_ref()?.server))
            .collect();
        for server in servers {
            let silent = !super::reachable(&self.probes, server);
            // (The probes take a while to see that it is back.)
            let lately = self
                .asked
                .get(&server)
                .is_some_and(|at| now < *at + Duration::from_secs(5));
            // (Also where it is not known yet to carry: the time until no
            // answer counts does not wait for the first test without one.)
            let unsure = silent || !self.carries.known(server);
            if self.away.contains_key(&server) || (unsure && !lately) {
                self.ask(server);
            }
        }
        self.released.retain(|_, at| now < *at + FOLLOW);
        self.doors();
        self.renew_closed();
        if now >= self.looked + LOOK {
            self.look(now).await;
        }
        let looked_at = epoch() < ASKED.load(Ordering::Relaxed) + 10;
        if now >= self.counted + if looked_at { COUNT_SOON } else { COUNT } {
            self.counted = now;
            self.count().await;
        }
        for t in self.targets.clone() {
            self.publish(&t, now);
        }
    }

    /// Looks whether the table is there as it was written, and reads the
    /// queue: what is missing comes back.
    async fn look(&mut self, now: Instant) {
        if self.targets.is_empty() {
            return;
        }
        self.looked = now;
        match wanderlan_core::sys::fwcheck::strict_table_there().await {
            Ok(true) if self.written.is_some() => {}
            Ok(there) => {
                if !there && self.written.is_some() {
                    warn!(
                        "strict breakout check: its nftables table is gone or changed, it is written again"
                    );
                }
                self.write_table(now).await;
                self.follow_queue().await;
                self.doors();
            }
            Err(e) => debug!("strict breakout check: {e}"),
        }
        if self.reader.is_none() && self.rebind.is_none() {
            self.follow_queue().await;
        }
    }

    /// Reads what the kernel refused by itself.
    async fn count(&mut self) {
        if self.written.is_none() {
            return;
        }
        match wanderlan_core::sys::fwcheck::strict_counters().await {
            Ok(counters) => {
                for ((which, id), packets) in counters {
                    let tally = self.tallies.entry(id).or_default();
                    let known = tally.since.insert(which, packets).unwrap_or(0);
                    // (The kernel counts what came while it was closed, not
                    // why it was.)
                    if which == Counted::ServerAway {
                        let why = tally.shut.unwrap_or("server_away");
                        *tally.refused.entry(why).or_default() += packets.saturating_sub(known);
                    }
                }
            }
            Err(e) => debug!("strict breakout check: {e}"),
        }
    }

    /// The status of one breakout.
    fn publish(&mut self, t: &Target, now: Instant) {
        let closed = self.shut.get(&t.id).map(|(why, _, at)| {
            let (reason, text) = why.said();
            let (remembered, secs) = self.remembered.outlast(t.id, now);
            CheckClosed {
                reason: reason.to_string(),
                text: text.to_string(),
                since: *at,
                remembered,
                remembered_secs: secs,
            }
        });
        let waiting = self.hold.connections(t.id);
        let tally = self.tallies.entry(t.id).or_default();
        let times = tally.times.read(now);
        let ms = |d: Duration| u32::try_from(d.as_millis()).unwrap_or(u32::MAX);
        let kernel = |c: Counted| {
            tally.before.get(&c).copied().unwrap_or(0) + tally.since.get(&c).copied().unwrap_or(0)
        };
        let own = |why: &str| tally.refused.get(why).copied().unwrap_or(0);
        let refused = CheckRefused {
            server_away: own("server_away") + own("unsettled") + own("not_ready"),
            no_gateway: own("no_gateway"),
            too_many: kernel(Counted::TooMany) + own("too_many"),
            protocol: kernel(Counted::Protocol) + own("protocol"),
            not_syn: kernel(Counted::NotSyn),
        };
        let silent = tally.silent.len() >= SILENT_TESTS
            && tally
                .silent
                .front()
                .is_some_and(|at| now < *at + SILENT_WITHIN);
        with_status(&t.router, |s| {
            s.closed = closed;
            s.silent_firewall = silent;
            s.refused_closed = Some(refused);
            let total = s.held.as_ref().map_or(0, |h| h.total);
            s.held = Some(CheckHeld {
                now: waiting,
                total,
                wait_mean_ms: times.map(|(mean, _)| ms(mean)),
                wait_max_ms: times.map(|(_, most)| ms(most)),
            });
        });
    }

    /// `wanderlan breakout --forget`: the next connections are tested
    /// again.
    async fn forget(&mut self, what: &Forget) {
        self.remembered.forget(|id| what.has(id));
        if self.written.is_some() {
            self.write_table(Instant::now()).await;
        }
    }

    /// Tells the BPF programs how many tests wait.
    fn set_pending(&self) {
        set_share(&self.sys, self.table.id, self.sent.len());
    }

    /// Ends: the queue is freed, so what waits is dropped. The table stays
    /// (closed for what has no verdict) until the next start writes it
    /// anew, or the end of the breakouts removes it.
    pub(super) async fn stop(&mut self) {
        for to in self.hold.of(|_| true) {
            self.give_up(&to);
        }
        self.set_pending();
        self.judge = None;
        if let Some(reader) = self.reader.take() {
            reader.stop().await;
        }
        let me = self.table.id;
        statuses()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|_, (owner, _)| *owner != me);
    }
}

impl Drop for Strict {
    /// Also where its task was aborted.
    fn drop(&mut self) {
        set_share(&self.sys, self.table.id, 0);
    }
}

/// The family of a target, as the gateways know it.
fn strict_family(to: &To) -> u8 {
    if to.key.device.is_ipv4() {
        fwcheck::FAMILY_V4
    } else {
        fwcheck::FAMILY_V6
    }
}

/// Whether the interface `name` is there and up.
fn is_up(name: &str) -> bool {
    std::fs::read_to_string(format!("/sys/class/net/{name}/flags"))
        .ok()
        .and_then(|flags| u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16).ok())
        .is_some_and(|flags| flags & 1 != 0)
}

async fn recv_held(rx: &mut Option<mpsc::Receiver<Held>>) -> Option<Held> {
    match rx {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wanderlan_core::fwcheck::{PROTO_TCP, VerdictKey};

    fn to(port: u16) -> To {
        To {
            id: 20,
            key: VerdictKey {
                device: "10.20.0.5".parse().unwrap(),
                proto: PROTO_TCP,
                remote: "203.0.113.5".parse().unwrap(),
                port,
            },
        }
    }

    fn allowed(at: Instant, there: u64, away: u64) -> Made {
        Made {
            allow: true,
            at,
            there: Duration::from_secs(there),
            away: Duration::from_secs(away),
        }
    }

    /// `check_outage` 0, as `check_remember`, and longer: each with the
    /// server away longer than that, and back.
    #[test]
    fn an_allowed_counts_in_an_outage_as_long_as_it_says() {
        let at = Instant::now();
        let later = |secs| at + Duration::from_secs(secs);
        for (outage, count_at_30, count_at_300) in [
            (0, None, None),
            (60, Some(true), None),
            (600, Some(true), Some(true)),
        ] {
            let mut r = Remembered::default();
            assert!(r.insert(to(443), allowed(at, 60, outage), at));
            // The server is there: check_remember alone counts.
            assert_eq!(r.get(&to(443), false, later(59)), Some(true));
            assert_eq!(r.get(&to(443), false, later(60)), None);
            // It is away.
            assert_eq!(r.get(&to(443), true, later(30)), count_at_30, "{outage}");
            assert_eq!(r.get(&to(443), true, later(300)), count_at_300, "{outage}");
            assert_eq!(r.get(&to(443), true, later(601)), None, "{outage}");
            // Back after an outage longer than check_remember: tested again.
            assert_eq!(r.get(&to(443), false, later(300)), None, "{outage}");
            // What a status says of it.
            let left = r.outlast(20, later(10));
            let expected = match outage {
                0 => (0, 0),
                n => (1, u32::try_from(n - 10).unwrap()),
            };
            assert_eq!(left, expected);
            assert_eq!(r.outlast(30, later(10)), (0, 0), "another breakout");
        }
    }

    /// Without the table each write of the closed routers fails some ms
    /// later and asks for the next one: `nft` ran without a pause until the
    /// table was back.
    #[test]
    fn closed_routers_are_not_written_in_a_loop_while_the_table_is_gone() {
        let at = Instant::now();
        let mut renewal = Renewal::default();
        assert!(renewal.fire(at));
        assert!(!renewal.fire(at + TICK), "they are in the set");
        // Lost later: at once.
        let later = at + 5 * TICK;
        renewal.lost();
        assert!(renewal.fire(later));
        let written = (0..10_000)
            .step_by(5)
            .filter(|ms| {
                renewal.lost();
                renewal.fire(later + Duration::from_millis(*ms))
            })
            .count();
        assert_eq!(written, 9, "in ten seconds");
    }

    /// A refusal counts the same way whether the server is there or not.
    #[test]
    fn a_refused_stays_refused_in_an_outage() {
        let at = Instant::now();
        let mut r = Remembered::default();
        let refused = Made {
            allow: false,
            ..allowed(at, 60, 0)
        };
        r.insert(to(25), refused, at);
        for closed in [false, true] {
            assert_eq!(
                r.get(&to(25), closed, at + Duration::from_secs(59)),
                Some(false)
            );
            assert_eq!(r.get(&to(25), closed, at + Duration::from_secs(60)), None);
        }
    }

    /// A table written anew has what is left of each, and new settings
    /// shorten what is there already.
    #[test]
    fn a_new_table_carries_the_rest_of_each_verdict() {
        let at = Instant::now();
        let later = |secs| at + Duration::from_secs(secs);
        let mut r = Remembered::default();
        r.insert(to(443), allowed(at, 60, 600), at);
        assert_eq!(
            r.puts(later(20)),
            [(
                to(443),
                Put::Allow {
                    remember: 40,
                    outage: 580
                }
            )]
        );
        // Past check_remember it goes only into the set for an outage.
        assert_eq!(
            r.puts(later(100)),
            [(
                to(443),
                Put::Allow {
                    remember: 0,
                    outage: 500
                }
            )]
        );
        r.retime(20, Duration::from_secs(60), Duration::from_secs(30));
        assert!(r.puts(later(100)).is_empty());
        assert_eq!(r.get(&to(443), true, later(31)), None);
        r.forget(|id| id == 20);
        assert!(r.made.is_empty());
    }

    #[test]
    fn verdicts_that_ended_make_room() {
        let at = Instant::now();
        let mut r = Remembered::default();
        let target = |n: usize| {
            let mut t = to(u16::try_from(n % 50_000).unwrap());
            t.id = u16::try_from(n / 50_000).unwrap();
            t
        };
        for n in 0..REMEMBERED_MAX {
            assert!(r.insert(target(n), allowed(at, 60, 60), at));
        }
        assert!(!r.insert(target(REMEMBERED_MAX), allowed(at, 60, 60), at));
        assert!(r.insert(target(0), allowed(at, 60, 60), at), "renewed");
        let later = at + Duration::from_secs(61);
        assert!(r.insert(target(REMEMBERED_MAX), allowed(later, 60, 60), later));
        assert_eq!(r.made.len(), 1);
    }
}
