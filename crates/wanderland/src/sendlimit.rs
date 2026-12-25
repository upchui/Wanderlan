//! The send limits of the encrypted tunnels (setting `shape`), in the
//! daemon: one task for every tunnel of the box. The programs on the
//! WireGuard devices hold a tunnel to the rate this task writes
//! ([`wanderlan_core::sys::limit`]), under a lease of 3 s: a daemon that
//! hangs or ends leaves no tunnel limited for longer.
//!
//! A rate that was set is written as it is. With `auto` the task learns it
//! ([`law`]): the packets into the tunnel carry the number of the round
//! they left in, and while it is busy the task asks the peer every [`TICK`]
//! how many it got of each. Question and answer are small messages,
//! sealed as those of the table of the compression and sent the same way
//! ([`crate::probe::Teller`]): to the control port of the peer. The peer's
//! daemon answers from what its programs counted
//! ([`wanderlan_core::sys::limit::emit_count`]), whatever is set there. One
//! that knows no such messages (an older version) never answers, one whose
//! kernel refused the program says that it does not count: the tunnel then
//! has no limit, and the status says why.
//!
//! What it learned is kept in a file over a restart ([`AGE`]). The
//! networks feed it their tunnels after each reconcile
//! ([`SendLimits::feed`]). Without a tunnel with a limit the task only
//! waits for questions: the setting off costs nothing.

mod law;

use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::{Notify, mpsc};
use tokio::task::JoinHandle;
use tracing::{debug, info, trace, warn};
use wanderlan_core::api::ShaperStatus;
use wanderlan_core::config::{Shape, format_rate};
use wanderlan_core::identity::SiteId;
use wanderlan_core::sys::WgKey;
use wanderlan_core::sys::limit::{self, Counters, Ctl, LimitMaps, ROUNDS};
use wanderlan_core::sys::netlink::Netlink;
use wanderlan_core::sys::pacer::monotonic_ns;

pub use self::law::Lanes;
use self::law::{Law, Learned, Left, Said, Sample, Tunnel};
use crate::probe::Teller;

/// How often a busy tunnel is asked about, the limits are looked at.
const TICK: Duration = Duration::from_millis(100);
/// How long a limit holds after it was written, and how often it is
/// written again (ns).
const LEASE_NS: u64 = 3_000_000_000;
const RENEW_NS: u64 = 500_000_000;
/// A tunnel that sends more than this is busy (bytes/s).
const BUSY: f64 = 30_000.0;
/// The time its rate is read over (s).
const BUSY_SPAN: f64 = 0.3;
/// A busy tunnel without an answer for this long has no limit that is
/// learned (s).
const MUTE: f64 = 10.0;
/// Without an answer for this long a question goes out [`COPIES`] times: a
/// path that drops most takes the questions too (s).
const LATE: f64 = 0.35;
const COPIES: usize = 3;
/// The questions that may still be answered.
const ASKED: usize = 64;
/// Counters that take longer than this to read are read again, so often at
/// most: a daemon that was held up between them has those of two moments (ns).
const READ_NS: u64 = 1_000_000;
const READS: usize = 3;
/// The least time between two answers to a peer (ns).
const ANSWER_EVERY_NS: u64 = 2_000_000;
/// How long what was learned is kept (s), and how often it is written at
/// most.
const AGE: f64 = 7.0 * 24.0 * 3600.0;
const KEEP_EVERY: f64 = 60.0;
/// The file in the state directory it is kept in.
pub const FILE: &str = "send-limits.json";
/// Which way to learn the kept rates come from: those of another are not
/// used. (1 and 2, test builds only: took packets that came late for lost, and
/// a pause of the connections for the rate of the path. 3, up to 1.5.2: took what
/// arrived of the ACKs of an upload for that. Their rates may be far too low.)
const WAY: u32 = 4;

// --- The messages ---------------------------------------------------------------

/// The first byte of a question and of an answer: no message of the table
/// of the compression begins with it ([`wanderlan_core::sys::ctable`]).
const MARK: u8 = 0x4c;
/// (1 and 2, test builds only: another place for the numbers of the rounds.)
const ASK: u8 = 3;
const ANSWER: u8 = 4;

/// A message between two boxes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Message {
    /// What did you get from here?
    Ask {
        seq: u32,
    },
    Answer(Answer),
}

/// What a box got from the one that asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Answer {
    seq: u32,
    /// Which devices were counted: another set counts anew.
    set: u32,
    /// The bytes WireGuard got.
    rx: u64,
    /// When the question came, and when that was counted (ns, its clock).
    came: u64,
    counted: u64,
    /// The packets of the rounds of each number, and which counters these
    /// are (`None`: this box does not count them).
    rounds: Option<(u32, [u32; ROUNDS])>,
}

/// Whether `plain` is a message of the send limits (else one of the table
/// of the compression).
pub fn is_message(plain: &[u8]) -> bool {
    plain.first() == Some(&MARK)
}

impl Message {
    fn encode(self) -> Vec<u8> {
        let mut b = vec![MARK];
        match self {
            Self::Ask { seq } => {
                b.push(ASK);
                b.extend_from_slice(&seq.to_be_bytes());
            }
            Self::Answer(a) => {
                b.push(ANSWER);
                b.extend_from_slice(&a.seq.to_be_bytes());
                b.extend_from_slice(&a.set.to_be_bytes());
                b.extend_from_slice(&a.rx.to_be_bytes());
                b.extend_from_slice(&a.came.to_be_bytes());
                b.extend_from_slice(&a.counted.to_be_bytes());
                if let Some((which, got)) = a.rounds {
                    b.extend_from_slice(&which.to_be_bytes());
                    for n in got {
                        b.extend_from_slice(&n.to_be_bytes());
                    }
                }
            }
        }
        b
    }

    /// (A later version may say more behind it.)
    fn decode(b: &[u8]) -> Option<Self> {
        let u32_at = |at: usize| Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?));
        let u64_at = |at: usize| Some(u64::from_be_bytes(b.get(at..at + 8)?.try_into().ok()?));
        if *b.first()? != MARK {
            return None;
        }
        match *b.get(1)? {
            ASK => Some(Self::Ask { seq: u32_at(2)? }),
            ANSWER => Some(Self::Answer(Answer {
                seq: u32_at(2)?,
                set: u32_at(6)?,
                rx: u64_at(10)?,
                came: u64_at(18)?,
                counted: u64_at(26)?,
                rounds: u32_at(34).and_then(|which| {
                    let mut got = [0; ROUNDS];
                    for (n, g) in got.iter_mut().enumerate() {
                        *g = u32_at(38 + 4 * n)?;
                    }
                    Some((which, got))
                }),
            })),
            _ => None,
        }
    }
}

// --- What the networks say ------------------------------------------------------------

/// An encrypted tunnel, as its network feeds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fed {
    pub peer: SiteId,
    /// How the site at its other end is called (for the log).
    pub name: String,
    /// The network's WireGuard devices with this peer, by index, and its
    /// key there.
    pub devices: Vec<(u32, WgKey)>,
    /// The slot of the count of what arrives from the peer (`None`: the
    /// programs do not count).
    pub got: Option<u8>,
    /// Its limit (`None`: `shape` is off; the peer's questions are
    /// answered all the same).
    pub limit: Option<FedLimit>,
}

/// The send limit of a tunnel, as its network feeds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FedLimit {
    /// Its slot in the maps.
    pub slot: u8,
    pub setting: Shape,
    /// Why the programs cannot hold it
    /// ([`wanderlan_core::datapath::limit_missing`]).
    pub missing: Option<String>,
    /// The tunnel is measured: no limit meanwhile.
    pub lifted: bool,
    /// The lanes the tunnel sends on, where `lanes = auto` finds how many.
    pub lanes: Lanes,
}

impl FedLimit {
    fn holds(&self) -> bool {
        self.missing.is_none() && !self.lifted
    }
}

type Key = (String, SiteId);

/// A message of a peer, with when it came (ns).
struct Came {
    network: String,
    peer: SiteId,
    plain: Vec<u8>,
    at: u64,
}

#[derive(Debug, Default)]
struct Feeds {
    networks: BTreeMap<String, (Teller, Vec<Fed>)>,
    generation: u64,
}

/// What the status tells of a tunnel.
#[derive(Debug, Clone, Default)]
struct Shown {
    rate: Option<u64>,
    note: Option<String>,
    counts: Counters,
    passed: Passed,
    /// `auto` looks for the rate of the path, or tries a little more, on the
    /// number of lanes that holds; it `learns` that rate first.
    tries: bool,
    learns: bool,
    /// The last limit that was found several times there (bytes/s, 0: none).
    firm: f64,
}

/// Bytes sent by the whole tunnel and the allowance over the same time.
/// A relay tick can span several rates while `auto` tries a change.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Passed {
    pub bytes: u64,
    pub allowed: u64,
    /// The steady rate without a temporary trial (bits/s, 0 if unknown;
    /// [`law::Tunnel::reached`]).
    pub rate: u64,
}

impl Passed {
    /// A new tunnel starts its counters over.
    pub fn since(&self, last: &Self) -> Self {
        let mut delta = Self {
            rate: self.rate,
            ..Self::default()
        };
        if self.bytes >= last.bytes && self.allowed >= last.allowed {
            delta.bytes = self.bytes - last.bytes;
            delta.allowed = self.allowed - last.allowed;
        }
        delta
    }
}

/// The send limits of the box: the handle of their task.
#[derive(Debug, Clone)]
pub struct SendLimits {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    feeds: Mutex<Feeds>,
    shown: RwLock<BTreeMap<Key, Shown>>,
    came: mpsc::Sender<Came>,
    /// The feed changed, or the task has to stop.
    wake: Notify,
    stop: std::sync::atomic::AtomicBool,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for Came {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Came({}, {})", self.network, self.peer)
    }
}

/// Where the probes of a network hand over the messages of its peers.
#[derive(Debug, Clone)]
pub struct Inbox {
    network: String,
    limits: SendLimits,
}

impl Inbox {
    /// Takes `plain` of `peer` ([`is_message`]), which came at `at` (ns of
    /// the monotonic clock): the time counts, so it does not go through the
    /// network's controller.
    pub fn take(&self, peer: SiteId, plain: Vec<u8>, at: u64) {
        let came = Came {
            network: self.network.clone(),
            peer,
            plain,
            at,
        };
        if self.limits.inner.came.try_send(came).is_err() {
            debug!("the queue of the send limits is full");
        }
    }
}

/// Starts the task, which reads the counters of WireGuard with `net` and
/// keeps what it learns in `file`.
pub fn spawn(net: Netlink, file: Option<PathBuf>) -> SendLimits {
    let (came, messages) = mpsc::channel(256);
    let limits = SendLimits {
        inner: Arc::new(Inner {
            feeds: Mutex::default(),
            shown: RwLock::default(),
            came,
            wake: Notify::new(),
            stop: std::sync::atomic::AtomicBool::new(false),
            task: Mutex::new(None),
        }),
    };
    let core = Core::new(net, file);
    let task = tokio::spawn(run(core, limits.clone(), messages));
    *limits
        .inner
        .task
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Some(task);
    limits
}

impl SendLimits {
    /// The encrypted tunnels of `network` are `tunnels` (none: it has none
    /// any more), after each of its reconciles; `teller` sends to their
    /// peers. Those without a limit now have none when this returns.
    pub fn feed(&self, network: &str, teller: &Teller, tunnels: Vec<Fed>) {
        let mut feeds = self.feeds();
        let same = feeds
            .networks
            .get(network)
            .map_or(tunnels.is_empty(), |(_, old)| *old == tunnels);
        if same {
            return;
        }
        if let Some(maps) = limit::made_limit_maps() {
            for l in tunnels.iter().filter_map(|t| t.limit.as_ref()) {
                if !l.holds() {
                    let _ = maps.end(l.slot, false);
                }
            }
        }
        if tunnels.is_empty() {
            feeds.networks.remove(network);
        } else {
            feeds
                .networks
                .insert(network.to_string(), (teller.clone(), tunnels));
        }
        feeds.generation += 1;
        drop(feeds);
        self.inner.wake.notify_one();
    }

    /// Network `network` is gone.
    pub fn forget(&self, network: &str) {
        let mut feeds = self.feeds();
        if feeds.networks.remove(network).is_some() {
            feeds.generation += 1;
            drop(feeds);
            self.inner.wake.notify_one();
        }
    }

    pub fn inbox(&self, network: &str) -> Inbox {
        Inbox {
            network: network.to_string(),
            limits: self.clone(),
        }
    }

    /// The limit of the tunnel of `network` to `peer` (`None`: it has none
    /// of these).
    pub fn status(&self, network: &str, peer: SiteId) -> Option<ShaperStatus> {
        let shown = self
            .inner
            .shown
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(network.to_string(), peer))
            .cloned()?;
        let c = shown.counts;
        let us = |ns: u64| (ns > 0).then_some(ns / 1000);
        Some(ShaperStatus {
            limit: true,
            rate_bps: shown.rate,
            note: shown.note,
            drops: Some(c.dropped),
            ecn_marks: None,
            wait_relay_us: us(c.max_tcp),
            wait_rest_us: us(c.max_rest),
        })
    }

    /// The current rate for the socket bound and the counters for the
    /// window controller, from the same observation.
    pub fn for_relay(&self, network: &str, peer: SiteId) -> Option<(u64, Passed)> {
        self.inner
            .shown
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(network.to_string(), peer))
            .map(|s| (s.rate.unwrap_or(0), s.passed))
    }

    /// The tunnel of `network` to `peer` sends on `lanes` from now on, as its
    /// next feed says too.
    pub fn set_lanes(&self, network: &str, peer: SiteId, lanes: Lanes) {
        let mut feeds = self.feeds();
        let tunnels = feeds.networks.get_mut(network).map(|(_, t)| t);
        let limit = tunnels
            .and_then(|t| t.iter_mut().find(|t| t.peer == peer)?.limit.as_mut())
            .filter(|l| l.lanes != lanes);
        let Some(limit) = limit else {
            return;
        };
        limit.lanes = lanes;
        feeds.generation += 1;
        drop(feeds);
        self.inner.wake.notify_one();
    }

    /// Whether the limit of the tunnel of `network` to `peer` tries other
    /// rates right now, on the number of lanes that holds.
    pub fn tries(&self, network: &str, peer: SiteId) -> bool {
        self.shows(network, peer, |s| s.tries)
    }

    /// Whether it is still on its way to what the path carries.
    pub fn learns(&self, network: &str, peer: SiteId) -> bool {
        self.shows(network, peer, |s| s.learns)
    }

    /// The last limit that was found several times (bytes/s, 0: none).
    pub fn firm(&self, network: &str, peer: SiteId) -> f64 {
        self.shows(network, peer, |s| s.firm)
    }

    fn shows<T: Default>(&self, network: &str, peer: SiteId, what: fn(&Shown) -> T) -> T {
        let shown = self.inner.shown.read();
        let shown = shown.unwrap_or_else(PoisonError::into_inner);
        let key = (network.to_string(), peer);
        shown.get(&key).map(what).unwrap_or_default()
    }

    /// Ends every limit and the task, which writes what it learned.
    pub async fn stop(&self) {
        self.inner
            .stop
            .store(true, std::sync::atomic::Ordering::Relaxed);
        self.inner.wake.notify_one();
        let task = self
            .inner
            .task
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(task) = task {
            let _ = task.await;
        }
    }

    fn feeds(&self) -> std::sync::MutexGuard<'_, Feeds> {
        self.inner
            .feeds
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

// --- The task ---------------------------------------------------------------------------

/// A question that went out.
#[derive(Debug, Clone)]
struct Asked {
    seq: u32,
    /// When the counters were read (s), and when it left (ns; 0: not yet).
    at: f64,
    left: Arc<AtomicU64>,
    path: u64,
    /// The bytes of all rounds then.
    gone: u64,
}

/// A tunnel with a limit.
#[derive(Debug)]
struct Live {
    fed: Fed,
    limit: FedLimit,
    /// What was written last: the rate (bit/s, 0: none), whether the packets
    /// have the number of their round, and when (ns).
    written: Option<((u64, bool), u64)>,
    counts: Counters,
    passed: Passed,
    /// What had left, over the last moments (s, bytes).
    path: VecDeque<(f64, u64)>,
    asked: VecDeque<Asked>,
    /// Since when it is busy, when the last answer came, and the devices
    /// that counted.
    busy: Option<f64>,
    answered: Option<f64>,
    set: Option<(u32, Vec<u32>)>,
    /// What the peer counted of the rounds of each number: with which
    /// counters, as they were last, and all of it.
    got: Option<(u32, [u32; ROUNDS], [f64; ROUNDS])>,
    /// Whether the peer counts, once it has said so.
    counts_there: Option<bool>,
    /// What the log said last of its limit (bytes/s).
    told: Option<f64>,
}

impl Live {
    fn new(fed: Fed, limit: FedLimit) -> Self {
        Self {
            fed,
            limit,
            written: None,
            counts: Counters::default(),
            passed: Passed::default(),
            path: VecDeque::new(),
            asked: VecDeque::new(),
            busy: None,
            answered: None,
            set: None,
            got: None,
            counts_there: None,
            told: None,
        }
    }

    /// The peer does not say what arrives, though there is traffic.
    fn mute(&self, now: f64) -> bool {
        self.busy
            .is_some_and(|since| now - self.answered.unwrap_or(since).max(since) > MUTE)
    }

    /// Takes what the peer counted of the rounds: all of it so far, and
    /// whether it counts anew.
    fn arrived(&mut self, which: u32, now: [u32; ROUNDS]) -> ([f64; ROUNDS], bool) {
        let (last, mut all, new) = match self.got {
            Some((w, last, all)) if w == which => (last, all, false),
            _ => (now, [0.0; ROUNDS], true),
        };
        for ((all, now), last) in all.iter_mut().zip(now).zip(last) {
            *all += f64::from(now.wrapping_sub(last));
        }
        self.got = Some((which, now, all));
        (all, new)
    }

    /// Takes the counters at `now`.
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_precision_loss,
        clippy::cast_sign_loss
    )]
    fn count(&mut self, counts: Counters, now: f64) {
        // Count only intervals covered by the rate actually written to the
        // map. Skip the first reading after a reset or an expired lease.
        if let Some(&(at, before)) = self.path.back()
            && let Some(((rate, _), written)) = self.written
            && rate > 0
            && secs(written) <= at
            && now <= secs(written + LEASE_NS)
            && let Some(bytes) = counts.bytes.checked_sub(before)
        {
            self.passed.bytes = self.passed.bytes.saturating_add(bytes);
            let allowed = (rate as f64 / 8.0 * (now - at).max(0.0)) as u64;
            self.passed.allowed = self.passed.allowed.saturating_add(allowed);
        }
        self.counts = counts;
        self.path.push_back((now, counts.bytes));
        while self.path.len() > 2 && self.path.get(1).is_some_and(|(t, _)| now - t >= BUSY_SPAN) {
            self.path.pop_front();
        }
        let rate = self.path.front().map_or(0.0, |(t, bytes)| {
            counts.bytes.saturating_sub(*bytes) as f64 / (now - t).max(0.05)
        });
        if rate < BUSY {
            self.busy = None;
        } else if self.busy.is_none() {
            self.busy = Some(now);
        }
    }
}

/// What WireGuard counted with a peer over the devices `read`, at `at` (ns).
struct Counted {
    rx: u64,
    read: Vec<u32>,
    at: u64,
}

struct Core {
    net: Netlink,
    file: Option<PathBuf>,
    generation: Option<u64>,
    live: BTreeMap<Key, Live>,
    law: Law<Key>,
    /// What was learned before, by network and site, and as the file has
    /// it.
    kept: BTreeMap<String, Learned>,
    written: BTreeMap<String, Learned>,
    written_at: f64,
    /// When the last answer went to each peer (ns).
    answers: BTreeMap<Key, u64>,
    /// The number of the last question to any peer: one never comes twice
    /// in a run, also where a tunnel is fed anew (an answer to a question
    /// before matches none of its new ones).
    seq: u32,
}

/// Seconds of the monotonic clock.
#[allow(clippy::cast_precision_loss)]
fn secs(ns: u64) -> f64 {
    ns as f64 / 1e9
}

fn unix_now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

/// What the file of the limits that were learned holds.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
struct Kept {
    way: u32,
    tunnels: BTreeMap<String, Learned>,
}

/// The limits in the file `text`, where they were learned the way of this
/// version ([`WAY`]).
fn kept(text: &str) -> BTreeMap<String, Learned> {
    serde_json::from_str::<Kept>(text)
        .ok()
        .filter(|k| k.way == WAY)
        .map(|k| k.tunnels)
        .unwrap_or_default()
}

/// The name of a tunnel in the file.
fn file_key((network, peer): &Key) -> String {
    format!("{network}/{peer}")
}

/// Bytes per second as a rate in words.
fn rate_text(bytes: f64) -> String {
    format_rate(bits(bytes) / 100_000 * 100_000)
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn bits(bytes: f64) -> u64 {
    (bytes * 8.0).max(0.0) as u64
}

async fn run(mut core: Core, limits: SendLimits, mut messages: mpsc::Receiver<Came>) {
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            Some(m) = messages.recv() => core.message(m, &limits).await,
            () = limits.inner.wake.notified() => {}
            _ = tick.tick(), if !core.live.is_empty() => core.tick(&limits).await,
        }
        if limits.inner.stop.load(std::sync::atomic::Ordering::Relaxed) {
            break;
        }
        core.follow(&limits);
    }
    if let Some(maps) = limit::made_limit_maps() {
        for l in core.live.values() {
            let _ = maps.end(l.limit.slot, false);
        }
    }
    core.keep(None);
}

impl Core {
    fn new(net: Netlink, file: Option<PathBuf>) -> Self {
        let kept = file
            .as_ref()
            .and_then(|f| std::fs::read_to_string(f).ok())
            .map(|text| kept(&text))
            .unwrap_or_default();
        Self {
            net,
            file,
            generation: None,
            live: BTreeMap::new(),
            law: Law::default(),
            written: kept.clone(),
            kept,
            written_at: 0.0,
            answers: BTreeMap::new(),
            seq: 0,
        }
    }

    /// The tunnels are as the networks fed them.
    fn follow(&mut self, limits: &SendLimits) {
        let wanted: BTreeMap<Key, (Fed, FedLimit)> = {
            let feeds = limits.feeds();
            if self.generation == Some(feeds.generation) {
                return;
            }
            self.generation = Some(feeds.generation);
            feeds
                .networks
                .iter()
                .flat_map(|(network, (_, tunnels))| {
                    tunnels.iter().filter_map(|t| {
                        Some(((network.clone(), t.peer), (t.clone(), t.limit.clone()?)))
                    })
                })
                .collect()
        };
        let now = secs(monotonic_ns());
        let gone: Vec<Key> = self
            .live
            .keys()
            .filter(|k| !wanted.contains_key(*k))
            .cloned()
            .collect();
        for key in gone {
            self.live.remove(&key);
            self.unlearn(&key, now);
        }
        for (key, (fed, limit)) in wanted {
            if limit.setting == Shape::Auto {
                if !self.law.tunnels.contains_key(&key) {
                    let kept = self
                        .kept
                        .get(&file_key(&key))
                        .copied()
                        .filter(|l| (0.0..AGE).contains(&(unix_now() - l.t)) && l.rate > 0.0);
                    if let Some(l) = kept {
                        info!(
                            "The tunnel to \"{}\": send limit {} as learned before (shape = auto)",
                            fed.name,
                            // (What it begins with: [`Tunnel::new`].)
                            rate_text(l.rate.max(l.firm))
                        );
                    }
                    self.law.tunnels.insert(key.clone(), Tunnel::new(kept, now));
                }
            } else {
                self.unlearn(&key, now);
            }
            let lanes = limit.lanes;
            if let Some(t) = self.law.tunnels.get_mut(&key)
                && t.set_lanes(lanes, now)
                && let Some(live) = self.live.get_mut(&key)
            {
                live.asked.clear();
            }
            match self.live.get_mut(&key) {
                Some(live) => {
                    if (live.limit.holds(), &live.fed.devices) != (limit.holds(), &fed.devices)
                        && let Some(t) = self.law.tunnels.get_mut(&key)
                    {
                        live.asked.clear();
                        t.restart(now);
                    }
                    live.fed = fed;
                    live.limit = limit;
                    live.written = None;
                }
                None => {
                    self.live.insert(key, Live::new(fed, limit));
                }
            }
        }
        self.show(limits, now);
    }

    /// Nothing is learned of the tunnel `key` any more; what was is kept.
    fn unlearn(&mut self, key: &Key, now: f64) {
        if let Some(t) = self.law.tunnels.remove(key)
            && let Some(learned) = learned(&t, now)
        {
            self.kept.insert(file_key(key), learned);
        }
    }

    /// What the peer `key` sent: a question is answered, an answer taken.
    async fn message(&mut self, m: Came, limits: &SendLimits) {
        let key = (m.network, m.peer);
        match Message::decode(&m.plain) {
            Some(Message::Ask { seq }) => {
                let last = self.answers.entry(key.clone()).or_insert(0);
                if m.at.saturating_sub(*last) < ANSWER_EVERY_NS {
                    return;
                }
                *last = m.at;
                let fed = {
                    let feeds = limits.feeds();
                    feeds.networks.get(&key.0).and_then(|(teller, tunnels)| {
                        let t = tunnels.iter().find(|t| t.peer == key.1)?;
                        Some((teller.clone(), t.devices.clone(), t.got))
                    })
                };
                let Some((teller, devices, got)) = fed else {
                    return;
                };
                let Some(counts) = self.wireguard(&devices).await else {
                    return;
                };
                let counted = monotonic_ns();
                #[allow(clippy::cast_possible_truncation)]
                let rounds = got.zip(limit::made_limit_maps()).and_then(|(slot, maps)| {
                    let got = maps.got(slot).map_err(|e| debug!("{e}")).ok()?;
                    // (The other box takes the differences.)
                    Some((maps.instance, got.map(|n| n as u32)))
                });
                let answer = Answer {
                    seq,
                    set: set_of(&counts.read),
                    rx: counts.rx,
                    came: m.at,
                    counted,
                    rounds,
                };
                teller.tell(key.1, Message::Answer(answer).encode());
            }
            Some(Message::Answer(a)) => self.answer(&key, a),
            None => debug!("a message of the send limits that does not decode"),
        }
    }

    /// What WireGuard got from the peer over `devices`, with the devices that
    /// had it.
    async fn wireguard(&self, devices: &[(u32, WgKey)]) -> Option<Counted> {
        let mut best: Option<(u64, Counted)> = None;
        for _ in 0..READS {
            let began = monotonic_ns();
            let mut counted = Counted {
                rx: 0,
                read: Vec::new(),
                at: 0,
            };
            for (index, key) in devices {
                match self.net.wg_counts(*index).await {
                    Ok(peers) => {
                        if let Some((_, rx, _)) = peers.iter().find(|(k, ..)| k == key) {
                            counted.rx += rx;
                            counted.read.push(*index);
                        }
                    }
                    Err(e) => {
                        debug!("{e}");
                        return None;
                    }
                }
            }
            let took = monotonic_ns().saturating_sub(began);
            counted.at = began + took / 2;
            if best.as_ref().is_none_or(|(least, _)| took < *least) {
                best = Some((took, counted));
            }
            if took < READ_NS {
                break;
            }
        }
        best.map(|(_, c)| c).filter(|c| !c.read.is_empty())
    }

    /// An answer: what it says goes to the law.
    fn answer(&mut self, key: &Key, a: Answer) {
        let now = secs(monotonic_ns());
        let (Some(live), Some(t)) = (self.live.get_mut(key), self.law.tunnels.get_mut(key)) else {
            return;
        };
        let Some(at) = live.asked.iter().position(|q| q.seq == a.seq) else {
            return;
        };
        let Some(asked) = live.asked.get(at).cloned() else {
            return;
        };
        live.asked.drain(..=at);
        live.answered = Some(now);
        if live.set.as_ref().map(|(there, _)| *there) != Some(a.set) {
            // Other devices count there than before.
            let here = live.set.take().map_or_else(Vec::new, |(_, here)| here);
            live.set = Some((a.set, here));
            t.restart(asked.at);
        }
        live.counts_there = Some(a.rounds.is_some());
        let Some((which, got)) = a.rounds else {
            return;
        };
        let (got, new) = live.arrived(which, got);
        if new {
            t.restart(asked.at);
        }
        let Some(Ok(left)) = limit::made_limit_maps().map(|m| m.sent(live.limit.slot)) else {
            return;
        };
        let round = limit::round_at(monotonic_ns());
        #[allow(clippy::cast_precision_loss)]
        let sample = Sample {
            sent: match asked.left.load(Ordering::Relaxed) {
                0 => asked.at,
                left => secs(left).max(asked.at),
            },
            read: asked.at,
            path: asked.path as f64,
            gone: asked.gone as f64,
            came: secs(a.came),
            at: secs(a.counted.max(a.came)),
            left: left.map(|l| Left {
                packets: l.packets as f64,
                bytes: l.bytes as f64,
            }),
            round,
            got,
        };
        trace!(
            "send limit to \"{}\": asked {:.4} path {} gone {} WireGuard there {} came {:.4} counted {:.4} answered {now:.4} limit {:?}{}",
            live.fed.name,
            sample.sent,
            asked.path,
            asked.gone,
            a.rx,
            sample.came,
            sample.at,
            t.limit(now).map(bits),
            Rounds(&sample)
        );
        t.sample(sample, now);
    }

    /// Every [`TICK`]: the law, the limits, the next questions.
    async fn tick(&mut self, limits: &SendLimits) {
        let Some(maps) = limit::made_limit_maps() else {
            return;
        };
        let now_ns = monotonic_ns();
        let now = secs(now_ns);
        for (key, live) in &mut self.live {
            match maps.counters(live.limit.slot) {
                Ok(c) => {
                    let waited = c.waited.saturating_sub(live.counts.waited).max(1);
                    let sum = c.wait_sum.saturating_sub(live.counts.wait_sum);
                    if let Some(t) = self.law.tunnels.get_mut(key) {
                        t.waits(secs(sum / waited));
                    }
                    live.count(c, now);
                }
                Err(e) => debug!("{e}"),
            }
        }
        for (key, said) in self.law.tick(now) {
            let Some(live) = self.live.get_mut(&key) else {
                continue;
            };
            if self.law.tunnels.get(&key).is_some_and(Tunnel::on_other) {
                // (What another number of lanes carries, for some seconds.)
                let name = &live.fed.name;
                debug!("The tunnel to \"{name}\" on the lanes that are compared: {said:?}");
            } else {
                tell(live, said);
            }
        }
        self.write(&maps, limits, now_ns);
        self.ask(&maps, limits).await;
        self.show(limits, now);
        self.keep(Some(now));
    }

    /// The limit of `key` now (bytes/s).
    fn rate(&self, key: &Key, live: &Live, now: f64) -> Option<f64> {
        if !live.limit.holds() {
            return None;
        }
        match live.limit.setting {
            Shape::Off => None,
            #[allow(clippy::cast_precision_loss)]
            Shape::Rate(bps) => Some(bps as f64 / 8.0),
            Shape::Auto if live.mute(now) || live.counts_there == Some(false) => None,
            Shape::Auto => self.law.tunnels.get(key).and_then(|t| t.limit(now)),
        }
    }

    /// Writes the limits: those that changed, and every one before its
    /// lease ends.
    fn write(&mut self, maps: &LimitMaps, limits: &SendLimits, now_ns: u64) {
        let now = secs(now_ns);
        let rates: Vec<(Key, u64)> = self
            .live
            .iter()
            .map(|(k, live)| (k.clone(), self.rate(k, live, now).map_or(0, bits)))
            .collect();
        // Under the lock of the feed: a limit lifted meanwhile stays so.
        let feeds = limits.feeds();
        if self.generation != Some(feeds.generation) {
            return;
        }
        for (key, rate) in rates {
            let Some(live) = self.live.get_mut(&key) else {
                continue;
            };
            // (The packets have the number of their round where the peer said
            // that it counts them: no other box gets one in a bundle.)
            let stamp = live.limit.setting == Shape::Auto
                && live.limit.holds()
                && !live.mute(now)
                && live.counts_there == Some(true);
            let due = live.written.is_none_or(|(old, at)| {
                old != (rate, stamp) || now_ns.saturating_sub(at) >= RENEW_NS
            });
            if !due {
                continue;
            }
            let slot = live.limit.slot;
            let set = if rate == 0 {
                maps.end(slot, stamp)
            } else {
                let ctl = Ctl::new(rate, now_ns + LEASE_NS);
                maps.set(slot, Ctl { stamp, ..ctl })
            };
            match set {
                Ok(()) => live.written = Some(((rate, stamp), now_ns)),
                Err(e) => warn!("The send limit to \"{}\": {e}", live.fed.name),
            }
        }
    }

    /// Asks the peers of the busy tunnels that learn what arrived.
    async fn ask(&mut self, maps: &LimitMaps, limits: &SendLimits) {
        let now = secs(monotonic_ns());
        let keys: Vec<Key> = self
            .live
            .iter()
            .filter(|(k, l)| {
                let t = self.law.tunnels.get(*k);
                l.limit.holds() && t.is_some_and(|t| l.busy.is_some() || t.unanswered(now))
            })
            .map(|(k, _)| k.clone())
            .collect();
        for key in keys {
            let Some(devices) = self.live.get(&key).map(|l| l.fed.devices.clone()) else {
                continue;
            };
            let Some(Counted { rx, read, at }) = self.wireguard(&devices).await else {
                continue;
            };
            let at = secs(at);
            let Some(live) = self.live.get_mut(&key) else {
                continue;
            };
            if let Ok(c) = maps.counters(live.limit.slot) {
                live.counts = c;
            }
            if let Some((_, here)) = &mut live.set
                && *here != read
            {
                // Other devices count here than before.
                if !here.is_empty()
                    && let Some(t) = self.law.tunnels.get_mut(&key)
                {
                    t.restart(at);
                }
                *here = read;
                live.asked.clear();
            }
            self.seq = self.seq.wrapping_add(1);
            let seq = self.seq;
            let left = Arc::new(AtomicU64::new(0));
            let gone = maps.sent(live.limit.slot).unwrap_or_default();
            live.asked.push_back(Asked {
                seq,
                at,
                left: left.clone(),
                path: live.counts.bytes,
                gone: gone.iter().map(|g| g.bytes).sum(),
            });
            while live.asked.len() > ASKED {
                live.asked.pop_front();
            }
            #[allow(clippy::cast_precision_loss)]
            if let Some(t) = self.law.tunnels.get_mut(&key) {
                t.asked(rx as f64, at);
            }
            let late = live
                .busy
                .is_some_and(|since| at - live.answered.unwrap_or(since).max(since) > LATE);
            let teller = limits.feeds().networks.get(&key.0).map(|(t, _)| t.clone());
            if let Some(teller) = teller {
                for _ in 0..if late { COPIES } else { 1 } {
                    teller.tell_at(key.1, Message::Ask { seq }.encode(), left.clone());
                }
            }
        }
    }

    /// What the status tells.
    fn show(&self, limits: &SendLimits, now: f64) {
        let shown = self
            .live
            .iter()
            .map(|(key, live)| {
                let rate = self.rate(key, live, now);
                let law = self.law.tunnels.get(key);
                let note = note(live, law, now);
                let finds = law.filter(|t| {
                    live.limit.setting == Shape::Auto && live.limit.holds() && !t.on_other()
                });
                let steady = rate.map_or(0, |r| bits(law.and_then(Tunnel::reached).unwrap_or(r)));
                (
                    key.clone(),
                    Shown {
                        rate: rate.map(bits),
                        note,
                        counts: live.counts,
                        passed: Passed {
                            rate: steady,
                            ..live.passed
                        },
                        tries: finds.is_some_and(|t| t.checking() || t.trying()),
                        learns: finds.is_some_and(|t| t.learns(now)),
                        firm: law.map_or(0.0, |t| t.usual().firm()),
                    },
                )
            })
            .collect();
        *limits
            .inner
            .shown
            .write()
            .unwrap_or_else(PoisonError::into_inner) = shown;
    }

    /// Writes what was learned into the file where it changed: at most
    /// every [`KEEP_EVERY`], at the stop (`now`: `None`) at once.
    fn keep(&mut self, now: Option<f64>) {
        let Some(file) = self.file.clone() else {
            return;
        };
        if now.is_some_and(|now| now - self.written_at < KEEP_EVERY) {
            return;
        }
        let at = now.unwrap_or_else(|| secs(monotonic_ns()));
        self.written_at = at;
        for (key, t) in &self.law.tunnels {
            if let Some(l) = learned(t, at) {
                self.kept.insert(file_key(key), l);
            }
        }
        let unix = unix_now();
        self.kept.retain(|_, l| unix - l.t < AGE);
        let same = self.kept.len() == self.written.len()
            && self.kept.iter().all(|(k, l)| {
                self.written.get(k).is_some_and(|w| {
                    (w.rate - l.rate).abs() < l.rate * 0.005
                        && (w.loss - l.loss).abs() < 0.001
                        && l.t - w.t < 3600.0
                })
            });
        if same {
            return;
        }
        self.written = self.kept.clone();
        let kept = Kept {
            way: WAY,
            tunnels: self.kept.clone(),
        };
        let Ok(text) = serde_json::to_string_pretty(&kept) else {
            return;
        };
        let write = move || {
            if let Err(e) = crate::files::write_atomic(&file, &text) {
                warn!("Cannot keep the send limits in {}: {e:#}", file.display());
            }
        };
        if now.is_some() {
            // (Two fsyncs: longer than a lease on an SD card.)
            drop(tokio::task::spawn_blocking(write));
        } else {
            write();
        }
    }
}

/// What of `t` is kept for the next start.
fn learned(t: &Tunnel, now: f64) -> Option<Learned> {
    let t = t.usual();
    Some(Learned {
        rate: t.learned()?,
        firm: t.firm(),
        loss: t.loss(),
        t: unix_now() - (now - t.seen()).max(0.0),
    })
}

/// The counts of a sample for the log: what left and arrived of each number.
struct Rounds<'a>(&'a Sample);

impl std::fmt::Display for Rounds<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, " round {} left", self.0.round)?;
        for l in &self.0.left {
            write!(f, " {}", l.packets)?;
        }
        write!(f, " got")?;
        self.0.got.iter().try_for_each(|g| write!(f, " {g}"))?;
        write!(f, " bytes")?;
        self.0
            .left
            .iter()
            .try_for_each(|l| write!(f, " {}", l.bytes))
    }
}

/// A number for the devices with these indexes.
fn set_of(devices: &[u32]) -> u32 {
    devices.iter().fold(0x811c_9dc5, |h: u32, d| {
        (h ^ d).wrapping_mul(0x0100_0193).rotate_left(5)
    })
}

/// Says in the log what the law found: the changes a person cares about,
/// the small steps at debug.
fn tell(live: &mut Live, said: Said) {
    let name = &live.fed.name;
    let (text, limit) = match said {
        Said::Cut {
            carries,
            lost,
            limit,
        } if lost > 0.0 => (
            format!(
                "The tunnel to \"{name}\": the path drops above {} ({:.1} % lost): send limit {}",
                rate_text(carries),
                lost * 100.0,
                rate_text(limit)
            ),
            Some(limit),
        ),
        Said::Cut { carries, limit, .. } => (
            format!(
                "The tunnel to \"{name}\": the path carries {} now (a queue stood on it): send limit {}",
                rate_text(carries),
                rate_text(limit)
            ),
            Some(limit),
        ),
        Said::Raised { from, limit } => (
            format!(
                "The tunnel to \"{name}\": the path carries more than {}: send limit {}",
                rate_text(from),
                rate_text(limit)
            ),
            Some(limit),
        ),
        Said::Outage { gently, limit } => (
            format!(
                "The tunnel to \"{name}\": the path is dead: when it is back it gets {} for the first seconds, then {}",
                rate_text(gently),
                limit.map_or_else(
                    || "no send limit".to_string(),
                    |l| format!("up to the send limit {}", rate_text(l))
                )
            ),
            limit,
        ),
        Said::Late { by, limit } => (
            format!(
                "The tunnel to \"{name}\": what seemed lost came {:.0} ms late: {}",
                by * 1000.0,
                limit.map_or_else(
                    || "no send limit for that".to_string(),
                    |l| format!("the send limit is {} again", rate_text(l))
                )
            ),
            limit,
        ),
        Said::Shared { limit } => (
            format!(
                "The tunnel to \"{name}\" shares the upload with another: send limit {}",
                rate_text(limit)
            ),
            Some(limit),
        ),
        Said::Random { lost, limit } => (
            format!(
                "The tunnel to \"{name}\": the path loses {:.1} % at any rate: {}",
                lost * 100.0,
                limit.map_or_else(
                    || "no send limit for that".to_string(),
                    |l| format!("the send limit stays {}", rate_text(l))
                )
            ),
            limit,
        ),
    };
    let same = match (live.told, limit) {
        (Some(a), Some(b)) => (a / b - 1.0).abs() < 0.05,
        (None, None) => matches!(said, Said::Random { lost, .. } if lost < 0.001),
        _ => false,
    };
    if same {
        debug!("{text}");
    } else {
        info!("{text}");
        live.told = limit;
    }
}

/// What the status says of a tunnel besides its rate.
fn note(live: &Live, law: Option<&Tunnel>, now: f64) -> Option<String> {
    if live.limit.lifted {
        return Some("lifted while the tunnel is measured".into());
    }
    if let Some(why) = &live.limit.missing {
        return Some(why.clone());
    }
    let law = law?;
    if live.mute(now) {
        return Some(format!(
            "\"{}\" does not say what arrives there (an older version?): auto learns nothing",
            live.fed.name
        ));
    }
    if live.counts_there == Some(false) {
        return Some(format!(
            "\"{}\" does not count what arrives there (its kernel refused the program): auto learns nothing",
            live.fed.name
        ));
    }
    let loses = (law.loss() >= 0.001)
        .then(|| format!("the path loses {:.1} % at any rate", law.loss() * 100.0));
    let mut note = match (law.learned(), law.checking(), law.trying()) {
        _ if law.after_outage() => "starting gently after an outage of the path".to_string(),
        (_, true, _) => "the path drops: finding what it carries".to_string(),
        (_, _, true) => "learned; trying a little more".to_string(),
        (Some(_), ..) => "learned: just below what the path carries".to_string(),
        (None, ..) => {
            "nothing learned yet: the path has dropped nothing at the rates sent".to_string()
        }
    };
    if let Some(loses) = loses {
        if law.learned().is_none() && !law.checking() {
            note = format!("not limited: {loses}");
        } else {
            note.push_str(&format!("; {loses}"));
        }
    }
    Some(note)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_go_there_and_back() {
        let answer = Answer {
            seq: 7,
            set: 0x0102_0304,
            rx: 1 << 40,
            came: 5,
            counted: u64::MAX,
            rounds: None,
        };
        let mut got = [7; ROUNDS];
        got[ROUNDS - 1] = u32::MAX;
        let counts = Answer {
            rounds: Some((9, got)),
            ..answer
        };
        for m in [
            Message::Ask { seq: u32::MAX },
            Message::Answer(answer),
            Message::Answer(counts),
        ] {
            let mut b = m.encode();
            assert!(is_message(&b));
            // (Never one of the table of the compression.)
            assert!(wanderlan_core::sys::ctable::Message::decode(&b).is_none());
            assert_eq!(Message::decode(&b), Some(m));
            b.push(1);
            assert_eq!(Message::decode(&b), Some(m));
            assert_eq!(Message::decode(&b[..5]), None);
        }
        assert_eq!(Message::decode(&[MARK, 9, 0, 0, 0, 0]), None);
    }

    /// The peer's counters wrap, and begin anew with others; a rate an
    /// older build learned is not used.
    #[test]
    fn what_was_counted_and_kept_is_read_as_it_was_meant() {
        let fed = Fed {
            peer: SiteId::from_bytes([1; 32]),
            name: "lab".into(),
            devices: Vec::new(),
            got: None,
            limit: None,
        };
        let limit = FedLimit {
            slot: 0,
            setting: Shape::Auto,
            missing: None,
            lifted: false,
            lanes: Lanes::default(),
        };
        let mut live = Live::new(fed, limit);
        let counts = |n: u32| {
            let mut c = [0; ROUNDS];
            c[3] = n;
            c
        };
        assert_eq!(live.arrived(1, counts(u32::MAX - 1)), ([0.0; ROUNDS], true));
        let (all, new) = live.arrived(1, counts(5));
        assert!((all[3] - 7.0).abs() < 1e-9 && !new);
        assert!(live.arrived(2, counts(6)).1);

        let old = r#"{"net/site": {"rate": 1250000.0, "loss": 0.0, "t": 1.0}}"#;
        assert!(kept(old).is_empty());
        let one = Learned {
            rate: 1.0,
            firm: 2.0,
            loss: 0.0,
            t: 1.0,
        };
        let now = Kept {
            way: WAY,
            tunnels: BTreeMap::from([("net/site".to_string(), one)]),
        };
        let text = serde_json::to_string(&now).unwrap();
        assert_eq!(kept(&text), now.tunnels);
        assert!(text.contains("\"way\":4"));
        assert!(kept(&text.replace("\"way\":4", "\"way\":3")).is_empty());
        assert!(kept("").is_empty());
    }

    fn tunnel() -> Live {
        let fed = Fed {
            peer: SiteId::from_bytes([1; 32]),
            name: "lab".into(),
            devices: Vec::new(),
            got: None,
            limit: None,
        };
        let limit = FedLimit {
            slot: 0,
            setting: Shape::Auto,
            missing: None,
            lifted: false,
            lanes: Lanes::default(),
        };
        Live::new(fed, limit)
    }

    #[test]
    fn what_a_limit_let_out_is_counted_by_the_rates_that_held() {
        let mut live = tunnel();
        let mut tick = |t: u64, bytes, rate| {
            let now = t * 1_000_000_000;
            live.count(
                Counters {
                    bytes,
                    ..Counters::default()
                },
                secs(now),
            );
            live.written = Some(((rate, false), now));
            live.passed
        };
        assert_eq!(tick(1, 5_000, 0), Passed::default());
        let start = tick(2, 9_000, 80_000);
        assert_eq!(start, Passed::default());
        let first = tick(3, 18_000, 120_000);
        assert_eq!((first.bytes, first.allowed), (9_000, 10_000));
        let second = tick(4, 33_000, 80_000);
        let trial = second.since(&first);
        assert_eq!((trial.bytes, trial.allowed), (15_000, 15_000));
        // Expired lease, new counters, then an open tunnel.
        assert_eq!(tick(8, 77_000, 80_000), second);
        assert_eq!(tick(9, 100, 0), second);
        assert_eq!(tick(10, 70_000, 80_000), second);
        assert_eq!(tick(11, 80_000, 0).since(&second).allowed, 10_000);
        assert_eq!(first.since(&second), Passed::default());
    }

    #[test]
    fn a_tunnel_is_busy_with_traffic_and_mute_without_answers() {
        let mut live = tunnel();
        let mut bytes = 0;
        let mut at = |live: &mut Live, t: f64, more: u64| {
            bytes += more;
            live.count(
                Counters {
                    bytes,
                    ..Counters::default()
                },
                t,
            );
        };
        at(&mut live, 1.0, 0);
        at(&mut live, 1.1, 300);
        assert!(live.busy.is_none());
        for n in 0..120 {
            at(&mut live, 1.2 + f64::from(n) * 0.1, 100_000);
        }
        assert!(live.busy.is_some() && live.mute(13.0));
        live.answered = Some(12.9);
        assert!(!live.mute(13.0));
        for n in 0..5 {
            at(&mut live, 14.0 + f64::from(n) * 0.1, 0);
        }
        assert!(live.busy.is_none() && !live.mute(60.0));
    }
}
